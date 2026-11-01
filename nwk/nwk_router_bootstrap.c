/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */


#include "zb_common.h"
#include "mac/includes/tl_zb_mac.h"
#include "mac/includes/tl_zb_mac_pib.h"

#include <errno.h>
#include <string.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>
#include <zephyr/zigbee/zb_bootstrap.h>
#include <zephyr/zigbee/zb_channel.h>
#include <zephyr/zigbee/zb_config.h>
#include <zephyr/zigbee/zb_radio_port.h>

LOG_MODULE_REGISTER(zigbee_nwk_router_bootstrap, CONFIG_ZIGBEE_LOG_LEVEL);

/*
 * Defaults match the existing zigbee_shell fixed-target ED profile so a
 * locally-formed router and an externally-driven ED can share a PAN for
 * loopback testing on a single host.
 */
#define NWK_ROUTER_MINIMAL_DEFAULT_PAN_ID   0xc6c6U
#define NWK_ROUTER_MINIMAL_DEFAULT_NWK_ADDR 0x0000U /* coordinator */
#define NWK_ROUTER_MINIMAL_DEFAULT_CHANNEL  ZB_CHANNEL_INITIAL

extern zdo_appIndCb_t *zdoAppIndCbLst;
extern uint8_t zb_zdoSendDevAnnance(void);
extern zdo_status_t zdo_nwkRouterStart(void);

static bool nwk_router_started;
static bool nwk_router_bootstrap_announce_sent;
static ev_timer_event_t *nwk_router_persist_save_evt;

void zb_router_runtime_reset(void)
{
	nwk_router_started = false;
	nwk_router_bootstrap_announce_sent = false;
	nwk_router_persist_save_evt = NULL;
}

static int nwk_router_bootstrap_deferred_save_timer(void *arg)
{
	ARG_UNUSED(arg);
	nwk_router_persist_save_evt = NULL;
	zb_info_save(NULL);
	return -1; /* one-shot */
}

void zb_router_schedule_persistence_save(void)
{
	if (nwk_router_persist_save_evt != NULL || !zb_platform_persistence_can_write() ||
	    !g_zbNwkCtx.joined || g_zbMacPib.panId == MAC_INVALID_PANID ||
	    g_zbMacPib.shortAddress >= ZB_MAC_SHORT_ADDR_NOT_ALLOCATED) {
		return;
	}

	/*
	 * Flash writes mask RF interrupts on TLSR8258. Wait until the
	 * association/interview traffic has drained before saving the joined
	 * PIB, but make sure the learned short address survives reboot.
	 */
	nwk_router_persist_save_evt =
		ZB_TIMER_SCHEDULE(nwk_router_bootstrap_deferred_save_timer, NULL, 60000U);
}

static void nwk_router_bootstrap_fill_nwk_key(uint8_t key[SEC_KEY_LEN])
{
	/*
	 * drv_u32Rand() is the vendor RNG hook wired through to
	 * Zephyr's entropy source via drv_rand_zephyr.c (or to the
	 * hardware RNG / xoshiro / timer source when one of the
	 * Kconfig-selected generators is enabled).
	 */
	for (uint8_t i = 0; i < SEC_KEY_LEN; i += 4U) {
		uint32_t w = drv_u32Rand();

		memcpy(&key[i], &w, sizeof(w));
	}
}

static void nwk_router_bootstrap_apply_pib(uint8_t channel, uint16_t pan_id, uint16_t short_addr,
					   const uint8_t ext_pan_id[EXT_ADDR_LEN])
{
	g_zbMacPib.phyChannelCur = channel;
	g_zbMacPib.panId = pan_id;
	g_zbMacPib.shortAddress = short_addr;
	g_zbMacPib.coordShortAddress = short_addr;
	g_zbMacPib.rxOnWhenIdle = 1U;
	g_zbMacPib.associationPermit = 0U;

	
	g_zbInfo.macPib.phyChannelCur = channel;
	g_zbInfo.macPib.panId = pan_id;
	g_zbInfo.macPib.shortAddress = short_addr;
	g_zbInfo.macPib.coordShortAddress = short_addr;
	g_zbInfo.macPib.rxOnWhenIdle = 1U;

	g_zbNIB.panId = pan_id;
	g_zbNIB.nwkAddr = short_addr;
	memcpy(g_zbNIB.extPANId, ext_pan_id, EXT_ADDR_LEN);
	memcpy(g_zbNIB.ieeeAddr, g_zbMacPib.extAddress, EXT_ADDR_LEN);
	g_zbNIB.updateId = 0U;
}

static bool nwk_router_bootstrap_resolve_profile(uint8_t *channel, uint16_t *pan_id,
						 uint16_t *short_addr,
						 uint8_t ext_pan_id[EXT_ADDR_LEN],
						 uint8_t nwk_key[SEC_KEY_LEN], bool *key_provided)
{
	struct zb_platform_bdb_fixed_target target;
	const uint8_t zero_ext[EXT_ADDR_LEN] = {0};
	const uint8_t zero_key[SEC_KEY_LEN] = {0};

	*channel = NWK_ROUTER_MINIMAL_DEFAULT_CHANNEL;
	*pan_id = NWK_ROUTER_MINIMAL_DEFAULT_PAN_ID;
	*short_addr = NWK_ROUTER_MINIMAL_DEFAULT_NWK_ADDR;
	memcpy(ext_pan_id, g_zbMacPib.extAddress, EXT_ADDR_LEN);
	*key_provided = false;

	if (!zb_platform_app_get_fixed_join_target(&target)) {
		return false;
	}

	if (target.channel != 0U) {
		*channel = target.channel;
	}
	if (target.pan_id != 0U && target.pan_id != MAC_INVALID_PANID) {
		*pan_id = target.pan_id;
	}
	if (target.short_addr != 0U && target.short_addr != MAC_SHORT_ADDR_NONE) {
		*short_addr = target.short_addr;
	}
	if (memcmp(target.ext_pan_id, zero_ext, EXT_ADDR_LEN) != 0) {
		memcpy(ext_pan_id, target.ext_pan_id, EXT_ADDR_LEN);
	}
	if (memcmp(target.network_key, zero_key, SEC_KEY_LEN) != 0) {
		memcpy(nwk_key, target.network_key, SEC_KEY_LEN);
		*key_provided = true;
	}

	return true;
}

static bool nwk_router_bootstrap_has_restored_state(void)
{
	/*
	 * zb_platform_restore_persistent_state() loads g_zbInfo (with the
	 * nested macPib/nwkNib) and g_zbNwkCtx from NVS at boot. A fully
	 * formed router shows joined=1 and a real PAN ID; a fresh device
	 * has joined=0 or pan=0xffff.
	 */
	return g_zbNwkCtx.joined && g_zbMacPib.panId != MAC_INVALID_PANID && g_zbMacPib.panId != 0U;
}

/* zb_routerStart() now comes from the imported stack (zbapi/zb_api.c). */




void zb_router_enable_parenting(uint8_t permit_duration)
{
	/*
	 * A router must remain awake after every unicast TX so it can ACK
	 * interview, leave, and rejoin traffic from the coordinator.
	 */
	g_zbMacPib.rxOnWhenIdle = 1U;
	g_zbInfo.macPib.rxOnWhenIdle = 1U;
	g_zbNIB.capabilityInfo.rcvOnWhenIdle = 1U;
	g_zbNIB.capabilityInfo.devType = 1U; /* FFD / router-capable */
	g_zbNwkCtx.joinAccept = 1U;
	g_zbNwkCtx.permit_join = (permit_duration != 0U) ? 1U : 0U;
	g_zbMacPib.beaconOrder = 15U;
	g_zbMacPib.superframeOrder = 15U;
	g_zbMacPib.associationPermit = (permit_duration != 0U) ? 1U : 0U;

	nwk_beaconPayloadUpdate();
	g_zbMacPib.beaconPayloadLen = (uint8_t)sizeof(g_zbMacPib.beaconPayload);

	/*
	 * Persistent restore does not pass through zdo_startup_complete(), so
	 * announce the current short address when the router is made active. The
	 * application callback is the joined-state gate; do not duplicate that
	 * check here because restored g_zbNwkCtx can be populated later.
	 */
	if (!nwk_router_bootstrap_announce_sent) {
		if (zb_zdoSendDevAnnance() == ZDO_SUCCESS) {
			nwk_router_bootstrap_announce_sent = true;
		}
	}

	/*
	 * zdo_startup_complete() also starts the periodic Link Status, which a
	 * restore does not reach. Without it the neighbors never list this router
	 * as a two-way link: the coordinator drops it from its neighbor table, looks
	 * for a route for every command and ends up reporting an address conflict.
	 */
	if (g_zbNwkCtx.joined != 0U && !nwk_linkStatusRunning()) {
		zb_NwkLinkStatusStart();
	}
}
