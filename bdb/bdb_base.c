/* SPDX-License-Identifier: Apache-2.0 */
/* BDB base (bdb.md 1 to 4): the start-up helpers the open BDB code calls
 * before it commissions. Commissioning itself, attributes and callbacks are
 * open SDK code. None of these functions returns a value.
 *
 * The settings and link keys passed in are referenced, not copied: the caller
 * keeps them for as long as the stack runs. */
#include "zbi.h"
#include "bdb.h"
#include "security_service.h"
#include "zcl_zll_commissioning.h"
#include "drv_nv.h"

/* Set the distributed and Trust Center link keys (bdb.md 3). The key type of
 * the Trust Center link is taken only for a factory-new device. */
void bdb_linkKeyCfg(bdb_commissionSetting_t *setting, uint8_t isFactoryNew)
{
	if (setting == NULL) {
		return;
	}
	ss_ib.distributeLinkKey = setting->linkKey.distributeLinkKey.key;
	ss_ib.tcLinkKey = setting->linkKey.tcLinkKey.key;
	if (isFactoryNew) {
		ss_ib.tcLinkKeyType = setting->linkKey.tcLinkKey.keyType;
	}
}

/* Touchlink set-up. Nothing happens when touchlink is disabled. */
void bdb_touchLinkPreCfg(uint8_t endpoint, bdb_commissionSetting_t *settings,
			 const zcl_touchlinkAppCallbacks_t *callbacks)
{
	if (settings == NULL || !settings->touchlinkEnable) {
		return;
	}
	g_bdbAttrs.nodeCommissioningCapability |= BDB_NODE_COMMISSION_CAP_TOUCHLINK;
	ss_ib.touchLinkKey = settings->linkKey.touchLinkKey.key;
	touchlink_keyModeSet(settings->linkKey.touchLinkKey.keyType,
			     settings->linkKey.touchLinkKey.key);
	g_bdbCtx.channel = settings->touchlinkChannel;
	touchlink_lqiThresholdSet(settings->touchlinkLqiThreshold);
	(void)zcl_touchlink_register(endpoint, callbacks);
}

/* Channel mask and scan duration used by later library-initiated rejoins. */
void bdb_scanCfg(uint32_t mask, uint8_t duration)
{
	aps_ib.aps_channel_mask = mask;
	zdo_cfg_attributes.config_nwk_scan_duration = duration;
}

/* Prepare an idle device (bdb.md 3). */
void bdb_factoryNewDevCfg(uint8_t touchlinkEnable, uint8_t touchlinkChannel)
{
	memset(aps_ib.aps_use_ext_panid, 0, sizeof aps_ib.aps_use_ext_panid);
	g_zbNIB.panId = g_zbMacPib.panId;
#if ZB_COORDINATOR_ROLE
	aps_ib.aps_designated_coordinator = TRUE;
	ss_ib.tcPolicy.allowTCLKrequest = 1;
#endif
	if (touchlinkEnable) {
		zb_MacChannelSet(touchlinkChannel);
		rf_setTrxState(RF_STATE_RX);
	}
}

/* Outgoing NWK frame counter after start-up (bdb.md 3, ss.md 4.3). Repower
 * 0 takes the counter kept in retained memory. Repower 1 moves the restored
 * counter on by SS_UPDATE_FRAMECOUNT_THRES and saves it at once, so that no
 * value used before is ever reused. */
#ifndef SS_UPDATE_FRAMECOUNT_THRES
#define SS_UPDATE_FRAMECOUNT_THRES 1024
#endif

void bdb_outgoingFrameCountUpdate(uint8_t repower)
{
	uint32_t cnt;

	if (repower == 0) {
		ss_ib.outgoingFrameCounter = drv_pm_deepSleep_frameCnt_get();
		return;
	}
	cnt = ss_ib.outgoingFrameCounter;
	if (cnt > 0xFFFFFFFFul - SS_UPDATE_FRAMECOUNT_THRES) {
		cnt = 0xFFFFFFFFul; /* 0xFFFFFFFF is never sent; no wrap */
	} else {
		cnt += SS_UPDATE_FRAMECOUNT_THRES;
	}
	ss_ib.outgoingFrameCounter = cnt;
	/* The counter has its own NV record: a start-up reads that one. Until
	 * it is written the periodic save still has to happen. */
	if (nv_nwkFrameCountSaveToFlash(cnt) == NV_SUCC) {
		ss_ib.prevOutgoingFrameCounter = cnt;
	}
	zdo_ssInfoSaveToFlash();
}

#if ZB_ROUTER_ROLE
/* Router start on the retained network (router and coordinator). */
void bdb_routerStart(void)
{
	(void)zb_routerStart();
}
#endif

#if ZB_COORDINATOR_ROLE
/* Coordinator start: designated coordinator, Trust Center link key requests
 * allowed, then the router start. */
void bdb_coordinatorStart(void)
{
	aps_ib.aps_designated_coordinator = TRUE;
	ss_ib.tcPolicy.allowTCLKrequest = 1;
	(void)zb_routerStart();
}
#endif

/* End device start (all roles). repower 0: nothing is sent; the device is
 * joined and authenticated and polling is restarted by the application.
 * repower 1: secured rejoin on the current channel. */
void bdb_endDeviceStart(uint8_t repower)
{
	uint8_t ch = g_zbMacPib.phyChannelCur;
	uint32_t mask;

	zb_rejoinSecModeSet(REJOIN_SECURITY);
	if (repower == 0) {
		g_zbNwkCtx.joined = 1;
		aps_ib.aps_authenticated = TRUE;
		BDB_STATE_SET(BDB_STATE_IDLE);
		return;
	}
	mask = (ch >= ZB_MAC_CHANNEL_START && ch <= ZB_MAC_CHANNEL_STOP)
		       ? ((uint32_t)1 << ch)
		       : ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	(void)zb_rejoinReq(mask, g_bdbAttrs.scanDuration);
}
