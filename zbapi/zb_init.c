/* SPDX-License-Identifier: Apache-2.0 */
/* Stack initialisation and reset, persistence of zb_info, the stack busy test
 * and the definitions of the global data owned by zbapi (zb_api.h, zb_common.h,
 * aps_api.h). Specification: zbapi.md 1, 2, 8; common.md 5, 6. */
#include "zbi.h"
#include "zbi_tick.h"
#include "zdo_int.h"
#include "ss_if.h"

/* ---- global data (zbapi.md 8) ------------------------------------------- */

zb_info_t g_zbInfo;
aps_pib_attributes_t aps_ib;

const addrExt_t g_zero_addr = {0, 0, 0, 0, 0, 0, 0, 0};
const addrExt_t g_invalid_addr = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
const uint8_t g_null_securityKey[SEC_KEY_LEN] = {0};

/* ---- network key (zbapi.md 2.1) ----------------------------------------- */

#if ZB_ROUTER_ROLE
/* Router-class start with no stored state: the network key is nwkKeyDefault
 * when that is not zero, otherwise random. It becomes slot 0 and the active
 * key. */
static void nwkKeyInstall(void)
{
	uint8_t key[SEC_KEY_LEN];

	if (!ZB_IS_16BYTE_SECURITY_KEY_ZERO(nwkKeyDefault)) {
		memcpy(key, nwkKeyDefault, SEC_KEY_LEN);
		ss_nwkKeyStore(key);
	} else {
		ss_nwkKeyGenerate(key);
	}
}
#endif

/* ---- persistence (zbapi.md 2.2) ----------------------------------------- */

uint8_t zb_info_load(void)
{
	zb_info_t tmp;
	nv_sts_t sts;

	nv_itemLengthCheckAdd(NV_ITEM_ZB_INFO, sizeof(zb_info_t));
	sts = nv_flashReadNew(1, NV_MODULE_ZB_INFO, NV_ITEM_ZB_INFO, sizeof(zb_info_t), (uint8_t *)&tmp);
	if (sts == NV_SUCC) {
		/* Only a complete record replaces the running values. */
		g_zbInfo = tmp;
	}
	return (uint8_t)sts;
}

void zb_info_save(void *arg)
{
	(void)arg;
	(void)nv_flashWriteNew(1, NV_MODULE_ZB_INFO, NV_ITEM_ZB_INFO, sizeof(zb_info_t),
			       (uint8_t *)&g_zbInfo);
}

/* ---- initialisation (zbapi.md 2.1) -------------------------------------- */

void os_init(uint8_t isRetention)
{
	if (!isRetention) {
		ev_buf_init();
		ev_timer_init();
		zb_sched_init();
		zb_BufferInit();
	}
	zbi_secondClockStart();
}

void zb_init(void)
{
	bool warm;

	/* A factory reset that was interrupted by a power loss is finished first. */
	if (nv_facrotyNewRstFlagCheck()) {
		(void)nv_resetToFactoryNew();
	}
	warm = (zb_info_load() == NV_SUCC);

	zb_MacInit(!warm);
	zb_NwkInit(!warm);
	aps_init();
	if (!warm) {
		zb_bdbAttrInit();
#if ZB_ROUTER_ROLE
		nwkKeyInstall();
#endif
	}
	/* AF must be ready before ZDO, which registers endpoint 0 with it. */
	af_init();
	zdo_init();
}

void zb_reset(void)
{
	addrExt_t ownExt;

	/* The device's own IEEE address survives the MAC reset, whatever the
	 * PIB reset does with it. */
	memcpy(ownExt, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);

	zdo_mgrAbort();
#if ZB_ED_ROLE
	zdo_pollStop();
#endif
	zb_MacReset();
	memcpy(NIB_IEEE_ADDRESS(), ownExt, EXT_ADDR_LEN);
	zb_NwkInit(1);
	aps_init();
	/* Before the new network key of a router is installed. */
	ss_networkForget();
	zb_bdbAttrInit();
#if ZB_ROUTER_ROLE
	nwkKeyInstall();
#endif
}

bool zb_stackBusy(void)
{
	return (rf_busyFlag != 0) || zb_MacStateBusy();
}
