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
const u8 g_null_securityKey[SEC_KEY_LEN] = {0};

/* ---- network key (zbapi.md 2.1) ----------------------------------------- */

#if ZB_ROUTER_ROLE
/* Router-class start with no stored state: the network key is nwkKeyDefault
 * when that is not zero, otherwise random. It becomes slot 0 and the active
 * key. */
static void nwkKeyInstall(void)
{
	u8 key[SEC_KEY_LEN];

	if (!ZB_IS_16BYTE_SECURITY_KEY_ZERO(nwkKeyDefault)) {
		memcpy(key, nwkKeyDefault, SEC_KEY_LEN);
		ss_nwkKeyStore(key);
	} else {
		ss_nwkKeyGenerate(key);
	}
}
#endif

/* ---- persistence (zbapi.md 2.2) ----------------------------------------- */

u8 zb_info_load(void)
{
	zb_info_t tmp;
	nv_sts_t sts;

	nv_itemLengthCheckAdd(NV_ITEM_ZB_INFO, sizeof(zb_info_t));
	sts = nv_flashReadNew(1, NV_MODULE_ZB_INFO, NV_ITEM_ZB_INFO, sizeof(zb_info_t), (u8 *)&tmp);
	if (sts == NV_SUCC) {
		/* Only a complete record replaces the running values. */
		g_zbInfo = tmp;
	}
	return (u8)sts;
}

void zb_info_save(void *arg)
{
	(void)arg;
	(void)nv_flashWriteNew(1, NV_MODULE_ZB_INFO, NV_ITEM_ZB_INFO, sizeof(zb_info_t),
			       (u8 *)&g_zbInfo);
}

/* ---- initialisation (zbapi.md 2.1) -------------------------------------- */

void os_init(u8 isRetention)
{
	if (!isRetention) {
		ev_buf_init();
		ev_timer_init();
		zb_sched_init();
		tl_zbBufferInit();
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

	tl_zbMacInit(!warm);
	tl_zbNwkInit(!warm);
	aps_init();
	if (!warm) {
		tl_bdbAttrInit();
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
	tl_zbMacReset();
	memcpy(NIB_IEEE_ADDRESS(), ownExt, EXT_ADDR_LEN);
	tl_zbNwkInit(1);
	aps_init();
	/* Before the new network key of a router is installed. */
	ss_networkForget();
	tl_bdbAttrInit();
#if ZB_ROUTER_ROLE
	nwkKeyInstall();
#endif
}

bool tl_stackBusy(void)
{
	return (rf_busyFlag != 0) || tl_zbMacStateBusy();
}
