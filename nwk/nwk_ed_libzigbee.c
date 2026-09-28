/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "zb_common.h"
#include "zb_common.h"


/* zb_NwkNlmeLeaveRequestHandler() now comes from the imported stack. */

void zb_ed_operation_abort(void)
{
	/* Ends discovery, join and back off; the manager is idle afterwards. */
	zdo_mgrAbort();
	g_zbNwkCtx.user_state = NLME_IDLE;
}

void zb_ed_runtime_reset(void)
{
	zb_ed_operation_abort();
	g_zbNwkCtx.joined = 0U;
	g_zbNwkCtx.is_factory_new = 1U;
	g_zbNwkCtx.parentIsChanged = 0U;
	g_zbNwkCtx.user_state = NLME_IDLE;
	aps_ib.aps_authenticated = FALSE;
	aps_ib.aps_use_insecure_join = TRUE;
}

void zb_ed_fixed_join_target(uint8_t channel, uint16_t pan_id, uint16_t short_addr,
				     const uint8_t *ext_pan_id, const uint8_t *nwk_key,
				     const uint8_t *tc_addr)
{
	zb_MacChannelSet(channel);
	g_zbInfo.macPib.panId = pan_id;
	g_zbInfo.nwkNib.panId = pan_id;
	g_zbInfo.macPib.shortAddress = short_addr;
	g_zbInfo.nwkNib.nwkAddr = short_addr;
	if (ext_pan_id != NULL) {
		memcpy(aps_ib.aps_use_ext_panid, ext_pan_id, EXT_ADDR_LEN);
		memcpy(g_zbInfo.nwkNib.extPANId, ext_pan_id, EXT_ADDR_LEN);
	}
	if (tc_addr != NULL) {
		memcpy(g_zbInfo.macPib.coordExtAddress, tc_addr, EXT_ADDR_LEN);
		memcpy(ss_ib.trust_center_address, tc_addr, EXT_ADDR_LEN);
	}
	if (nwk_key != NULL) {
		zb_preConfigNwkKey((uint8_t *)nwk_key, FALSE);
	}
}
