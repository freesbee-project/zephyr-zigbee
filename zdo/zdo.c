/* SPDX-License-Identifier: Apache-2.0 */
/* ZDO initialisation, configuration attributes, application callback tables,
 * channel translation and the own address change (zdo.md 2, 3, 4.12, 4.13
 * for the address part). */
#include "zbi.h"
#include "zdo_int.h"
#include "ev_timer.h"

/* Defined here, read by the other ZDO files and by the security service. */
zdo_attrCfg_t zdo_cfg_attributes;
zdo_appIndCb_t *zdoAppIndCbLst;
zdo_touchLinkCb_t *zdoTouchLinkCb;

/* ---- initialisation ----------------------------------------------------- */

void zdo_init(void)
{
	memcpy(&zdo_cfg_attributes, &zdoCfgAttrDefault, sizeof zdo_cfg_attributes);
	ss_zdoInit(ZB_SECURITY != 0);
	zdo_mgrAbort();
	zdp_init();
}

/* The own short address changed in NWK (conflict, unsolicited rejoin
 * response): announce the device and save the stack information. */
void zdo_ownAddrChanged(void)
{
	zdo_devAnnounce();
	zb_info_save(NULL);
}

/* ---- application callback tables ---------------------------------------- */

void zdo_zdpCbTblRegister(zdo_appIndCb_t *cbTbl)
{
	zdoAppIndCbLst = cbTbl;
}

void zdo_touchLinkCbRegister(zdo_touchLinkCb_t *cbTbl)
{
	zdoTouchLinkCb = cbTbl;
}

/* ---- channels ----------------------------------------------------------- */

uint8_t zdo_channel_page2num(uint32_t chp)
{
	uint8_t ch;

	for (ch = 11; ch <= 26; ch++) {
		if (chp & ((uint32_t)1 << ch)) {
			return ch;
		}
	}
	return 27;
}

/* Moves the MAC to channel ch (zdo.md 4.13). Channels outside 11..26 are
 * ignored. No frame is sent and nothing is reported. */
void zdo_nlmeChannelShift(uint8_t ch)
{
	if (ch < 11 || ch > 26) {
		return;
	}
	zb_MacChannelSet(ch);
	g_zbMacPib.phyChannelCur = ch;
	zb_info_save(NULL);
}

/* ---- configuration attributes ------------------------------------------- */

uint8_t zdo_af_get_link_retry_threshold(void)
{
	return zdo_cfg_attributes.config_parent_link_retry_threshold;
}

void zdo_af_set_link_retry_threshold(uint8_t threshold)
{
	zdo_cfg_attributes.config_parent_link_retry_threshold = threshold;
}

uint32_t zdo_af_get_syn_rate(void)
{
	return zdo_cfg_attributes.config_nwk_indirectPollRate;
}

/* ED polling period (zdo.md 4.11). The rate the polling already runs at has
 * no effect. With the receiver on when idle polling is not supported: nothing
 * changes. 0 stops polling; any other value restarts it while the device is
 * joined. */
void zdo_af_set_syn_rate(uint32_t newRate)
{
#if ZB_ED_ROLE
	if (newRate != 0 && g_zbNIB.capabilityInfo.rcvOnWhenIdle) {
		return;
	}
#endif
	zdo_cfg_attributes.config_nwk_indirectPollRate = newRate;
#if ZB_ED_ROLE
	/* The poll that follows a join does not use the attribute. */
	if (g_zbNwkCtx.joined && zdo_pollPeriod() != newRate) {
		zdo_pollStart(newRate); /* 0 stops polling */
	}
#endif
}

uint8_t zdo_af_get_rejoin_times(void)
{
	return zdo_cfg_attributes.config_rejoin_times;
}

void zdo_af_set_rejoin_times(uint8_t times)
{
	zdo_cfg_attributes.config_rejoin_times = times;
}

uint16_t zdo_af_get_rejoin_duration(void)
{
	return zdo_cfg_attributes.config_rejoin_duration;
}

void zdo_af_set_rejoin_duration(uint16_t duration)
{
	zdo_cfg_attributes.config_rejoin_duration = duration;
}

uint16_t zdo_af_get_rejoin_backoff_time(void)
{
	return zdo_cfg_attributes.config_rejoin_backoff_time;
}

void zdo_af_set_rejoin_backoff_time(uint16_t interval)
{
	zdo_cfg_attributes.config_rejoin_backoff_time = interval;
}

uint16_t zdo_af_get_max_rejoin_backoff_time(void)
{
	return zdo_cfg_attributes.config_max_rejoin_backoff_time;
}

void zdo_af_set_max_rejoin_backoff_time(uint16_t interval)
{
	zdo_cfg_attributes.config_max_rejoin_backoff_time = interval;
}

uint16_t zdo_af_get_rejoin_backoff_iteration(void)
{
	return zdo_cfg_attributes.config_rejoin_backoff_iteration;
}

void zdo_af_set_rejoin_backoff_iteration(uint16_t iteration)
{
	zdo_cfg_attributes.config_rejoin_backoff_iteration = iteration;
}

uint8_t zdo_af_get_scan_attempts(void)
{
	return zdo_cfg_attributes.config_nwk_scan_attempts;
}

void zdo_af_set_scan_attempts(uint8_t attempts)
{
	zdo_cfg_attributes.config_nwk_scan_attempts = attempts;
}

uint16_t zdo_af_get_nwk_time_btwn_scans(void)
{
	return zdo_cfg_attributes.config_nwk_time_btwn_scans;
}

uint8_t zdo_af_get_permit_join_duration(void)
{
	return zdo_cfg_attributes.config_permit_join_duration;
}

void zdo_af_set_accept_nwk_update_pan_id(uint16_t panId)
{
	zdo_cfg_attributes.config_accept_nwk_update_pan_id = panId;
}

uint16_t zdo_af_get_accept_nwk_update_pan_id(void)
{
	return zdo_cfg_attributes.config_accept_nwk_update_pan_id;
}

void zdo_af_set_accept_nwk_update_channel(uint8_t channel)
{
	zdo_cfg_attributes.config_accept_nwk_update_channel = channel;
}

uint8_t zdo_af_get_accept_nwk_update_channel(void)
{
	return zdo_cfg_attributes.config_accept_nwk_update_channel;
}

void zdo_af_set_mgmtLeave_use_aps_sec(bool enable)
{
	zdo_cfg_attributes.config_mgmt_leave_use_aps_sec = enable;
}

bool zdo_af_get_mgmtLeave_use_aps_sec(void)
{
	return zdo_cfg_attributes.config_mgmt_leave_use_aps_sec;
}

void zdo_af_set_use_tc_sec_on_nwk_key_rotation(bool enable)
{
	zdo_cfg_attributes.config_use_tc_sec_on_nwk_key_rotation = enable;
}

bool zdo_af_get_use_tc_sec_on_nwk_key_rotation(void)
{
	return zdo_cfg_attributes.config_use_tc_sec_on_nwk_key_rotation;
}
