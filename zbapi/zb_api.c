/* SPDX-License-Identifier: Apache-2.0 */
/* Public API of the stack (zb_api.h, zb_common.h, zdo_api.h): factory reset,
 * state and configuration, lookups, the network functions and the joins.
 * Network manager procedures are delegated to ZDO (zdo_api.h); NLME requests
 * that have no ZDO function are posted to NWK as primitives. Specification:
 * zbapi.md 2-5, 7; zdo.md 4. */
#include "zbi.h"
#include "zdo_int.h"

/* Confirm status of a factory reset that completed. */
#define ZBAPI_NO_STATUS 0u

/* Primitive hand-over to NWK. The request is copied into a packet buffer; a
 * missing buffer or a full queue gives ZDO_INSUFFICIENT_SPACE and nothing is
 * queued. */

/* ---- factory reset (zbapi.md 2.3) --------------------------------------- */

/* Completion of a factory reset or of a leave, always from the task queue so
 * that the callback never runs inside the call. The status travels as the
 * task argument. */
static void leaveCnfTask(void *arg)
{
	nlme_leave_cnf_t cnf;

	memset(&cnf, 0, sizeof cnf);
	cnf.status = (uint8_t)(unsigned long)arg;
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpLeaveCnfCb != NULL) {
		zdoAppIndCbLst->zdpLeaveCnfCb(&cnf);
	}
}

void zb_factoryReset(void)
{
	nlme_leave_req_t req;

	if (!zb_isDeviceFactoryNew()) {
		/* Own leave: no children removed, no rejoin. */
		memset(&req, 0, sizeof req);
		memcpy(req.deviceAddr, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
		req.removeChildren = FALSE;
		req.rejoin = FALSE;
		if (zbi_nwkRequest(NWK_NLME_LEAVE_REQ, &req, sizeof req) != ZDO_SUCCESS) {
			(void)zb_TaskPost(leaveCnfTask,
					    (void *)(unsigned long)NWK_STATUS_INVALID_REQUEST);
		}
		return;
	}
	(void)nv_resetToFactoryNew();
	(void)zb_TaskPost(leaveCnfTask, (void *)(unsigned long)ZBAPI_NO_STATUS);
}

void zb_resetDevice2FN(void)
{
#if ZB_COORDINATOR_ROLE
	zb_bdbReset2FN();
#else
	if (!zb_isDeviceJoinedNwk()) {
		zb_bdbReset2FN();
	} else {
		zb_factoryReset();
	}
#endif
}

/* ---- state and configuration (zbapi.md 5) ------------------------------- */

void zb_deviceFactoryNewSet(bool new)
{
	g_zbNwkCtx.is_factory_new = new ? 1 : 0;
}

bool zb_isDeviceFactoryNew(void)
{
	return g_zbNwkCtx.is_factory_new != 0;
}

bool zb_isDeviceJoinedNwk(void)
{
	return g_zbNwkCtx.joined != 0;
}

bool zb_getMacAssocPermit(void)
{
#if ZB_ROUTER_ROLE
	return g_zbMacPib.associationPermit != 0;
#else
	return FALSE;
#endif
}

void zb_nldeDataDiscoverRouteSet(bool enable)
{
	g_zbNwkCtx.discoverRoute = enable ? 1 : 0;
}

bool zb_nldeDataDiscoverRouteGet(void)
{
	return g_zbNwkCtx.discoverRoute != 0;
}

void zb_apsExtPanidSet(extPANId_t panId)
{
	ZB_EXTPANID_COPY(aps_ib.aps_use_ext_panid, panId);
}

aps_status_t zb_apsChannelMaskSet(uint32_t mask)
{
	return apsSetChnMsk(mask);
}

uint32_t zb_apsChannelMaskGet(void)
{
	return aps_ib.aps_channel_mask;
}

device_type_t zb_getDeviceType(void)
{
#if ZB_COORDINATOR_ROLE
	return DEVICE_TYPE_COORDINATOR;
#elif ZB_ROUTER_ROLE
	return DEVICE_TYPE_ROUTER;
#else
	return DEVICE_TYPE_END_DEVICE;
#endif
}

void zb_getLocalExtAddr(addrExt_t extAddr)
{
	memcpy(extAddr, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
}

uint16_t zb_getLocalShortAddr(void)
{
	return g_zbMacPib.shortAddress;
}

uint16_t zb_getParentShortAddr(void)
{
	return zb_NeighborParentShortAddrGet();
}

uint8_t zb_getNwkAddrByExtAddr(addrExt_t extAddr, uint16_t *nwkAddr)
{
	uint16_t idx;

	/* The address map reports 0 for found, 0xFF for not found. */
	return (zb_ShortAddrByExtAddr(nwkAddr, extAddr, &idx) == 0) ? 0x00 : 0xFF;
}

uint8_t zb_getExtAddrByNwkAddr(uint16_t nwkAddr, addrExt_t extAddr)
{
	uint16_t idx;

	return (zb_ExtAddrByShortAddr(nwkAddr, extAddr, &idx) == 0) ? 0x00 : 0xFF;
}

void zb_nlmeSetLinkStsPeriod(uint8_t periodInSec)
{
#if ZB_ROUTER_ROLE
	g_zbNIB.linkStatusPeriod = periodInSec;
#else
	(void)periodInSec;
#endif
}

/* Poll rate of an end device. Polling is started and stopped by ZDO, which
 * also keeps the attribute; zb_af_set_syn_rate has no status, so the checks
 * that give a status are made here. */
uint8_t zb_setPollRate(uint32_t newRate)
{
#if ZB_ED_ROLE
	if (!g_zbNwkCtx.joined) {
		return ZDO_NOT_PERMITTED;
	}
	if (newRate != 0 && g_zbNIB.capabilityInfo.rcvOnWhenIdle) {
		return ZDO_NOT_SUPPORTED;
	}
	zdo_af_set_syn_rate(newRate);
	return ZDO_SUCCESS;
#else
	(void)newRate;
	return RET_ILLEGAL_REQUEST;
#endif
}

uint32_t zb_getPollRate(void)
{
#if ZB_ED_ROLE
	/* The period that runs: the poll after a join does not use the
	 * attribute. */
	return g_zbNwkCtx.joined ? zdo_pollPeriod() : 0;
#else
	return 0;
#endif
}

uint8_t zb_endDeviceSyncReq(void)
{
#if ZB_ED_ROLE
	nlme_sync_req_t req;

	if (!g_zbNwkCtx.joined) {
		return ZDO_NOT_PERMITTED;
	}
	memset(&req, 0, sizeof req);
	req.track = FALSE;
	return zbi_nwkRequest(NWK_NLME_SYNC_REQ, &req, sizeof req);
#else
	return RET_ILLEGAL_REQUEST;
#endif
}

/* ---- network functions (zbapi.md 4) ------------------------------------- */

uint8_t zb_nwkFormation(uint32_t scanChannels, uint8_t scanDuration)
{
#if ZB_ROUTER_ROLE
	return zdo_nwkFormationStart(scanChannels, scanDuration);
#else
	(void)scanChannels;
	(void)scanDuration;
	return RET_ILLEGAL_REQUEST;
#endif
}

uint8_t zb_routerStart(void)
{
#if ZB_ROUTER_ROLE
	return zdo_nwkRouterStart();
#else
	return RET_ILLEGAL_REQUEST;
#endif
}

uint8_t zb_nwkDiscovery(uint32_t scanChannels, uint8_t scanDuration, nwkDiscoveryUserCb_t cb)
{
#if ZB_COORDINATOR_ROLE
	(void)scanChannels;
	(void)scanDuration;
	(void)cb;
	return RET_ILLEGAL_REQUEST;
#else
	nlme_nwkDisc_req_t req;

	memset(&req, 0, sizeof req);
	req.scanChannels = scanChannels;
	req.scanDuration = scanDuration;
	return zdo_nwkDiscoveryStart(&req, cb);
#endif
}

void zb_nwkDiscoveryStop(void)
{
#if !ZB_COORDINATOR_ROLE
	zdo_nwkDiscoveryStop();
#endif
}

uint8_t zb_assocJoinReq(void)
{
#if ZB_COORDINATOR_ROLE
	return RET_ILLEGAL_REQUEST;
#else
	return zdo_nwkAssocJoinStart();
#endif
}

uint8_t zb_rejoinReq(uint32_t scanChannels, uint8_t scanDuration)
{
#if ZB_COORDINATOR_ROLE
	(void)scanChannels;
	(void)scanDuration;
	return RET_ILLEGAL_REQUEST;
#else
	return zdo_nwkRejoinStart(scanChannels, scanDuration);
#endif
}

uint8_t zb_rejoinReqWithBackOff(uint32_t scanChannels, uint8_t scanDuration)
{
#if ZB_COORDINATOR_ROLE
	(void)scanChannels;
	(void)scanDuration;
	return RET_ILLEGAL_REQUEST;
#else
	return zdo_nwkRejoinWithBackOff(scanChannels, scanDuration);
#endif
}

uint8_t zb_directJoinReq(uint32_t scanChannels, uint8_t scanDuration)
{
#if ZB_COORDINATOR_ROLE
	(void)scanChannels;
	(void)scanDuration;
	return RET_ILLEGAL_REQUEST;
#else
	return zdo_nwkDirectJoinStart(scanChannels, scanDuration);
#endif
}

uint8_t zb_nwkDirectJoinAccept(nlme_directJoin_req_t *pReq)
{
#if ZB_ROUTER_ROLE
	return zdo_nwkDirectJoinAccept(pReq);
#else
	(void)pReq;
	return RET_ILLEGAL_REQUEST;
#endif
}

/* Secured or unsecured rejoin. A secured rejoin leaves the device
 * authenticated only when a security level is in force. */
void zb_rejoinSecModeSet(uint8_t mode)
{
	if (mode == REJOIN_SECURITY) {
		aps_ib.aps_use_insecure_join = 0;
		aps_ib.aps_authenticated = (ss_ib.securityLevel != 0) ? 1 : 0;
	} else {
		aps_ib.aps_use_insecure_join = 1;
		aps_ib.aps_authenticated = 0;
	}
}

uint8_t zb_nlmePermitJoiningRequest(uint8_t permitDuration)
{
#if ZB_ROUTER_ROLE
	nlme_permitJoining_req_t req;

	memset(&req, 0, sizeof req);
	req.permitDuration = permitDuration;
	return zbi_nwkRequest(NWK_NLME_PERMIT_JOINING_REQ, &req, sizeof req);
#else
	(void)permitDuration;
	return RET_ILLEGAL_REQUEST;
#endif
}

uint8_t zb_routeDiscReq(nlme_routeDisc_req_t *pRouteDiscReq)
{
#if ZB_ROUTER_ROLE
	return zbi_nwkRequest(NWK_NLME_ROUTE_DISCOVERY_REQ, pRouteDiscReq, sizeof *pRouteDiscReq);
#else
	(void)pRouteDiscReq;
	return RET_ILLEGAL_REQUEST;
#endif
}

uint8_t zb_nlmeLeaveReq(nlme_leave_req_t *pLeaveReq)
{
	return zbi_nwkRequest(NWK_NLME_LEAVE_REQ, pLeaveReq, sizeof *pLeaveReq);
}

bool zb_isUnderRejoinMode(void)
{
	/* TRUE while a rejoin attempt is being scanned or sent. The back-off
	 * waits between attempts are kept in ZDO and are not visible here. */
	return g_zbNwkCtx.state == NLME_STATE_REJOIN;
}

/* ---- joins and fixed networks (zbapi.md 4) ------------------------------ */

void zb_joinAFixedNetwork(uint8_t channel, uint16_t panId, uint16_t shortAddr, uint8_t *extPanId, uint8_t *nwkKey,
			  uint8_t *tcAddr)
{
	zb_MacChannelSet(channel);
	g_zbMacPib.phyChannelCur = channel;
	g_zbMacPib.panId = panId;
	g_zbNIB.panId = panId;
	g_zbMacPib.shortAddress = shortAddr;
	g_zbNIB.nwkAddr = shortAddr;
	ZB_EXTPANID_COPY(g_zbNIB.extPANId, extPanId);
	ss_nwkKeyStore(nwkKey);
	zb_deviceFactoryNewSet(FALSE);
	if (tcAddr != NULL) {
		memcpy(ss_ib.trust_center_address, tcAddr, EXT_ADDR_LEN);
	}
}

void zb_extPanIdRejoin(extPANId_t extPanId)
{
	ZB_EXTPANID_COPY(aps_ib.aps_use_ext_panid, extPanId);
	zb_deviceFactoryNewSet(FALSE);
	zb_rejoinSecModeSet(REJOIN_INSECURITY);
	(void)zdo_nwkRejoinStart(aps_ib.aps_channel_mask,
				 zdo_cfg_attributes.config_nwk_scan_duration);
}

bool zb_bindingTblSearched(uint16_t clusterID, uint8_t srcEp)
{
	uint8_t i;

	for (i = 0; i < APS_BINDING_TABLE_SIZE; i++) {
		const aps_binding_entry_t *e = &g_apsBindingTbl[i];

		if (e->used && e->clusterId == clusterID && e->srcEp == srcEp) {
			return TRUE;
		}
	}
	return FALSE;
}

/* ---- callbacks (zbapi.md 5) --------------------------------------------- */

void zb_macCbRegister(mac_appIndCb_t *cb)
{
	mac_appIndCbRegister(cb);
}

void zb_zdoCbRegister(zdo_appIndCb_t *cb)
{
	zdo_zdpCbTblRegister(cb);
}
