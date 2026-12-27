/* SPDX-License-Identifier: Apache-2.0 */
/* ZDO leaving and forgetting devices (zdo.md 4.10), NWK status (4.12), end
 * device polling and parent loss (4.11), and the sync confirm. Who defines
 * what: zdo_int.h. The leave, status and sync handlers take the buffer of the
 * NLME confirm or indication; each path frees it or hands it on. */
#include "zbi.h"
#include "zb_task_queue.h"
#include "zdo_int.h"
#include "drv_nv.h"
#include "ev.h"
#include "ev_timer.h"

/* Delay between the leave confirm and the end of the membership (zdo.md 4.10).
 * Routers and coordinators wait four passive acknowledgement timeouts. */
#define LEAVE_DELAY_ED_MS   200u
#define LEAVE_RETRY_MS      1000
#define LEAVE_DELAY_RC_MULT 4u

#define ZDO_CHANNEL_MIN      11u
#define ZDO_CHANNEL_MAX      26u
/* Many-to-one destination of a route discovery (nwk-routing). */
#define ZDO_MANY_TO_ONE_ADDR 0xFFFCu

#if ZB_ED_ROLE
static ev_timer_event_t pollEvt; /* end device poll period */
static uint8_t parentFails;
#endif
static ev_timer_event_t *leaveEvt; /* end of the membership after a leave */
static bool leaveRejoin;           /* the leave being finished asks for rejoin */
static bool leaveRetrying;         /* its rejoin has not started yet */
static bool leaveOwed;             /* the pool gave no timer for the end */

/* The mask of the channel the device is on; 0 when it is out of range. */
static uint32_t ownChannelMask(void)
{
	uint8_t ch = g_zbMacPib.phyChannelCur;

	if (ch < ZDO_CHANNEL_MIN || ch > ZDO_CHANNEL_MAX) {
		return 0;
	}
	return (uint32_t)1 << ch;
}

/* ---- many-to-one route discovery (zdo.md 4.2, 4.12) ---------------------- */

#if ZB_COORDINATOR_ROLE
/* NLME-ROUTE-DISCOVERY.request towards 0xFFFC from a concentrator. The
 * confirm goes to zdo_nlmeRouteDiscCnf. */
void zdo_manyToOneStart(void)
{
	nlme_routeDisc_req_t req;

	if (!g_zbNIB.isConcentrator) {
		return;
	}
	memset(&req, 0, sizeof req);
	req.dstAddr = ZDO_MANY_TO_ONE_ADDR;
	req.dstAddrMode = ZB_ADDR_NO_ADDR;
	req.radius = g_zbNIB.concentratorRadius;
	req.noRouteCache = (NWK_ROUTE_RECORD_TABLE_SIZE == 0);
	(void)zbi_nwkRequest(NWK_NLME_ROUTE_DISCOVERY_REQ, &req, sizeof req);
}
#endif

/* ---- end device polling (zdo.md 4.11) ------------------------------------ */

#if ZB_ED_ROLE
/* One poll: NLME-SYNC.request with track FALSE. A period without a buffer is
 * skipped; the next period tries again. */
static int pollTick(void *arg)
{
	zb_buf_t *b;
	nlme_sync_req_t req;

	(void)arg;
	b = zb_buf_allocate();
	if (b == NULL) {
		return 0;
	}
	memset(&req, 0, sizeof req);
	req.track = FALSE;
	memcpy(b->buf, &req, sizeof req);
	if (zb_PrimitivePost(ZB_Q_HIGH2NWK, NWK_NLME_SYNC_REQ, b) != ZB_RET_OK) {
		zb_buf_free(b);
	}
	return 0; /* repeat with the same period */
}
#endif

/* Starts polling every periodMs; 0 stops it. Only end devices poll. The
 * attribute setter and the start after join are the callers' decision. */
void zdo_pollStart(uint32_t periodMs)
{
#if ZB_ED_ROLE
	if (periodMs == 0) {
		zdo_pollStop();
		return;
	}
	ev_unon_timer(&pollEvt);
	pollEvt.cb = pollTick;
	pollEvt.data = NULL;
	ev_on_timer(&pollEvt, periodMs);
#else
	(void)periodMs;
#endif
}

uint32_t zdo_pollPeriod(void)
{
#if ZB_ED_ROLE
	return ev_timer_exist(&pollEvt) ? pollEvt.period : 0;
#else
	return 0;
#endif
}

ev_timer_event_t *zdo_pollTimerGet(void)
{
#if ZB_ED_ROLE
	return ev_timer_exist(&pollEvt) ? &pollEvt : NULL;
#else
	return NULL;
#endif
}

void zdo_pollStop(void)
{
	/* Harmless when polling is not running. */
#if ZB_ED_ROLE
	ev_unon_timer(&pollEvt);
#endif
}

/* ---- parent link failures (zdo.md 4.11) ---------------------------------- */

/* Counts a parent failure. At the threshold, with BDB idle, polling stops and
 * a direct join starts on the current channel. */
void zdo_parentFailure(void)
{
#if ZB_ED_ROLE
	uint8_t threshold = zdo_cfg_attributes.config_parent_link_retry_threshold;
	uint32_t mask = ownChannelMask();

	if (parentFails != 0xFFu) {
		parentFails++;
	}
	if (threshold == 0 || parentFails < threshold || !bdb_isIdle() || mask == 0) {
		return;
	}
	/* When the join cannot start, polling goes on and the next failure
	 * tries again. */
	if (zdo_nwkDirectJoinStart(mask, zdo_cfg_attributes.config_nwk_scan_duration) !=
	    ZDO_SUCCESS) {
		return;
	}
	zdo_pollStop();
	parentFails = 0;
#endif
}

void zdo_parentOk(void)
{
#if ZB_ED_ROLE
	parentFails = 0;
#endif
}

#if ZB_ED_ROLE
/* NLME-SYNC.confirm: the application callback, and the count of parent
 * failures is cleared unless the poll failed for channel access or no ack. */
void zdo_nlmeSyncCnf(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	nlme_sync_cnf_t cnf;

	memcpy(&cnf, b->buf, sizeof cnf);
	if (cnf.status != MAC_STA_CHANNEL_ACCESS_FAILURE && cnf.status != MAC_STA_NO_ACK) {
		zdo_parentOk();
	}
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdoNlmeSyncCnfCb != NULL) {
		zdoAppIndCbLst->zdoNlmeSyncCnfCb((nlme_sync_cnf_t *)b->buf);
	}
	zb_buf_free(b);
}
#endif

/* ---- forgetting a device (zdo.md 4.10) ----------------------------------- */

void zdo_nlmeForgetDev(addrExt_t nodeIeeeAddr, bool rejoin)
{
	addrExt_t ext;
	uint16_t shortAddr = 0;
	uint16_t idx = 0;

	memcpy(ext, nodeIeeeAddr, EXT_ADDR_LEN);
#if ZB_COORDINATOR_ROLE
	if (!rejoin) {
		/* Done even when the address is otherwise unknown. */
		(void)ss_devKeyPairDelete(ext);
	}
#endif
	/* zb_ShortAddrByExtAddr returns 0 when the address is in the map. */
	if (zb_ShortAddrByExtAddr(&shortAddr, ext, &idx) != 0) {
		return;
	}
	if (!rejoin) {
		aps_bindingTblEntryDelByDstExtAddr(ext);
	}
#if ZB_ROUTER_ROLE
	nwk_routeForget(shortAddr);
#if ZB_COORDINATOR_ROLE
	nwk_routeRecordForget(shortAddr);
#endif
#endif
	/* Neighbour entry, its NV record and the address map entry. */
	nwk_deviceForget(ext);
}

/* ---- leaving (zdo.md 4.10) ----------------------------------------------- */

/* The delay after a leave confirm, in milliseconds. */
static uint32_t leaveDelayMs(void)
{
#if ZB_ROUTER_ROLE
	/* The NIB value is in microseconds. */
	return LEAVE_DELAY_RC_MULT * (g_zbNIB.passiveAckTimeout / 1000u);
#else
	return LEAVE_DELAY_ED_MS;
#endif
}

/* Leave without rejoin, finished: NV erased, the frame counter kept, then the
 * application is told through touchlink and the leave callback. */
static void leaveFinishWithoutRejoin(void)
{
	nlme_leave_cnf_t cnf;

	/* The outgoing frame counter is saved again after the erase, so that it
	 * survives in NV (zdo.md 4.10). */
	(void)nv_resetToFactoryNew();
	zb_reset();
	if (nv_nwkFrameCountSaveToFlash(ss_ib.outgoingFrameCounter) == NV_SUCC) {
		ss_ib.prevOutgoingFrameCounter = ss_ib.outgoingFrameCounter;
	}
	zdo_ssInfoSaveToFlash();
	ZB_SET_USER_STATE(NLME_IDLE);

	memset(&cnf, 0, sizeof cnf);
	if (zdoTouchLinkCb != NULL && zdoTouchLinkCb->attrClearCb != NULL) {
		zdoTouchLinkCb->attrClearCb();
	}
	if (zdoTouchLinkCb != NULL && zdoTouchLinkCb->leaveCnfCb != NULL &&
	    zdoTouchLinkCb->leaveCnfCb(&cnf)) {
		return; /* touchlink takes over; zdpLeaveCnfCb is not fired */
	}
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpLeaveCnfCb != NULL) {
		zdoAppIndCbLst->zdpLeaveCnfCb(&cnf);
	}
}

/* End of the membership. With rejoin, a single rejoin on the current channel.
 * While it cannot start (no buffer, an NLME request still in flight) it is tried
 * again: the network data is not given up for that. */
static int leaveEndRun(void)
{
	uint32_t mask = ownChannelMask();

	if (!leaveRetrying) {
		g_zbNwkCtx.joined = FALSE;
		if (!leaveRejoin) {
			leaveFinishWithoutRejoin();
			return -1;
		}
	} else if (g_zbNwkCtx.joined) {
		return -1; /* the application has joined meanwhile */
	}
	if (ZB_IS_64BIT_ADDR_ZERO(g_zbNIB.extPANId) &&
	    ZB_IS_64BIT_ADDR_ZERO(aps_ib.aps_use_ext_panid)) {
		/* There is no network to come back to. */
		if (!leaveRetrying) {
			leaveFinishWithoutRejoin();
		}
		return -1;
	}
	if (mask == 0) {
		mask = aps_ib.aps_channel_mask;
	}
	/* The leave is over: frames are received again, the response of the
	 * rejoin among them. A join that is under way keeps its state. */
	if (g_zbNwkCtx.user_state == NLME_LEAVING) {
		ZB_SET_USER_STATE(NLME_IDLE);
	}
	if (zdo_nwkRejoinStart(mask, zdo_cfg_attributes.config_nwk_scan_duration) == ZDO_SUCCESS) {
		return -1;
	}
	leaveRetrying = TRUE;
	return LEAVE_RETRY_MS;
}

static int leaveEnd(void *arg)
{
	(void)arg;
	return zbi_timerNext(&leaveEvt, leaveEndRun());
}

void zdo_leaveSecondTick(void)
{
	if (leaveOwed) {
		leaveOwed = !zbi_timerStart(&leaveEvt, leaveEnd, leaveDelayMs());
	}
}

/* NLME-LEAVE.confirm. For this device: stop the manager and polling, and end
 * the membership after the delay. For another device: forget it unless the
 * command got through. */
void zdo_nlmeLeaveCnf(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	nlme_leave_cnf_t cnf;
	bool rejoin = b->hdr.leaveRejoin != 0;
	bool own;

	memcpy(&cnf, b->buf, sizeof cnf);
	own = ZB_IS_64BIT_ADDR_ZERO(cnf.deviceAddr) ||
	      ZB_64BIT_ADDR_CMP(cnf.deviceAddr, NIB_IEEE_ADDRESS());

	if (!own) {
		if (cnf.status != NWK_STATUS_SUCCESS && cnf.status != MAC_STA_FRAME_PENDING) {
			zdo_nlmeForgetDev(cnf.deviceAddr, rejoin);
		}
		zb_buf_free(b);
		return;
	}

	ZB_SET_USER_STATE(NLME_LEAVING);
	zdo_mgrAbort();
	zdo_pollStop();
	leaveRejoin = rejoin;
	leaveRetrying = FALSE;
	leaveOwed = !zbi_timerStart(&leaveEvt, leaveEnd, leaveDelayMs());
	zb_buf_free(b);
}

/* NLME-LEAVE.indication: another device left. A router that is not the Trust
 * Center reports a child that left without rejoin (ss_childLeft checks that a
 * Trust Center is known). The device is forgotten, then the application is
 * told. */
void zdo_nlmeLeaveInd(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	nlme_leave_ind_t ind;
	addrExt_t ext;

	memcpy(&ind, b->buf, sizeof ind);
	memcpy(ext, ind.deviceAddr, EXT_ADDR_LEN);
#if ZB_ED_ROLE
	if (ZB_IS_64BIT_ADDR_ZERO(ext)) {
		/* The parent left. The application is told first; then, unless
		 * it started something itself, another parent is looked for. */
		if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpLeaveIndCb != NULL) {
			zdoAppIndCbLst->zdpLeaveIndCb(&ind);
		}
		zb_buf_free(b);
		zdo_pollStop();
		if (ownChannelMask() != 0) {
			(void)zdo_nwkRejoinStart(ownChannelMask(),
						 zdo_cfg_attributes.config_nwk_scan_duration);
		}
		return;
	}
#endif
#if ZB_ROUTER_ROLE && !ZB_COORDINATOR_ROLE
	{
		uint16_t shortAddr = 0;
		uint16_t idx = 0;

		/* NWK reports the leave of any neighbour; the Trust Center is told
		 * of a child only (R22 4.6.3.6). */
		const zb_normal_neighbor_entry_t *e = nwk_neTblGetByExtAddr(ext);
		bool child = e != NULL && (e->relationship == NEIGHBOR_IS_CHILD ||
					   e->relationship == NEIGHBOR_IS_UNAUTH_CHILD);

		if (child && !ind.rejoin && zb_ShortAddrByExtAddr(&shortAddr, ext, &idx) == 0) {
			ss_childLeft(ext, shortAddr);
		}
	}
#endif
	zdo_nlmeForgetDev(ext, ind.rejoin);
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpLeaveIndCb != NULL) {
		zdoAppIndCbLst->zdpLeaveIndCb(&ind);
	}
	zb_buf_free(b);
}

/* Remove-Device for this device (ss.md 8.4): an NLME-LEAVE for the own
 * address, without children and without rejoin. */
void zdo_ssLeaveSelf(void)
{
	nlme_leave_req_t req;

	memset(&req, 0, sizeof req);
	memcpy(req.deviceAddr, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
	req.removeChildren = FALSE;
	req.rejoin = FALSE;
	(void)zbi_nwkRequest(NWK_NLME_LEAVE_REQ, &req, sizeof req);
}

/* Trust Center: a child of a router left (ss.md 8.8). The device is forgotten
 * as a leave without rejoin, and the application is told. */
void zdo_ssDeviceLeft(const uint8_t *extAddr, uint16_t shortAddr)
{
	nlme_leave_ind_t ind;

	(void)shortAddr;
	memset(&ind, 0, sizeof ind);
	memcpy(ind.deviceAddr, extAddr, EXT_ADDR_LEN);
	ind.rejoin = FALSE;
	zdo_nlmeForgetDev(ind.deviceAddr, FALSE);
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpLeaveIndCb != NULL) {
		zdoAppIndCbLst->zdpLeaveIndCb(&ind);
	}
}

/* ---- NWK status (zdo.md 4.12) -------------------------------------------- */

/* NLME-NWK-STATUS.indication. The statuses that ZDO acts on are listed here;
 * the others are left to NWK. The status for a new own address (0x10) needs
 * nothing: NWK calls zdo_ownAddrChanged before it posts this indication. */
void zdo_nlmeStatusInd(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	nlme_nwkStatus_ind_t ind;
	zdo_nwk_status_ind_t cbInd;

	memcpy(&ind, b->buf, sizeof ind);
	switch (ind.status) {
#if ZB_ED_ROLE
	case NWK_COMMAND_STATUS_PARENT_LINK_FAILURE:
		zdo_parentFailure();
		break;
#endif
	case NWK_COMMAND_STATUS_BAD_FRAME_COUNTER:
	case NWK_COMMAND_STATUS_BAD_KEY_SEQUENCE_NUMBER:
		if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->nwkStatusIndCb != NULL) {
			cbInd.shortAddr = ind.nwkAddr;
			cbInd.status = ind.status;
			zdoAppIndCbLst->nwkStatusIndCb(&cbInd);
		}
		break;
#if ZB_ROUTER_ROLE
	case NWK_COMMAND_STATUS_ADDRESS_CONFLICT:
		/* NWK reads the address from the buffer and frees it. */
		zbi_put16(b->buf, ind.nwkAddr);
		zb_NwkStatusAddrConflictInd(b);
		return;
#endif
	case NWK_COMMAND_STATUS_PAN_IDENTIFIER_UPDATE:
		zb_info_save(NULL);
		break;
#if ZB_COORDINATOR_ROLE
	case NWK_COMMAND_STATUS_SOURCE_ROUTE_FAILURE:
		if (g_zbNIB.isConcentrator) {
			nwk_routeRecordForget(ind.nwkAddr);
			zdo_manyToOneStart();
		}
		break;
	case NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE:
		if (g_zbNIB.isConcentrator) {
			zdo_manyToOneStart();
		}
		break;
#endif
	default:
		break;
	}
	zb_buf_free(b);
}
