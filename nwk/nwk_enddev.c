/* SPDX-License-Identifier: Apache-2.0 */
/* End device side of the parent (nwk-join.md 9; nwk-frames.md 3.12, 5.2):
 * NLME-SYNC, poll confirms, end device timeout request and response,
 * keepalive, automatic polls after own data, and the indication of a lost
 * parent. The router role only answers timeout requests.
 *
 * Polls are MLME-POLL requests to the parent. The buffer header carries what
 * the poll is for, because the MAC keeps the header for its confirm. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "ev_timer.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

/* Purpose of a poll, in the header of its buffer. */
#define EDPOLL_OTHER     0x30 /* frame pending, automatic, plain */
#define EDPOLL_SYNC      0x31 /* NLME-SYNC.request */
#define EDPOLL_KEEPALIVE 0x32 /* keepalive by data poll */
#define EDPOLL_RSP       0x33 /* response to a timeout request, sleepy device */

#if ZB_ED_ROLE

/* Smallest period of a timer, in ms. */
#define ED_TIMER_MIN_MS 1u

/* Time of macResponseWaitTime (respWaitTime x 15.36 ms). */
static uint32_t respWaitMs(void)
{
	uint32_t ms = ((uint32_t)g_zbMacPib.respWaitTime * 15360u) / 1000u;

	return (ms == 0) ? ED_TIMER_MIN_MS : ms;
}

/* Address of the parent, or ZBI_ADDR_NONE. */
static uint16_t parentShort(void)
{
	if (nwk_parentGet() == NULL) {
		return ZBI_ADDR_NONE;
	}
	return zb_NeighborParentShortAddrGet();
}

/* Turns buf into a poll of the parent for purpose and hands it to the MAC.
 * FALSE: the MAC did not take it; buf is still the caller's. */
static bool edPollPost(zb_buf_t *buf, uint8_t purpose)
{
	mac_mlme_poll_req_t req;

	memset(&req, 0, sizeof req);
	req.coordPanId = g_zbMacPib.panId;
	req.coordAddrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	req.coordAddr.shortAddr = parentShort();
	memcpy(buf->buf, &req, sizeof req);
	buf->hdr.handle = purpose;
	return zb_MacPollRequest(buf) == ZB_RET_OK;
}

/* A poll of the parent in a new buffer. */
static bool edPollSend(uint8_t purpose)
{
	zb_buf_t *buf;

	if (parentShort() == ZBI_ADDR_NONE) {
		return FALSE;
	}
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return FALSE;
	}
	if (!edPollPost(buf, purpose)) {
		zb_buf_free(buf);
		return FALSE;
	}
	return TRUE;
}

/* Lost parent: NLME-NWK-STATUS.indication 0x09 with the parent's address.
 * Used for a failed keepalive too (nwk-join.md 9.2). */
void nwk_parentLinkFailed(void)
{
	zb_buf_t *buf;
	uint16_t parent = parentShort();

	if (parent == ZBI_ADDR_NONE) {
		return;
	}
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return;
	}
	zb_NwkNlmeNwkStatusInd(buf, parent, NWK_COMMAND_STATUS_PARENT_LINK_FAILURE);
}

/* Frame pending in a received frame: one more data poll. */
void nwk_pollNow(void)
{
	(void)edPollSend(EDPOLL_OTHER);
}

/* ---- keepalive and response state (nwk-join.md 9.2) ------------------ */

static ev_timer_event_t kaTimer;   /* keepalive period */
static ev_timer_event_t rspTimer;  /* macResponseWaitTime after a request */
static ev_timer_event_t autoTimer; /* automatic polls after own data */

static bool kaOn;         /* keepalive running */
static uint8_t kaEnum;         /* requested timeout the keepalive follows */
static bool rspWait;      /* a timeout request awaits its response */
static bool rspKeepalive; /* ...and that request is a keepalive */
static uint8_t sentEnum;       /* last timeout request sent */
static uint8_t sentCfg;
static uint8_t autoLeft; /* automatic polls still to send */

static void edTimeoutReqSend(uint8_t reqEnum, uint8_t cfg, bool keepalive);

static uint32_t kaPeriodMs(uint8_t reqEnum)
{
	/* One third of the timeout (nwk-join.md 9.2). */
	return (uint32_t)REQUESTED_TIMEOUT_VALUE_GET(reqEnum) * 1000u / 3u;
}

/* The decision on a timeout request without a response. The response poll
 * of a sleepy device decides at its confirm. */
static void rspDecide(void)
{
	rspWait = FALSE;
	if (rspKeepalive) {
		nwk_parentLinkFailed();
	}
}

static int rspCb(void *data)
{
	(void)data;
	if (!rspWait) {
		return -1;
	}
	if (!g_zbMacPib.rxOnWhenIdle && edPollSend(EDPOLL_RSP)) {
		return -1;
	}
	rspDecide();
	return -1;
}

static int kaCb(void *data)
{
	(void)data;
	if (!kaOn || !g_zbNwkCtx.joined) {
		kaOn = FALSE;
		return -1;
	}
	if (g_zbNIB.parentInfo & MAC_DATA_POLL_KEEPALIVE_BIT) {
		(void)edPollSend(EDPOLL_KEEPALIVE);
	} else if (g_zbNIB.parentInfo & END_DEV_TIMEOUT_REQ_KEEPALIVE_BIT) {
		edTimeoutReqSend(kaEnum, 0, TRUE);
	} else {
		kaOn = FALSE;
		return -1;
	}
	return (int)kaPeriodMs(kaEnum);
}

/* Keepalive with the timeout that was requested. The parent's parentInfo
 * decides the method when the period comes. */
static void kaStart(uint8_t reqEnum)
{
	uint32_t ms = kaPeriodMs(reqEnum);

	if (ms == 0) {
		ms = 1;
	}
	nwk_timerStop(&kaTimer);
	kaTimer.cb = kaCb;
	kaEnum = reqEnum;
	kaOn = TRUE;
	ev_on_timer(&kaTimer, ms);
}

/* Timeout request to the parent (nwk-join.md 9.2). Keepalive requests are
 * the only ones whose failure counts. */
static void edTimeoutReqSend(uint8_t reqEnum, uint8_t cfg, bool keepalive)
{
	nwkCmd_t cmd;
	nwk_frame_t f;
	zb_normal_neighbor_entry_t *p = nwk_parentGet();
	uint16_t parent = parentShort();
	uint8_t ext[EXT_ADDR_LEN];

	if (p == NULL || parent == ZBI_ADDR_NONE) {
		return;
	}
	nwk_nbExt(p, ext);
	nwk_cmdClear(&cmd, NWK_CMD_ENDDEVTIMEOUT_REQUEST);
	cmd.endDevTimeoutReq.reqTimeoutEnum = reqEnum;
	cmd.endDevTimeoutReq.endDevCfg = cfg;

	if (!nwk_cmdNew(&f, parent, 1, ext, &cmd, NWK_INTERNAL_ENDDEVTIMEOUT_REQ_CMD_HANDLE)) {
		return;
	}
	sentEnum = reqEnum;
	sentCfg = cfg;
	rspKeepalive = keepalive;
	nwk_frameTransmit(&f, parent);
}

void nwkEndDevTimeoutReqSend(reqTimeoutEnum_t reqTimeoutEnum, uint8_t endDevCfg)
{
	edTimeoutReqSend((uint8_t)reqTimeoutEnum, endDevCfg, FALSE);
}

void keepaliveMsgSendStop(void)
{
	kaOn = FALSE;
	nwk_timerStop(&kaTimer);
	rspWait = FALSE;
	nwk_timerStop(&rspTimer);
}

/* Result of a timeout request's MCPS confirm. */
static void edTimeoutReqResult(uint8_t status)
{
	if (status == MAC_STA_NO_ACK) {
		rspWait = FALSE;
		nwk_timerStop(&rspTimer);
		nwk_parentLinkFailed();
		return;
	}
	if (status == MAC_SUCCESS) {
		rspWait = TRUE;
		nwk_timerStart(&rspTimer, rspCb, respWaitMs());
	}
}

/* Response from the parent (nwk-join.md 9.2): accepted only with status
 * success; parentInfo is stored and the keepalive starts with the timeout
 * that was requested. */
void nwk_edTimeoutRspCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	uint8_t status = cmd->endDevTimeoutRsp.status;
	uint8_t info = cmd->endDevTimeoutRsp.parentInfo;

	if (rx->macSrc != parentShort()) {
		zb_buf_free(rx->buf);
		return;
	}
	rspWait = FALSE;
	nwk_timerStop(&rspTimer);
	if (status == TIMEOUT_RSP_STATUS_SUCCESS) {
		g_zbNIB.parentInfo = info;
		if ((!kaOn || kaEnum != sentEnum) &&
		    (info & (MAC_DATA_POLL_KEEPALIVE_BIT | END_DEV_TIMEOUT_REQ_KEEPALIVE_BIT))) {
			kaStart(sentEnum);
		}
	} else if (rspKeepalive) {
		/* Another status than success on a keepalive is a failure. The
		 * parent then uses its default timeout, so no keepalive starts. */
		nwk_parentLinkFailed();
	}
	zb_buf_free(rx->buf);
}

/* ---- automatic polls (nwk-frames.md 5.2) ------------------------------- */

static int autoCb(void *data)
{
	uint32_t ival = AUTO_QUICK_DATA_POLL_INTERVAL;

	(void)data;
	if (autoLeft == 0 || !g_zbNwkCtx.joined) {
		autoLeft = 0;
		return -1;
	}
	(void)edPollSend(EDPOLL_OTHER);
	autoLeft--;
	if (autoLeft == 0) {
		return -1;
	}
	if (ival == 0) {
		ival = 1;
	}
	return (int)ival;
}

void nwk_autoPollStart(void)
{
	if (!AUTO_QUICK_DATA_POLL_ENABLE || parentShort() == ZBI_ADDR_NONE) {
		return;
	}
	nwk_timerStop(&autoTimer);
	autoLeft = AUTO_QUICK_DATA_POLL_TIMES;
	if (autoLeft == 0) {
		return;
	}
	autoTimer.cb = autoCb;
	ev_on_timer(&autoTimer, respWaitMs());
}

/* ---- NLME-SYNC (nwk-join.md 9.3) --------------------------------------- */

void zb_NwkNlmeSyncRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_sync_req_t req;
	nlme_sync_cnf_t cnf;

	memcpy(&req, buf->buf, sizeof req);
	if (req.track || parentShort() == ZBI_ADDR_NONE) {
		cnf.status = NWK_STATUS_INVALID_PARAMETER;
	} else if (!edPollPost(buf, EDPOLL_SYNC)) {
		cnf.status = MAC_STA_NO_RESOURCES;
	} else {
		/* The poll confirm answers the request. */
		return;
	}
	memcpy(buf->buf, &cnf, sizeof cnf);
	ZB_SCHEDULE_TASK(zdo_nlmeSyncCnf, buf);
}

/* ---- poll confirms (nwk-frames.md 5.3) --------------------------------- */

void zb_MacMlmePollConfirmHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	mac_mlme_poll_conf_t c;
	nlme_sync_cnf_t cnf;
	uint8_t purpose = buf->hdr.handle;

	memcpy(&c, buf->buf, sizeof c);
	switch (purpose) {
	case EDPOLL_SYNC:
		if (c.status == MAC_STA_NO_ACK) {
			nwk_parentLinkFailed();
		}
		cnf.status = c.status;
		memcpy(buf->buf, &cnf, sizeof cnf);
		ZB_SCHEDULE_TASK(zdo_nlmeSyncCnf, buf);
		return;
	case EDPOLL_KEEPALIVE:
		if (c.status == MAC_STA_NO_ACK && kaOn) {
			nwk_parentLinkFailed();
		}
		break;
	case EDPOLL_RSP:
		if (rspWait) {
			rspDecide();
		}
		break;
	default:
		/* Automatic polls and polls of the rejoin: nothing to report. */
		break;
	}
	zb_buf_free(buf);
}

/* ---- own timeout request and its transmission (nwk-join.md 9.2) -------- */

void nwk_edTimeoutReqDone(zb_buf_t *buf, uint8_t status)
{
	edTimeoutReqResult(status);
	zb_buf_free(buf);
}

#else /* !ZB_ED_ROLE */

void nwk_edTimeoutReqDone(zb_buf_t *buf, uint8_t status)
{
	(void)status;
	zb_buf_free(buf);
}

#endif /* ZB_ED_ROLE */

#if ZB_ROUTER_ROLE
/* ---- timeout request from a child (nwk-join.md 9.1) ------------------- */

void nwk_edTimeoutReqCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	zb_normal_neighbor_entry_t *c = nwk_childGet(rx->hdr.srcAddr);
	nwkCmd_t out;
	nwk_frame_t f;
	uint8_t ext[EXT_ADDR_LEN];
	uint8_t reqEnum = cmd->endDevTimeoutReq.reqTimeoutEnum;
	uint8_t status = TIMEOUT_RSP_STATUS_SUCCESS;
	uint32_t timeout;

	if (c == NULL || c->relationship != NEIGHBOR_IS_CHILD ||
	    c->deviceType != NWK_DEVICE_TYPE_ED) {
		zb_buf_free(rx->buf);
		return;
	}
	nwk_nbExt(c, ext);
	if (reqEnum > REQTIMEOUTENUM_16384_MINUTES || cmd->endDevTimeoutReq.endDevCfg != 0) {
		status = TIMEOUT_RSP_STATUS_INCORRECT_VALUE;
	} else {
		timeout = (uint32_t)REQUESTED_TIMEOUT_VALUE_GET(reqEnum);
		c->devTimeout = timeout;
		c->timeoutCnt = timeout;
		c->endDevCfg = 0;
		c->keepaliveRcvd = TRUE;
		nwk_edTimeoutStore(ext, timeout);
	}
	zb_buf_free(rx->buf);

	nwk_cmdClear(&out, NWK_CMD_ENDDEVTIMEOUT_RESPONSE);
	out.endDevTimeoutRsp.status = status;
	out.endDevTimeoutRsp.parentInfo = (g_zbNIB.parentInfo & END_DEV_TIMEOUT_REQ_KEEPALIVE_BIT)
						  ? g_zbNIB.parentInfo
						  : MAC_DATA_POLL_KEEPALIVE_BIT;

	if (nwk_cmdNew(&f, rx->hdr.srcAddr, 1, ext, &out,
		       NWK_INTERNAL_ENDDEVTIMEOUT_RSP_CMD_HANDLE)) {
		/* Indirect when the child sleeps (nwk_frameTransmit). */
		nwk_frameTransmit(&f, rx->macSrc);
	}
}
#endif /* ZB_ROUTER_ROLE */
