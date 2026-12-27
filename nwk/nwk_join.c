/* SPDX-License-Identifier: Apache-2.0 */
/* Joining, child side (nwk-join.md 3, 12): association from the discovery
 * table, orphan join, NWK rejoin, the unsolicited rejoin response, and the
 * confirms of the procedure.
 *
 * One join runs at a time, in g_join. The request buffer is kept for the
 * confirm and carries the MAC requests of the join (scan, association); the
 * rejoin request frames are separate buffers. An association runs in state
 * NLME_STATE_IDLE, the scans in NLME_STATE_REJOIN and NLME_STATE_DIRECT_JOIN.
 * Each request gets one confirm: joinFinish() is the only place it is sent. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"
#include "aps_api.h"
#include "security_service.h"
#include "ev_timer.h"

/* Phases of the running join. */
enum {
	JP_NONE,
	JP_SCAN,      /* scan request with the request buffer */
	JP_ASSOC,     /* MLME-ASSOCIATE request with the request buffer */
	JP_REJOIN_TX, /* rejoin request frame on its way */
	JP_RSP_WAIT   /* rejoin request acknowledged, response awaited */
};

static struct {
	zb_buf_t *buf; /* request buffer, kept until the confirm */
	zb_addition_neighbor_entry_t *cand;
	uint32_t chans; /* requested channels */
	uint16_t origPan;
	uint16_t origShort;
	bool bufInMac; /* buf is with the MAC */
	bool active;
	bool abort; /* reset or leave: confirm when buf is back */
	bool tried; /* a candidate has been tried */
	uint8_t method;  /* rejoinNwk_method_t of the running join */
	uint8_t phase;
	uint8_t lastStatus; /* status of the last failed candidate */
	uint8_t scanDur;
	capability_info_t cap;
	bool secure;       /* SecurityEnable of the request */
	extPANId_t reqExt; /* extended PAN ID requested */
	uint8_t origChannel;    /* own network before a rejoin */
} _attribute_aligned_(4) g_join;

static ev_timer_event_t *g_waitEvt; /* rejoin response wait, with the data polls */
static uint32_t g_waitLeft;              /* ms of the wait behind the running period */
static uint32_t g_pollMs;                /* 0: the receiver is on, no polls */
/* Set while a timer callback runs: the callback's own timer is not stopped
 * from inside it (its return value stops it). */
static bool g_waitFiring;

static void rejoinNext(void);

/* ---- helpers ------------------------------------------------------------ */

static int joinWaitCb(void *data);

static void stopWait(void)
{
	if (!g_waitFiring) {
		zbi_timerStop(&g_waitEvt);
	}
}

/* The next period of the wait: up to the next poll or the end. */
static uint32_t waitPeriod(void)
{
	uint32_t ms = (g_pollMs != 0 && g_pollMs < g_waitLeft) ? g_pollMs : g_waitLeft;

	g_waitLeft -= ms;
	return ms;
}

static void waitTimerStart(uint32_t ms, uint32_t pollMs)
{
	stopWait();
	g_waitLeft = ms;
	g_pollMs = pollMs;
	zbi_timerStart(&g_waitEvt, joinWaitCb, waitPeriod());
}

/* macResponseWaitTime, 15.36 ms per unit, rounded up. */
static uint32_t respWaitMs(void)
{
	return ((uint32_t)g_zbMacPib.respWaitTime * 15360u + 999u) / 1000u;
}

/* Highest channel of the mask, 0 when none. */
static uint8_t chanHighest(uint32_t m)
{
	uint8_t ch;

	for (ch = ZB_MAC_CHANNEL_STOP; ch >= ZB_MAC_CHANNEL_START; ch--) {
		if (m & ((uint32_t)1 << ch)) {
			return ch;
		}
	}
	return 0;
}

/* Update ids compare with wrap-around (nwk-join.md 2). */
static bool updateOlder(uint8_t a, uint8_t b)
{
	return (int8_t)(uint8_t)(a - b) < 0;
}

/* Security of the rejoin request and response (nwk-frames.md 3.7). */
static bool joinSecure(void)
{
	return g_join.secure && nwk_keyUsable();
}

static void ownPanSet(uint16_t pan)
{
	g_zbMacPib.panId = pan;
	g_zbNIB.panId = pan;
}

static void ownShortSet(uint16_t addr)
{
	g_zbNIB.nwkAddr = addr;
	g_zbMacPib.shortAddress = addr;
}

/* ---- confirm ------------------------------------------------------------ */

/* NLME-JOIN.confirm. Ends the join: the request buffer goes to ZDO, the
 * state of the join is cleared. */
static void joinCnfPost(zb_buf_t *buf, uint8_t status, uint16_t nwkAddr, uint8_t channel, const uint8_t *extPan)
{
	nlme_join_cnf_t cnf;

	memset(&cnf, 0, sizeof cnf);
	cnf.nwkAddr = nwkAddr;
	cnf.status = status;
	cnf.activeChannel = channel;
	if (extPan != NULL) {
		memcpy(cnf.extPANId, extPan, sizeof(extPANId_t));
	}
	memcpy(buf->buf, &cnf, sizeof cnf);
	ZB_SCHEDULE_TASK(zdo_nlmeJoinCnf, buf);
}

static void joinFinish(uint8_t status, uint16_t nwkAddr, uint8_t channel, const uint8_t *extPan)
{
	zb_buf_t *buf = g_join.buf;

	stopWait();
	if (g_zbNwkCtx.state == NLME_STATE_REJOIN || g_zbNwkCtx.state == NLME_STATE_DIRECT_JOIN) {
		g_zbNwkCtx.state = NLME_STATE_IDLE;
	}
	memset(&g_join, 0, sizeof g_join);
	joinCnfPost(buf, status, nwkAddr, channel, extPan);
}

/* A failed join: the own network values as they are now. */
static void joinFail(uint8_t status)
{
	joinFinish(status, g_zbNIB.nwkAddr, 0, NULL);
}

/* ---- discovery table candidates ----------------------------------------- */

/* Eligible for a join: parent candidate (nwk-join.md 2). The extended PAN ID
 * matches when none was requested (association only). */
static bool candEligible(const zb_addition_neighbor_entry_t *e, bool rejoin)
{
	if (!e->potentialParent || e->lqi < NWK_NEIGHBORTBL_ADD_LQITHRESHOLD) {
		return FALSE;
	}
	if (!ZBI_IS_UNICAST(e->shortAddr)) {
		return FALSE;
	}
	if (rejoin) {
		return memcmp(e->extPanId, g_join.reqExt, sizeof(extPANId_t)) == 0;
	}
	if (!e->permitJoining) {
		return FALSE;
	}
	return ZB_IS_64BIT_ADDR_ZERO(g_join.reqExt) ||
	       memcmp(e->extPanId, g_join.reqExt, sizeof(extPANId_t)) == 0;
}

/* Not older than another candidate of the same network; on rejoin not older
 * than the own update id. */
static bool candUpdateOk(const zb_addition_neighbor_entry_t *e, bool rejoin)
{
	uint8_t i;
	uint8_t n = zb_AdditionNeighborTableNumGet();

	if (rejoin && updateOlder(e->nwkUpdateId, g_zbNIB.updateId)) {
		return FALSE;
	}
	for (i = 0; i < n; i++) {
		const zb_addition_neighbor_entry_t *o = zb_AdditionNeighborEntryGetFromIdx(i);

		if (o != e && memcmp(o->extPanId, e->extPanId, sizeof(extPANId_t)) == 0 &&
		    updateOlder(e->nwkUpdateId, o->nwkUpdateId)) {
			return FALSE;
		}
	}
	return TRUE;
}

/* Highest LQI among the eligible candidates. The link cost falls as the LQI
 * grows, so this takes a link of cost 3 or less before any dearer one
 * (nwk-join.md 2). */
static zb_addition_neighbor_entry_t *candBest(bool rejoin)
{
	zb_addition_neighbor_entry_t *best = NULL;
	zb_addition_neighbor_entry_t *e;
	uint8_t i;
	uint8_t n = zb_AdditionNeighborTableNumGet();

	for (i = 0; i < n; i++) {
		e = zb_AdditionNeighborEntryGetFromIdx(i);
		if (!candEligible(e, rejoin) || !candUpdateOk(e, rejoin)) {
			continue;
		}
		if (best == NULL || e->lqi > best->lqi) {
			best = e;
		}
	}
	return best;
}

/* The entry of the current parent in the discovery table, or NULL. */
static zb_addition_neighbor_entry_t *candPrevParent(void)
{
	zb_normal_neighbor_entry_t *p = nwk_parentGet();
	zb_addition_neighbor_entry_t *e;
	addrExt_t pe;
	uint16_t ps;
	uint8_t i;
	uint8_t n = zb_AdditionNeighborTableNumGet();

	if (p == NULL) {
		return NULL;
	}
	ps = nwk_nbShort(p);
	nwk_nbExt(p, pe);
	for (i = 0; i < n; i++) {
		e = zb_AdditionNeighborEntryGetFromIdx(i);
		if ((e->addrMode == ADDR_MODE_EXT &&
		     memcmp(e->extAddr, pe, sizeof(addrExt_t)) == 0) ||
		    (ZBI_IS_UNICAST(ps) && e->shortAddr == ps)) {
			return e;
		}
	}
	return NULL;
}

/* Next candidate: on rejoin the previous parent first when configured, then
 * by highest LQI (nwk-join.md 2). */
static zb_addition_neighbor_entry_t *candPick(bool rejoin)
{
	zb_addition_neighbor_entry_t *c;

	if (rejoin && PRE_PARENT_FIRST_WHEN_REJOIN) {
		c = candPrevParent();
		if (c != NULL && candEligible(c, TRUE) && candUpdateOk(c, TRUE)) {
			return c;
		}
	}
	return candBest(rejoin);
}

/* ---- scan and rejoin timers --------------------------------------------- */

static void joinPollSend(void)
{
	zb_buf_t *buf = zb_buf_allocate();
	mac_mlme_poll_req_t req __attribute__((aligned(4)));

	if (buf == NULL) {
		return;
	}
	memset(&req, 0, sizeof req);
	req.coordPanId = g_zbMacPib.panId;
	req.coordAddr.shortAddr = g_join.cand->shortAddr;
	req.coordAddrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	memcpy(buf->buf, &req, sizeof req);
	if (zb_MacPollRequest(buf) != ZB_RET_OK) {
		zb_buf_free(buf);
	}
}

/* The response wait goes on when the pool had no timer for it. */
void nwk_joinSecondTick(void)
{
	if (g_join.active && g_join.phase == JP_RSP_WAIT && g_waitEvt == NULL) {
		uint32_t ms = waitPeriod();

		(void)zbi_timerStart(&g_waitEvt, joinWaitCb, ms != 0 ? ms : 1);
	}
}

static int joinWaitCb(void *data)
{
	int again = -1;

	(void)data;
	g_waitFiring = TRUE;
	if (g_join.active && g_join.phase == JP_RSP_WAIT) {
		if (g_waitLeft != 0) {
			if (g_pollMs != 0 && !g_zbMacPib.rxOnWhenIdle) {
				joinPollSend();
			}
			again = (int)waitPeriod();
		} else {
			g_join.phase = JP_NONE;
			g_join.lastStatus = NWK_STATUS_NOT_PERMITTED;
			if (g_join.abort) {
				joinFail(NWK_STATUS_INVALID_REQUEST);
			} else {
				rejoinNext();
			}
		}
	}
	g_waitFiring = FALSE;
	return zbi_timerNext(&g_waitEvt, again);
}

/* Puts the parent into the address map and the neighbour table. ne holds
 * depth, device type and LQI. Ends the join when a table is full. */
static bool parentAdd(uint16_t shortAddr, uint8_t *ext, uint8_t deviceType, uint8_t lqi, uint8_t depth)
{
	zb_normal_neighbor_entry_t ne;
	uint16_t ref = 0;

	if (zb_NwkAddrMapAdd(shortAddr, ext, &ref) == NWK_STATUS_SUCCESS) {
		memset(&ne, 0, sizeof ne);
		ne.deviceType = deviceType;
		ne.lqi = lqi;
		ne.depth = depth;
		ne.addrmapIdx = ref;
		ne.relationship = NEIGHBOR_IS_PARENT;
		ne.rxOnWhileIdle = g_zbMacPib.rxOnWhenIdle;
		ne.outgoingCost = nwk_linkCost(&ne);
		if (zb_NeighborTableUpdate(&ne, 0) != NULL) {
			return TRUE;
		}
	}
	joinFail(NWK_STATUS_NEIGHBOR_TABLE_FULL);
	return FALSE;
}

/* Removes the old parent when another one, at shortAddr, takes its place.
 * TRUE: the parent changes. */
static bool parentReplace(zb_normal_neighbor_entry_t *prev, uint16_t shortAddr)
{
	bool changed = prev == NULL || nwk_nbShort(prev) != shortAddr;

	if (changed && prev != NULL) {
		zb_NeighborTableDelete(prev);
	}
	return changed;
}

/* The device is in the network of the candidate c, under addr, behind the
 * parent with parentExt: the values that follow, and the confirm. */
static void joinedAt(const zb_addition_neighbor_entry_t *c, const uint8_t *parentExt, uint16_t addr)
{
	uint8_t depth = (uint8_t)(c->depth + 1);

	ownShortSet(addr);
	ownPanSet(c->panId);
	memcpy(g_zbNIB.extPANId, c->extPanId, sizeof(extPANId_t));
	g_zbNIB.updateId = c->nwkUpdateId;
	g_zbNIB.depth = depth > g_zbNIB.maxDepth ? g_zbNIB.maxDepth : depth;
	g_zbMacPib.coordShortAddress = c->shortAddr;
	memcpy(g_zbMacPib.coordExtAddress, parentExt, sizeof(addrExt_t));
	ZB_SET_USER_STATE(NLME_JOINING);
	joinFinish(NWK_STATUS_SUCCESS, addr, c->logicChannel, c->extPanId);
}

/* ---- association (method 0) --------------------------------------------- */

static void assocNext(void)
{
	zb_addition_neighbor_entry_t *c;
	zb_mlme_associate_req_t r;
	capability_info_t cap;

	for (;;) {
		if (g_join.abort) {
			joinFail(NWK_STATUS_INVALID_REQUEST);
			return;
		}
		c = candPick(FALSE);
		if (c == NULL) {
			joinFail(g_join.tried ? g_join.lastStatus : NWK_STATUS_NOT_PERMITTED);
			return;
		}
		c->potentialParent = 0;
		g_join.tried = TRUE;
		g_join.cand = c;
		g_zbNwkCtx.join.pAssocJoinParent = c;

		/* The PAN, extended PAN ID and capability go to the NIB before the
		 * request; the receiver of the MAC follows the capability. */
		ownPanSet(c->panId);
		memcpy(g_zbNIB.extPANId, c->extPanId, sizeof(extPANId_t));
		g_zbNIB.capabilityInfo = g_join.cap;
		g_zbNIB.parentInfo = 0;
		g_zbMacPib.rxOnWhenIdle = g_join.cap.rcvOnWhenIdle;

		cap = g_join.cap;
#if ZB_ROUTER_ROLE
		/* Stack profile 1 network: the router joins as end device. */
		if (c->stackProfile == 1) {
			cap.devType = 0;
		}
#endif
		memset(&r, 0, sizeof r);
		r.logicalChannel = c->logicChannel;
		r.channelPage = g_zbMacPib.phyPageCur;
		r.coordPanId = c->panId;
		if (c->addrMode == ADDR_MODE_EXT) {
			r.coordAddress.addrMode = ZB_ADDR_64BIT_DEV;
			memcpy(r.coordAddress.addr.extAddr, c->extAddr, sizeof(addrExt_t));
		} else {
			r.coordAddress.addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
			r.coordAddress.addr.shortAddr = c->shortAddr;
		}
		r.capbilityInfo = cap;
		memcpy(g_join.buf->buf, &r, sizeof r);
		g_join.bufInMac = TRUE;
		g_join.phase = JP_ASSOC;
		if (zb_MacAssociateRequest(g_join.buf) == ZB_RET_OK) {
			return;
		}
		g_join.bufInMac = FALSE;
		g_join.lastStatus = MAC_STA_NO_RESOURCES;
	}
}

/* MLME-ASSOCIATE.confirm of this join: the parent is recorded (nwk-join.md
 * 3.1). */
static void assocSucceeded(const zb_mlme_associate_conf_t *c)
{
	zb_addition_neighbor_entry_t *ad = g_join.cand;
	addrExt_t pext;

	memcpy(pext, c->parentAddress, sizeof(addrExt_t));
	if (!parentAdd(ad->shortAddr, pext, ad->deviceType, ad->lqi, ad->depth)) {
		return;
	}

#if ZB_ROUTER_ROLE
	/* A router that joined a stack profile 1 network works as end device. */
	if (ad->stackProfile == 1) {
		g_zbNwkCtx.joined_pro = 1;
	}
#endif
	joinedAt(ad, c->parentAddress, c->shortAddress);
}

void zb_MacMlmeAssociateConfirmHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mlme_associate_conf_t c __attribute__((aligned(4)));

	nwk_load(&c, buf->buf, sizeof c);
	if (!g_join.active || g_join.method != NLME_REJOIN_METHOD_ASSOCIATION ||
	    g_join.phase != JP_ASSOC) {
		zb_buf_free(buf);
		return;
	}
	g_join.buf = buf;
	g_join.bufInMac = FALSE;
	g_join.phase = JP_NONE;
	if (g_join.abort) {
		joinFail(NWK_STATUS_INVALID_REQUEST);
		return;
	}
	if (c.status != MAC_SUCCESS) {
		g_join.lastStatus = c.status;
		assocNext();
		return;
	}
	assocSucceeded(&c);
}

/* ---- orphan join (method 1) --------------------------------------------- */

static void orphanDone(uint8_t status, uint32_t unscanned)
{
	uint8_t ch;
	uint8_t parentDepth = 0;
	uint16_t parentShort;
	addrExt_t parentExt;
	zb_normal_neighbor_entry_t *prev = nwk_parentGet();
	bool changed;

	if (status != MAC_SUCCESS) {
		joinFail(NWK_STATUS_NO_NETWORKS);
		return;
	}
	/* The channel of the answer: the highest requested one that was scanned
	 * (mac.md 10). It is set before anything else is sent. */
	ch = chanHighest(g_join.chans & ~unscanned);
	if (ch == 0 || g_zbMacPib.coordShortAddress == ZBI_ADDR_NONE) {
		joinFail(NWK_STATUS_NO_NETWORKS);
		return;
	}
	zb_MacChannelSet(ch);

	parentShort = g_zbMacPib.coordShortAddress;
	memcpy(parentExt, g_zbMacPib.coordExtAddress, sizeof(addrExt_t));
	if (prev != NULL && nwk_nbShort(prev) == parentShort) {
		parentDepth = prev->depth;
	}

	ownPanSet(g_zbMacPib.panId);
	ownShortSet(g_zbMacPib.shortAddress);
	if (!ZB_IS_64BIT_ADDR_ZERO(g_join.reqExt)) {
		memcpy(g_zbNIB.extPANId, g_join.reqExt, sizeof(extPANId_t));
	}

	changed = parentReplace(prev, parentShort);
	if (!parentAdd(parentShort, parentExt,
		       parentShort == 0 ? NWK_DEVICE_TYPE_COORDINATOR : NWK_DEVICE_TYPE_ROUTER, 0,
		       parentShort == 0 ? 0 : parentDepth)) {
		return;
	}
	g_zbMacPib.coordShortAddress = parentShort;
	memcpy(g_zbMacPib.coordExtAddress, parentExt, sizeof(addrExt_t));
	g_zbNwkCtx.parentIsChanged = changed ? 1 : 0;
	joinFinish(NWK_STATUS_SUCCESS, g_zbMacPib.shortAddress, ch, g_zbNIB.extPANId);
}

/* ---- NWK rejoin (method 2) ---------------------------------------------- */

/* The own network values of the wanted network, back after a failed rejoin. */
static void rejoinRestore(void)
{
	zb_MacChannelSet(g_join.origChannel);
	ownPanSet(g_join.origPan);
	ownShortSet(g_join.origShort);
}

/* Tunes to the next candidate and sends its rejoin request. Ends the join
 * when none is left. The request buffer is only used for the confirm. */
static void rejoinNext(void)
{
	for (;;) {
		zb_addition_neighbor_entry_t *c = candPick(TRUE);
		nwkCmd_t cmd;
		nwk_hdr_t h;
		nwk_frame_t f;

		if (c == NULL) {
			rejoinRestore();
			joinFail(NWK_STATUS_NOT_PERMITTED);
			return;
		}
		c->potentialParent = 0;
		g_join.tried = TRUE;
		g_join.cand = c;
		g_zbNwkCtx.join.pRejoinParent = c;

		/* Tuned to the candidate: its channel, PAN ID and coordinator
		 * addresses, parentInfo 0 (nwk-join.md 3.3). */
		zb_MacChannelSet(c->logicChannel);
		ownPanSet(c->panId);
		g_zbMacPib.coordShortAddress = c->shortAddr;
		if (c->addrMode == ADDR_MODE_EXT) {
			memcpy(g_zbMacPib.coordExtAddress, c->extAddr, sizeof(addrExt_t));
		} else {
			memset(g_zbMacPib.coordExtAddress, 0, sizeof(addrExt_t));
		}
		g_zbNIB.parentInfo = 0;

		nwk_cmdClear(&cmd, NWK_CMD_REJOIN_REQUEST);
		cmd.rejoinReq.capabilityInfo = g_join.cap;
		cmd.rejoinReq.capabilityInfo.allocAddr = 0; /* self-selected address */
		nwk_cmdHdrInit(&h, c->shortAddr, 1,
			       c->addrMode == ADDR_MODE_EXT ? c->extAddr : NULL);
		if (!nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_REJOIN_REQ_CMD_HANDLE)) {
			g_join.lastStatus = MAC_STA_NO_RESOURCES;
			continue;
		}
		f.flags = joinSecure() ? NWK_TXF_SECURE : 0;
		g_join.phase = JP_REJOIN_TX;
		nwk_frameTransmit(&f, c->shortAddr);
		return;
	}
}

static void rejoinStart(void)
{
	g_zbNwkCtx.state = NLME_STATE_REJOIN;
	g_join.origChannel = g_zbMacCtx.curChannel;
	g_join.origPan = g_zbMacPib.panId;
	g_join.origShort = g_zbNIB.nwkAddr;
	memcpy(g_zbNIB.extPANId, g_join.reqExt, sizeof(extPANId_t));
	/* Only the beacons of this scan are candidates. */
	zb_AdditionNeighborReset();
}

/* Solicited response, from the candidate during the wait (nwk-join.md 3.3). */
static void rejoinRspSolicited(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	zb_addition_neighbor_entry_t *c = g_join.cand;
	addrExt_t parentExt;
	addrExt_t ownExt;
	uint16_t newAddr = cmd->rejoinRsp.nwkAddr;
	uint16_t ref = 0;
	bool changed;

	/* Both devices are named, the sender is the candidate asked, and the
	 * protection is that of the request (R22 3.6.1.4.2). Anything else is
	 * not the answer: the wait goes on. */
	if (rx->macSrc != c->shortAddr || rx->secured != joinSecure() ||
	    !rx->hdr.frameControl.dstIEEEAddr || !rx->hdr.frameControl.srcIEEEAddr ||
	    memcmp(rx->hdr.dstIeeeAddr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) != 0 ||
	    (c->addrMode == ADDR_MODE_EXT &&
	     memcmp(rx->hdr.srcIeeeAddr, c->extAddr, sizeof(addrExt_t)) != 0)) {
		zb_buf_free(rx->buf);
		return;
	}
	/* rx->buf holds the header: taken before it is released. */
	memcpy(parentExt, rx->hdr.srcIeeeAddr, sizeof(addrExt_t));
	stopWait();
	g_join.phase = JP_NONE;
	zb_buf_free(rx->buf);

	if (cmd->rejoinRsp.rejoinStatus != 0 || !ZBI_IS_UNICAST(newAddr) || newAddr == 0) {
		g_join.lastStatus = NWK_STATUS_NOT_PERMITTED;
		if (g_join.abort) {
			joinFail(NWK_STATUS_INVALID_REQUEST);
		} else {
			rejoinNext();
		}
		return;
	}

	changed = parentReplace(nwk_parentGet(), c->shortAddr);
	if (!parentAdd(c->shortAddr, parentExt, c->deviceType, c->lqi, c->depth)) {
		return;
	}

	/* The own address in the map, then the adopted address everywhere. */
	memcpy(ownExt, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	(void)zb_NwkAddrMapAdd(newAddr, ownExt, &ref);
	g_zbNwkCtx.parentIsChanged = changed ? 1 : 0;
	joinedAt(c, parentExt, newAddr);
}

/* Unsolicited rejoin response, from the parent while joined (nwk-join.md
 * 3.4). rx->buf is consumed. */
static void rejoinRspUnsolicited(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	uint16_t newAddr = cmd->rejoinRsp.nwkAddr;
	addrExt_t ownExt;
	uint16_t ref = 0;

	if (!g_zbNwkCtx.joined || !rx->secured || rx->macSrc != zb_NeighborParentShortAddrGet() ||
	    cmd->rejoinRsp.rejoinStatus != 0 || !ZBI_IS_UNICAST(newAddr) ||
	    !rx->hdr.frameControl.dstIEEEAddr ||
	    memcmp(rx->hdr.dstIeeeAddr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) != 0) {
		zb_buf_free(rx->buf);
		return;
	}
	memcpy(ownExt, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	(void)zb_NwkAddrMapAdd(newAddr, ownExt, &ref);
	ownShortSet(newAddr);
	/* ZDO announces the device and saves zb_info (zdo_if.h). */
	zdo_ownAddrChanged();
	zb_NwkNlmeNwkStatusInd(rx->buf, newAddr, NWK_COMMAND_STATUS_NETWORK_ADDRESS_UPDATE);
}

void nwk_rejoinRspCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	if (g_join.active && g_join.method == NLME_REJOIN_METHOD_REJOIN &&
	    g_join.phase == JP_RSP_WAIT) {
		rejoinRspSolicited(rx, cmd);
		return;
	}
	rejoinRspUnsolicited(rx, cmd);
}

/* nwk_txDone() for the rejoin request frame. An acknowledged request waits for
 * the response, polling when the receiver is off; otherwise the next
 * candidate. */
void nwk_rejoinReqDone(zb_buf_t *buf, uint8_t status)
{
	uint32_t waitMs;
	uint32_t pollMs;

	zb_buf_free(buf);
	if (!g_join.active || g_join.method != NLME_REJOIN_METHOD_REJOIN ||
	    g_join.phase != JP_REJOIN_TX) {
		return;
	}
	if (g_join.abort) {
		joinFail(NWK_STATUS_INVALID_REQUEST);
		return;
	}
	if (status != MAC_SUCCESS) {
		g_join.lastStatus = status;
		rejoinNext();
		return;
	}
	g_join.phase = JP_RSP_WAIT;
	waitMs = respWaitMs();
	pollMs = 0;
	if (!g_zbMacPib.rxOnWhenIdle) {
		/* Polls more than once in the wait (nwk-join.md 3.3). */
		pollMs = waitMs / 4 < 10 ? 10 : waitMs / 4;
		joinPollSend();
	}
	waitTimerStart(waitMs, pollMs);
}

/* ---- scan confirms ------------------------------------------------------ */

/* MAC scan confirm for the rejoin (active) and the orphan join. The buffer is
 * the request buffer of the join. */
void nwk_joinScanCnf(zb_buf_t *buf)
{
	zb_mac_mlme_scan_conf_t *mc = (zb_mac_mlme_scan_conf_t *)buf->buf;
	uint8_t status = mc->status;
	uint32_t unscanned = mc->unscannedChannels;

	if (!g_join.active) {
		zb_buf_free(buf);
		return;
	}
	g_join.buf = buf;
	g_join.bufInMac = FALSE;
	g_join.phase = JP_NONE;
	if (g_join.abort) {
		joinFail(NWK_STATUS_INVALID_REQUEST);
		return;
	}

	if (g_zbNwkCtx.state == NLME_STATE_REJOIN && g_join.method == NLME_REJOIN_METHOD_REJOIN) {
		if (status != MAC_SUCCESS) {
			joinFail(status);
			return;
		}
		if (candPick(TRUE) == NULL) {
			joinFail(NWK_STATUS_NOT_PERMITTED);
			return;
		}
		/* A device with no valid own address takes a random one first. */
		if (!ZBI_IS_UNICAST(g_zbNIB.nwkAddr) || g_zbNIB.nwkAddr == 0) {
			ownShortSet(zb_NwkStochasticAddrCal());
		}
		rejoinNext();
		return;
	}
	if (g_zbNwkCtx.state == NLME_STATE_DIRECT_JOIN &&
	    g_join.method == NLME_REJOIN_METHOD_DIRECT) {
		orphanDone(status, unscanned);
		return;
	}
	joinFail(NWK_STATUS_INVALID_REQUEST);
}

/* Sends the scan request for the join in the request buffer. */
static bool joinScanPost(uint32_t chans, uint8_t scanType, uint8_t duration)
{
	g_join.bufInMac = TRUE;
	g_join.phase = JP_SCAN;
	if (nwk_macScan(g_join.buf, chans, scanType, duration)) {
		return TRUE;
	}
	g_join.bufInMac = FALSE;
	return FALSE;
}

/* ---- request ------------------------------------------------------------ */

void zb_NwkNlmeJoinRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_join_req_t req __attribute__((aligned(4)));
	uint32_t chans;
	uint8_t status = NWK_STATUS_SUCCESS;
	uint8_t scanType = ACTIVE_SCAN;

	nwk_load(&req, buf->buf, sizeof req);
	if (g_zbNwkCtx.state != NLME_STATE_IDLE || g_join.active) {
		joinCnfPost(buf, NWK_STATUS_INVALID_REQUEST, g_zbNIB.nwkAddr, 0, NULL);
		return;
	}
	switch (req.rejoinNwk) {
	case NLME_REJOIN_METHOD_ASSOCIATION:
		if (g_zbNwkCtx.joined) {
			status = NWK_STATUS_INVALID_REQUEST;
		}
		break;
	case NLME_REJOIN_METHOD_DIRECT:
	case NLME_REJOIN_METHOD_REJOIN:
		break;
	case NLME_REJOIN_METHOD_CHANGE_CHANNEL:
		/* Not supported (nwk-join.md 3). */
		chans = req.scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
		status = (chans & (chans - 1)) != 0 ? NWK_STATUS_INVALID_REQUEST
						    : NWK_STATUS_UNSUPPORTED_ATTRIBUTE;
		break;
	default:
		status = NWK_STATUS_INVALID_PARAMETER;
		break;
	}
	if (status != NWK_STATUS_SUCCESS) {
		joinCnfPost(buf, status, g_zbNIB.nwkAddr, 0, NULL);
		return;
	}

	memset(&g_join, 0, sizeof g_join);
	g_join.buf = buf;
	g_join.active = TRUE;
	g_join.method = req.rejoinNwk;
	g_join.chans = req.scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	g_join.scanDur = req.scanDuration;
	g_join.cap = req.capabilityInfo;
	g_join.secure = req.securityEnabled;
	memcpy(g_join.reqExt, req.extPANId, sizeof(extPANId_t));
	g_join.lastStatus = NWK_STATUS_NOT_PERMITTED;

	if (req.rejoinNwk != NLME_REJOIN_METHOD_ASSOCIATION) {
		/* The receiver follows the capability (R22 3.2.2.13). An
		 * association sets it per candidate. */
		g_zbMacPib.rxOnWhenIdle = g_join.cap.rcvOnWhenIdle;
	}
	if (req.rejoinNwk == NLME_REJOIN_METHOD_ASSOCIATION) {
		assocNext();
		return;
	}
	if (req.rejoinNwk == NLME_REJOIN_METHOD_DIRECT) {
		g_zbNwkCtx.state = NLME_STATE_DIRECT_JOIN;
		scanType = ORPHAN_SCAN;
	} else {
		rejoinStart();
	}
	if (!joinScanPost(g_join.chans, scanType, g_join.scanDur)) {
		joinFail(NWK_STATUS_INVALID_REQUEST);
	}
}

/* Reset or leave while a join runs. The confirm goes out when the request
 * buffer is back with NWK; a buffer with the MAC is confirmed at its return. */
void nwk_joinAbort(void)
{
	stopWait();
	if (!g_join.active) {
		return;
	}
	g_join.abort = TRUE;
	if (!g_join.bufInMac) {
		joinFail(NWK_STATUS_INVALID_REQUEST);
	}
}
