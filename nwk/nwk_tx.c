/* SPDX-License-Identifier: Apache-2.0 */
/* NLDE-DATA request, inter-PAN request, frame transmission and the MCPS
 * confirm (nwk-frames.md 4, 5; nwk-routing.md 3, 5.3, 5.4).
 *
 * Buffer layout of an outgoing frame: the MAC request (or confirm) overwrites
 * the first octets of the buffer, so the NWK frame always starts behind them.
 * The NWK header and the auxiliary header are written in front of the payload
 * the caller placed; the MAC copies the frame out of the buffer. Every frame
 * handed to the MAC is referenced by its buffer until the MCPS confirm.
 *
 * Handles: an own frame carries an APS handle (< NWK_INTERNAL_NSDU_HANDLE) or
 * an internal handle; a frame NWK relays or repeats carries
 * NWK_INTERNAL_DATA_RECEIVED_HANDLE and is not own. */
#include "zbi.h"
#include "nwk_int.h"
#include "aps_stackUse.h"
#if ZB_ROUTER_ROLE
#include "dGP_stub.h"
#include "cGP_stub.h"
#endif

/* The first octets of a buffer that the MAC request and confirm overwrite. */
#define TX_RESERVED_HEAD                                                                           \
	(sizeof(zb_mscp_data_req_t) > sizeof(zb_mscp_data_conf_t) ? sizeof(zb_mscp_data_req_t)     \
								  : sizeof(zb_mscp_data_conf_t))

#define TX_INTERPAN_FC      ((uint16_t)FRAME_TYPE_INTERPAN | (2u << 2))
#define TX_PROTOCOL_VERSION 2

/* Set by zb_edBrcDataSkipParentSet (nwk.md 2). */
static bool edBrcSkipParent;

static bool txOwn(uint8_t handle)
{
	return handle != NWK_INTERNAL_DATA_RECEIVED_HANDLE;
}

/* frame ... frame + len must lie behind the reserved head, inside the data
 * area. */
static bool txRoomOk(const zb_buf_t *buf, const uint8_t *frame, uint16_t len)
{
	const uint8_t *start = buf->buf + TX_RESERVED_HEAD;
	const uint8_t *end = buf->buf + ZB_BUF_SIZE;

	return frame >= start && frame <= end && len <= (uint16_t)(end - frame);
}

static void txFail(nwk_frame_t *f, uint16_t macDst, uint8_t status)
{
	nwk_txDone(f->buf, f->handle, status, f->hdr.dstAddr, macDst, txOwn(f->handle));
}

/* ---- confirms to APS --------------------------------------------------- */

void nwk_dataConfirm(zb_buf_t *buf, uint8_t handle, uint8_t status)
{
	nlde_data_cnf_t c __attribute__((aligned(4)));

	if (handle >= NWK_INTERNAL_NSDU_HANDLE) {
		zb_buf_free(buf);
		return;
	}
	memset(&c, 0, sizeof c);
	c.txTime = 0;
	c.status = status;
	c.nsduHandle = handle;
	memcpy(buf->buf, &c, sizeof c);
	/* On overflow the buffer is released by the task queue. */
	zb_TaskPost(aps_nwk_data_confirm_cb, buf);
}

void nwk_txDone(zb_buf_t *buf, uint8_t handle, uint8_t status, uint16_t nwkDst, uint16_t macDst, bool own)
{
	(void)macDst;
	if (own && handle < NWK_INTERNAL_NSDU_HANDLE) {
		nwk_dataConfirm(buf, handle, status);
		return;
	}
	switch (handle) {
	case NWK_INTERNAL_REJOIN_REQ_CMD_HANDLE:
		nwk_rejoinReqDone(buf, status);
		return;
#if ZB_ROUTER_ROLE
	case NWK_INTERNAL_REJOIN_RESP_CMD_HANDLE:
		nwk_rejoinRspDone(buf, status, nwkDst);
		return;
#endif
	case NWK_INTERNAL_LEAVE_REQ_CMD_HANDLE:
	case NWK_INTERNAL_LEAVE_REQ_CMD_INDIRECT_HANDLE:
		nwk_leaveDone(buf, handle, status, nwkDst);
		return;
	case NWK_INTERNAL_ENDDEVTIMEOUT_REQ_CMD_HANDLE:
		nwk_edTimeoutReqDone(buf, status);
		return;
	case NWK_INTERNAL_NETWORK_UPDATE_CMD_PAN_ID_UPDATE_HANDLE:
		nwk_updateDone(buf, status);
		return;
	default:
		/* Relayed and repeated frames, route and status commands and link
		 * status have no procedure to report to. */
		zb_buf_free(buf);
		return;
	}
}

/* ---- source routing (nwk-routing.md 5.3, 5.4) ------------------------- */

/* The MAC destination of a frame that carries a source route. An own frame
 * starts at the last relay (index count - 1); a relayed frame is at relay
 * index and passes to the relay at index - 1, or to the destination at 0.
 * FALSE: the index is outside the list. */
#if !ZB_ED_ROLE
static bool txSourceRouteHop(nwk_frame_t *f, bool relayed, uint16_t *next)
{
	nwk_hdr_t *h = &f->hdr;
	uint8_t cnt = h->srcRouteSubframe.relayCnt;
	uint8_t idx = h->srcRouteSubframe.relayIdx;

	if (nwk_childGet(h->dstAddr)) {
		*next = h->dstAddr;
		return TRUE;
	}
	if (cnt == 0) {
		*next = h->dstAddr;
		return TRUE;
	}
	if (idx >= cnt) {
		return FALSE;
	}
	if (!relayed) {
		*next = zbi_get16(h->srcRouteSubframe.relayList + 2 * idx);
		return TRUE;
	}
	if (idx == 0) {
		*next = h->dstAddr;
		return TRUE;
	}
	idx--;
	h->srcRouteSubframe.relayIdx = idx;
	*next = zbi_get16(h->srcRouteSubframe.relayList + 2 * idx);
	return TRUE;
}
#endif

/* ---- no route (nwk-frames.md 7, nwk-routing.md 3) ---------------------- */

#if ZB_ROUTER_ROLE
static void txNoRoute(nwk_frame_t *f, uint16_t macSrc)
{
	bool own = txOwn(f->handle);
	uint16_t dst = f->hdr.dstAddr;

	/* A group frame in transit without a route is discarded (R22 3.6.6.4);
	 * one of an end device child is discovered for, like its unicasts. */
	if (!own && f->hdr.frameControl.multicastFlg && nwk_childGet(macSrc) == NULL) {
		goto fail;
	}
	if (f->hdr.frameControl.discRoute) {
		if (nwk_pendAdd(f, !own, macSrc)) {
			if (!nwk_routeDiscover(dst, f->hdr.frameControl.multicastFlg != 0)) {
				nwk_pendRouteFailed(dst);
			}
			return;
		}
		/* No room to wait: the frame is confirmed or dropped. */
		goto fail;
	}
	/* A failed status or route record command is not reported
	 * (nwk-frames.md 3.3). */
	if (!own &&
	    !(f->hdr.frameControl.frameType == FRAME_TYPE_COMMAND && f->len != 0 &&
	      (f->payload[0] == NWK_CMD_NETWORK_STATUS || f->payload[0] == NWK_CMD_ROUTE_RECORD))) {
		nwk_statusSend(f->hdr.srcAddr, NWK_COMMAND_STATUS_NO_ROUTE_AVAILABLE, dst);
	}
fail:
	nwk_txDone(f->buf, f->handle, NWK_STATUS_ROUTE_ERROR, dst, ZBI_ADDR_NONE, own);
}
#endif

/* ---- unicast ----------------------------------------------------------- */

void nwk_unicastSend(nwk_frame_t *f, bool relayed, uint16_t macSrc)
{
	uint16_t dst = f->hdr.dstAddr;
	uint16_t next = ZBI_ADDR_NONE;

	if (relayed) {
		f->handle = NWK_INTERNAL_DATA_RECEIVED_HANDLE;
	}
#if ZB_ED_ROLE
	/* An end device sends every unicast to its parent. */
	next = zb_NeighborParentShortAddrGet();
	if (next == ZBI_ADDR_NONE) {
		nwk_txDone(f->buf, f->handle, NWK_STATUS_ROUTE_ERROR, dst, ZBI_ADDR_NONE,
			   txOwn(f->handle));
		return;
	}
	nwk_frameTransmit(f, next);
#else
	if (f->flags & NWK_TXF_SKIP_ROUTING) {
		next = dst;
	} else if (f->hdr.frameControl.srcRoute) {
		if (!txSourceRouteHop(f, relayed, &next)) {
			/* Malformed source route: a relayed frame is dropped, an own
			 * frame fails. */
			nwk_txDone(f->buf, f->handle, NWK_STATUS_ROUTE_ERROR, dst, ZBI_ADDR_NONE,
				   txOwn(f->handle));
			return;
		}
	} else if (!f->hdr.frameControl.multicastFlg && nwk_childGet(dst)) {
		next = dst;
	} else {
		next = nwk_routeNextHop(f, relayed, macSrc);
	}
	if (next == ZBI_ADDR_NONE) {
		txNoRoute(f, macSrc);
		return;
	}
	nwk_frameTransmit(f, next);
#endif
}

/* ---- transmission ------------------------------------------------------ */

/* TRUE when a unicast to macDst waits in the MAC until it is polled: the
 * caller asked for that, or the destination is a sleepy child. An end device
 * has no children. */
static bool txIndirect(const nwk_frame_t *f, uint16_t macDst)
{
#if ZB_ED_ROLE
	(void)f;
	(void)macDst;
	return FALSE;
#else
	const zb_normal_neighbor_entry_t *child = nwk_childGet(macDst);

	return (f->flags & NWK_TXF_INDIRECT) || (child != NULL && !child->rxOnWhileIdle);
#endif
}

void nwk_frameTransmit(nwk_frame_t *f, uint16_t macDst)
{
	nwk_hdr_t *h = &f->hdr;
	zb_mscp_data_req_t req __attribute__((aligned(4)));
#if !ZB_ED_ROLE
	uint8_t relayCopy[2 * NWK_MAX_SOURCE_ROUTE];
#endif
	bool secure = (f->flags & NWK_TXF_SECURE) != 0;
	uint8_t total, base, *frame;
	uint16_t frameLen;

	if (f->hdr.radius == 0 || f->hdr.srcRouteSubframe.relayCnt > NWK_MAX_SOURCE_ROUTE) {
		txFail(f, macDst, NWK_STATUS_INVALID_PARAMETER);
		return;
	}
#if ZB_ED_ROLE
	/* An end device sends its broadcasts to the parent unless told
	 * otherwise (nwk.md 2, nwk-frames.md 5.2), and its group frames too: a
	 * router that hears one from a stranger tells it to rejoin. */
	if (macDst == MAC_SHORT_ADDR_BROADCAST &&
	    (ZB_NWK_IS_ADDRESS_BROADCAST(f->hdr.dstAddr) || f->hdr.frameControl.multicastFlg) &&
	    !edBrcSkipParent && g_zbNwkCtx.joined) {
		uint16_t parent = zb_NeighborParentShortAddrGet();

		if (parent != ZBI_ADDR_NONE) {
			macDst = parent;
		}
	}
#endif

	h->frameControl.security = secure ? 1 : 0;
	total = getNwkHdrSize(h); /* includes the auxiliary header */
	base = secure ? (uint8_t)(total - SS_NWK_AUX_LEN) : total;
	frameLen = (uint16_t)(total + f->len + (secure ? SS_MIC_LEN : 0));
	if (frameLen > NWK_MAX_FRAME) {
		txFail(f, macDst, NWK_STATUS_DECRYPT_ERROR);
		return;
	}
	frame = f->payload - total;
	if (!txRoomOk(f->buf, frame, frameLen)) {
		txFail(f, macDst, NWK_STATUS_INVALID_PARAMETER);
		return;
	}

#if !ZB_ED_ROLE
	/* The header is written over the old one of a relayed frame, which the
	 * relay list points into: copy the list first. An end device neither
	 * relays nor source routes. */
	if (h->srcRouteSubframe.relayCnt) {
		memcpy(relayCopy, h->srcRouteSubframe.relayList, 2 * h->srcRouteSubframe.relayCnt);
		h->srcRouteSubframe.relayList = relayCopy;
	}
#endif
	nwkHdrBuilder(frame, h);
	if (secure && !ss_nwkSecure(frame, base, f->len)) {
		txFail(f, macDst, NWK_STATUS_DECRYPT_ERROR);
		return;
	}

	memset(&req, 0, sizeof req);
	req.dstPanId = NIB_PAN_ID();
	req.srcAddr.addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	req.srcAddr.addr.shortAddr = NIB_NETWORK_ADDRESS();
	req.dstAddr.addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	req.dstAddr.addr.shortAddr = macDst;
	req.msduLength = (uint8_t)frameLen;
	req.msduHandle = f->handle;
	req.msdu = frame;
	if (macDst != MAC_SHORT_ADDR_BROADCAST) {
		req.txOptions = MAC_TX_OPTION_ACKNOWLEDGED_BIT;
		if (txIndirect(f, macDst)) {
			req.txOptions |= MAC_TX_OPTION_INDIRECT_TRANSMISSION_BIT;
		}
	}
	/* Everything needed is copied out; f is not used after this. */
	memcpy(f->buf->buf, &req, sizeof req);
	zb_MacMcpsDataRequest(f->buf);
}

void nwk_interPanDataReq(zb_buf_t *buf, uint16_t dstPanId)
{
	nlde_data_req_t req __attribute__((aligned(4)));
	zb_mscp_data_req_t mreq;
	uint8_t *frame;
	uint16_t frameLen;

	nwk_load(&req, buf->buf, sizeof req);
	frameLen = (uint16_t)(2 + req.nsduLen);
	if (req.nsdu == NULL || (uint8_t *)req.nsdu < buf->buf + 2 ||
	    !txRoomOk(buf, req.nsdu - 2, frameLen)) {
		nwk_dataConfirm(buf, req.ndsuHandle, NWK_STATUS_INVALID_PARAMETER);
		return;
	}
	frame = req.nsdu - 2;
	zbi_put16(frame, TX_INTERPAN_FC);

	memset(&mreq, 0, sizeof mreq);
	mreq.dstPanId = dstPanId;
	mreq.srcAddr.addrMode = ZB_ADDR_64BIT_DEV;
	memcpy(mreq.srcAddr.addr.extAddr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	if (req.addrMode == ZB_ADDR_64BIT_DEV) {
		mreq.dstAddr.addrMode = ZB_ADDR_64BIT_DEV;
		memcpy(mreq.dstAddr.addr.extAddr, req.ieeAddr, sizeof(addrExt_t));
		mreq.txOptions = MAC_TX_OPTION_ACKNOWLEDGED_BIT;
	} else {
		mreq.dstAddr.addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
		mreq.dstAddr.addr.shortAddr = MAC_SHORT_ADDR_BROADCAST;
	}
	mreq.msduLength = (uint8_t)frameLen;
	mreq.msduHandle = req.ndsuHandle;
	mreq.msdu = frame;
	memcpy(buf->buf, &mreq, sizeof mreq);
	zb_MacMcpsDataRequest(buf);
}

/* ---- NLDE-DATA.request (nwk-frames.md 4.1) ----------------------------- */

void zb_NwkNldeDataRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlde_data_req_t req __attribute__((aligned(4)));
	nwk_frame_t f;
	nwk_hdr_t *h;
	bool group;

	nwk_load(&req, buf->buf, sizeof req);
	if (!g_zbNwkCtx.joined || g_zbNwkCtx.user_state != NLME_IDLE) {
		nwk_dataConfirm(buf, req.ndsuHandle, NWK_STATUS_INVALID_REQUEST);
		return;
	}
	group = req.addrMode == ZB_ADDR_16BIT_MULTICAST;
	if (!group && req.addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		nwk_dataConfirm(buf, req.ndsuHandle, NWK_STATUS_INVALID_PARAMETER);
		return;
	}
	if (!group && req.dstAddr == NIB_NETWORK_ADDRESS()) {
		nwk_dataConfirm(buf, req.ndsuHandle, NWK_STATUS_INVALID_PARAMETER);
		return;
	}

	memset(&f, 0, sizeof f);
	h = &f.hdr;
	f.buf = buf;
	f.payload = req.nsdu;
	f.len = req.nsduLen;
	f.handle = req.ndsuHandle;
	h->dstAddr = req.dstAddr;
	h->srcAddr = NIB_NETWORK_ADDRESS();
	h->radius = req.radius ? req.radius : nwk_maxRadius();
	h->seqNum = nwk_nextSeq();
	h->frameControl.frameType = FRAME_TYPE_DATA;
	h->frameControl.protocolVer = TX_PROTOCOL_VERSION;
	h->frameControl.discRoute = (req.discoverRoute != 0) ? 1 : 0;
	h->frameControl.srcIEEEAddr = NWK_HEADER_SRC_IEEE_INCLUDE ? 1 : 0;
	if (h->frameControl.srcIEEEAddr) {
		memcpy(h->srcIeeeAddr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	}
#if ZB_ED_ROLE
	h->frameControl.endDevInitiator = (g_zbNIB.parentInfo != 0) ? 1 : 0;
#endif
	if (req.useAlias) {
		/* Sent in the name of another device, a Green Power one for
		 * instance (R22 3.2.1.1): nothing of the own identity. */
		h->srcAddr = req.aliasSrcAddr;
		h->seqNum = req.aliasSeqNum;
		h->frameControl.srcIEEEAddr = 0;
		h->frameControl.endDevInitiator = 0;
		memset(h->srcIeeeAddr, 0, sizeof(addrExt_t));
	}
	if (req.securityEnable && SS_IB().securityLevel != 0) {
		f.flags |= NWK_TXF_SECURE;
	}
	if (req.unicastSkipRouting) {
		f.flags |= NWK_TXF_SKIP_ROUTING;
	}

	if (group) {
		bool member = aps_group_search_by_addr(req.dstAddr) != NULL;

		h->frameControl.multicastFlg = 1;
		h->mcastControl.multicastMode = member ? 1 : 0;
		h->mcastControl.nonmemberRadius = req.nonmemberRadius & 0x07;
		h->mcastControl.maxNonmemberRadius = req.nonmemberRadius & 0x07;
		if (member) {
			/* Member mode: sent like a broadcast (nwk-routing.md 7.5). */
			h->frameControl.discRoute = 0;
			nwk_brcSend(&f);
		} else {
			/* Non-member mode: routed to the group like a unicast. */
			nwk_unicastSend(&f, FALSE, 0);
		}
	} else if (ZBI_IS_UNICAST(req.dstAddr)) {
		nwk_unicastSend(&f, FALSE, 0);
	} else {
		h->frameControl.discRoute = 0;
		nwk_brcSend(&f);
	}
}

/* ---- MCPS-DATA.confirm (nwk-frames.md 5.3) ----------------------------- */

void zb_MacMcpsDataConfirmHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mscp_data_conf_t c __attribute__((aligned(4)));
	uint16_t fc, dst, macDst;
	uint8_t status, handle;
	bool own, pending;
#if ZB_ROUTER_ROLE
	uint16_t src;
	bool srcRoute;
#endif

	nwk_load(&c, buf->buf, sizeof c);
#if ZB_ROUTER_ROLE
	/* Green Power sends MAC frames of its own, without a NWK header. */
	if (c.msduHandle >= GP_HANDLE_MIN && c.msduHandle <= GP_HANDLE_TUNNELED_GPD_CMD) {
		cGp_dataCnf(buf);
		return;
	}
#endif
	if (c.msdu == NULL) {
		zb_buf_free(buf);
		return;
	}
	handle = c.msduHandle;
	status = c.status;
	macDst = c.macDstAddr;

	/* The frame is still in the buffer behind the MAC confirm. */
	fc = zbi_get16(c.msdu);
	if ((fc & 3) == FRAME_TYPE_INTERPAN) {
		nwk_dataConfirm(buf, handle, status);
		return;
	}
	dst = zbi_get16(c.msdu + 2);
#if ZB_ROUTER_ROLE
	src = zbi_get16(c.msdu + 4);
	srcRoute = ((fc >> 10) & 1) != 0;
#endif
	own = txOwn(handle);
	pending = (status == MAC_STA_FRAME_PENDING);
	if (pending) {
		status = MAC_SUCCESS;
	}

#if ZB_ED_ROLE
	if (pending) {
		nwk_pollNow();
	}
	if (status == MAC_STA_NO_ACK && g_zbMacPib.rxOnWhenIdle &&
	    macDst == zb_NeighborParentShortAddrGet()) {
		nwk_parentLinkFailed();
	}
	if (own && handle < NWK_INTERNAL_NSDU_HANDLE && !g_zbMacPib.rxOnWhenIdle) {
		nwk_autoPollStart();
	}
#else
	if (ZBI_IS_UNICAST(macDst) && status != MAC_STA_TRANSACTION_EXPIRED) {
		nwk_routeTxResult(src, dst, macDst, status, srcRoute);
	}
#endif
	nwk_txDone(buf, handle, status, dst, macDst, own);
}

/* ---- settings ---------------------------------------------------------- */

void zb_edBrcDataSkipParentSet(bool skip)
{
	edBrcSkipParent = skip;
}
