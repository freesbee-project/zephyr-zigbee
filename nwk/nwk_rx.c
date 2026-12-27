/* SPDX-License-Identifier: Apache-2.0 */
/* MCPS-DATA indication: acceptance, security, side effects, dispatch to APS,
 * to the command procedures and to relay (nwk-frames.md 6, nwk-routing.md 5.4,
 * 7).
 *
 * Every received length is checked before it is read: the header is measured
 * from the frame control and the relay count before nwkHdrParse() is trusted.
 * A malformed frame is counted in g_sysDiags.packetValidateDropCount. */
#include "zbi.h"
#include "nwk_int.h"
#include "aps_stackUse.h"

#define RX_PROTOCOL_VERSION 2
#define RX_FC_SECURITY      (1u << 9)
#define RX_FC_SRC_ROUTE     (1u << 10)
#define RX_FC_MULTICAST     (1u << 8)
#define RX_FC_DST_IEEE      (1u << 11)
#define RX_FC_SRC_IEEE      (1u << 12)

static void rxDrop(zb_buf_t *buf, bool malformed)
{
	if (malformed) {
		ZBI_DIAG(packetValidateDropCount);
	}
	zb_buf_free(buf);
}

/* Octets of the NWK header that the frame control and the relay count
 * announce, auxiliary header included. 0 when the frame is too short for
 * them or the relay count is above NWK_MAX_SOURCE_ROUTE. The caller still
 * checks that the frame is longer than the result. */
static uint16_t rxHdrLen(const uint8_t *p, uint16_t len)
{
	uint16_t fc;
	uint16_t n = 8; /* frame control, addresses, radius, sequence number */
	uint16_t cnt;

	if (len < n) {
		return 0;
	}
	fc = zbi_get16(p);
	if (fc & RX_FC_DST_IEEE) {
		n += 8;
	}
	if (fc & RX_FC_SRC_IEEE) {
		n += 8;
	}
	if (fc & RX_FC_MULTICAST) {
		n += 1;
	}
	if (fc & RX_FC_SRC_ROUTE) {
		if (len < n + 2) {
			return 0;
		}
		cnt = p[n];
		if (cnt > NWK_MAX_SOURCE_ROUTE) {
			return 0;
		}
		n += 2 + 2 * cnt; /* relay count, relay index, relay list */
		if (len < n) {
			return 0;
		}
	}
	if (fc & RX_FC_SECURITY) {
		n += SS_NWK_AUX_LEN;
	}
	if (len < n) {
		return 0;
	}
	return n;
}

/* Parent of this end device; while joining, the candidate parent. */
#if ZB_ED_ROLE
static uint16_t rxParentAddr(void)
{
	if (g_zbNwkCtx.joined) {
		return zb_NeighborParentShortAddrGet();
	}
	if (g_zbNwkCtx.join.pAssocJoinParent) {
		return g_zbNwkCtx.join.pAssocJoinParent->shortAddr;
	}
	return ZBI_ADDR_NONE;
}
#endif

/* Data frames go to APS, commands to their procedures. */
static void rxDeliver(nwk_rx_t *rx)
{
	if (rx->hdr.frameControl.frameType == FRAME_TYPE_COMMAND) {
		nwk_cmdDispatch(rx);
	} else {
		nwk_dataIndicate(rx);
	}
}

#if ZB_ROUTER_ROLE
/* Command types that a router relays; all others are addressed to the
 * device that processes them (nwk-frames.md 6.4). */
static bool rxRelayable(uint8_t type, uint8_t cmdId)
{
	if (type == FRAME_TYPE_DATA) {
		return TRUE;
	}
	if (type != FRAME_TYPE_COMMAND) {
		return FALSE;
	}
	return cmdId == NWK_CMD_NETWORK_STATUS || cmdId == NWK_CMD_ROUTE_RECORD ||
	       cmdId == NWK_CMD_NETWORK_REPORT;
}

/* Relay a unicast for another device; rx->buf is consumed. The copy keeps the
 * addresses, sequence number and control bits; it is secured anew. */
static void rxRelay(nwk_rx_t *rx)
{
	nwk_frame_t f;

	memset(&f, 0, sizeof f);
	f.buf = rx->buf;
	f.hdr = rx->hdr;
	f.hdr.radius--;
	f.hdr.frameControl.endDevInitiator = 0;
	f.payload = rx->payload;
	f.len = rx->payloadLen;
	f.handle = NWK_INTERNAL_DATA_RECEIVED_HANDLE;
	f.flags = rx->secured ? NWK_TXF_SECURE : 0;
	/* A link failure on its way to our end device child: the route is
	 * stale here as well (R22 3.6.3.7). */
	if (rx->hdr.frameControl.frameType == FRAME_TYPE_COMMAND && rx->payloadLen >= 4 &&
	    rx->payload[0] == NWK_CMD_NETWORK_STATUS &&
	    (rx->payload[1] == NWK_COMMAND_STATUS_NONE_TREE_LINK_FAILURE ||
	     rx->payload[1] == NWK_COMMAND_STATUS_TREE_LINK_FAILURE)) {
		if (nwk_edChildGet(rx->hdr.dstAddr)) {
			nwk_routeLinkFailed(zbi_get16(rx->payload + 2));
		}
	}
	if (rx->hdr.frameControl.srcRoute) {
		nwk_routeRecordArrived(rx->hdr.srcAddr);
	}
	nwk_unicastSend(&f, TRUE, rx->macSrc);
}

/* A leave request with rejoin 1 and remove children 0 to a device that is not
 * allowed to join as end device initiator (nwk-frames.md 6.1). */
static void rxSendLeave(uint16_t dst)
{
	nwk_frame_t f;
	nwkCmd_t cmd;

	nwk_cmdClear(&cmd, NWK_CMD_LEAVE);
	cmd.leave.options.request = 1;
	cmd.leave.options.rejoin = 1;
	cmd.leave.options.removeChildren = 0;

	if (nwk_cmdNew(&f, dst, 1, NULL, &cmd, NWK_INTERNAL_LEAVE_REQ_CMD_HANDLE)) {
		nwk_unicastSend(&f, FALSE, 0);
	}
}
#endif

/* ---- MCPS-DATA.indication ---------------------------------------------- */

void nwk_dataIndicate(nwk_rx_t *rx)
{
	zb_buf_t *buf = rx->buf;
	nlde_data_ind_t ind __attribute__((aligned(4)));
	uint8_t off = (uint8_t)((sizeof ind + 3) & ~3u);
	uint8_t n = rx->payloadLen;

	if ((uint16_t)off + n > ZB_BUF_SIZE) {
		rxDrop(buf, TRUE);
		return;
	}
	/* The indication overwrites the start of the buffer: the payload moves
	 * behind it first. */
	memmove(buf->buf + off, rx->payload, n);

	memset(&ind, 0, sizeof ind);
	ind.nsdu = buf->buf + off;
	ind.nsduLen = n;
	ind.dstAddrMode = rx->hdr.frameControl.multicastFlg ? APS_SHORT_GROUPADDR_NOEP
							    : APS_SHORT_DSTADDR_WITHEP;
	ind.securityUse = rx->secured;
	ind.lqi = rx->lqi;
	ind.dstAddr = rx->hdr.dstAddr;
	ind.srcAddr = rx->hdr.srcAddr;
	ind.rxTime = g_zbNIB.timeStamp ? rx->timestamp : 0;
	ind.srcMacAddr = rx->macSrc;
	memcpy(buf->buf, &ind, sizeof ind);

	if (nwk_dataIndCb) {
		nwk_dataIndCb(buf);
	}
	/* On overflow the buffer is released by the task queue. */
	zb_TaskPost(aps_nwk_data_indication_cb, buf);
}

typedef void (*rxCmdFn_t)(nwk_rx_t *rx, const nwkCmd_t *cmd);

/* Indexed by command identifier; NULL: not processed by this role. */
static const rxCmdFn_t rxCmdFn[] = {
	[NWK_CMD_LEAVE] = nwk_leaveCmd,
	[NWK_CMD_NETWORK_STATUS] = nwk_statusCmd,
	[NWK_CMD_REJOIN_RESPONSE] = nwk_rejoinRspCmd,
	[NWK_CMD_NETWORK_UPDATE] = nwk_updateCmd,
#if ZB_ROUTER_ROLE
	[NWK_CMD_ROUTE_REQUEST] = nwk_routeReqCmd,
	[NWK_CMD_ROUTE_REPLY] = nwk_routeReplyCmd,
	[NWK_CMD_ROUTE_RECORD] = nwk_routeRecordCmd,
	[NWK_CMD_REJOIN_REQUEST] = nwk_rejoinReqCmd,
	[NWK_CMD_LINK_STATUS] = nwk_linkStatusCmd,
	[NWK_CMD_NETWORK_REPORT] = nwk_reportCmd,
	[NWK_CMD_ENDDEVTIMEOUT_REQUEST] = nwk_edTimeoutReqCmd,
#endif
#if ZB_ED_ROLE
	[NWK_CMD_ENDDEVTIMEOUT_RESPONSE] = nwk_edTimeoutRspCmd,
#endif
};

void nwk_cmdDispatch(nwk_rx_t *rx)
{
	nwkCmd_t cmd;

	if (!nwk_cmdParse(rx->payload, rx->payloadLen, &cmd)) {
		rxDrop(rx->buf, TRUE);
		return;
	}
	if (cmd.cmdId >= ARRAY_SIZE(rxCmdFn) || rxCmdFn[cmd.cmdId] == NULL) {
		rxDrop(rx->buf, FALSE);
		return;
	}
	rxCmdFn[cmd.cmdId](rx, &cmd);
}

void zb_MacMcpsDataIndicationHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mscp_data_ind_t ind __attribute__((aligned(4)));
	nwk_rx_t rx;
	uint8_t *frame;
	uint16_t fc, hdrLen, dst, src, own;
	uint8_t version, type, cmdId = 0;
	bool joining;
	bool learn, groupFrame, groupMember;

	nwk_load(&ind, buf->buf, sizeof ind);
	if (ind.msdu == NULL || ind.msduLength < 2) {
		rxDrop(buf, TRUE);
		return;
	}
	frame = ind.msdu;
	fc = zbi_get16(frame);
	version = (uint8_t)((fc >> 2) & 0x0f);
	type = (uint8_t)(fc & 0x03);

	/* Frames of the broadcast PAN: GP frames (version 3) or inter-PAN. */
	if (ind.dstPanId == MAC_SHORT_ADDR_BROADCAST) {
		if (version == 3) {
#if ZB_ROUTER_ROLE
			cGp_mcpsDataInd(buf);
#else
			rxDrop(buf, FALSE);
#endif
			return;
		}
		if (version != RX_PROTOCOL_VERSION || type != FRAME_TYPE_INTERPAN) {
			rxDrop(buf, FALSE);
			return;
		}
	}
	if (g_zbNwkCtx.user_state == NLME_LEAVING) {
		rxDrop(buf, FALSE);
		return;
	}
	if (type == FRAME_TYPE_INTERPAN) {
		if (ind.msduLength <= 2 || version != RX_PROTOCOL_VERSION) {
			rxDrop(buf, FALSE);
			return;
		}
		/* Passed to APS unparsed; the task queue releases it on overflow. */
		zb_TaskPost(aps_interPanDataIndCb, buf);
		return;
	}

	joining = g_zbNwkCtx.user_state == NLME_JOINING || g_zbNwkCtx.state == NLME_STATE_REJOIN;
	if (!g_zbNwkCtx.joined && !joining) {
		rxDrop(buf, FALSE);
		return;
	}
	if (version != RX_PROTOCOL_VERSION || type > FRAME_TYPE_COMMAND) {
		rxDrop(buf, TRUE);
		return;
	}
	if (ind.srcAddr.addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST ||
	    ind.dstAddr.addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		rxDrop(buf, TRUE);
		return;
	}

	memset(&rx, 0, sizeof rx);
	rx.buf = buf;
	rx.frame = frame;
	rx.macSrc = ind.srcAddr.addr.shortAddr;
	rx.macDst = ind.dstAddr.addr.shortAddr;
	rx.macDstPan = ind.dstPanId;
	rx.unicast = rx.macDst != MAC_SHORT_ADDR_BROADCAST;
	rx.lqi = ind.mpduLinkQuality;
	rx.rssi = buf->hdr.rssi;
	rx.timestamp = ind.timestamp;

	hdrLen = rxHdrLen(frame, ind.msduLength);
	if (hdrLen == 0) {
		rxDrop(buf, TRUE);
		return;
	}
	if (hdrLen >= ind.msduLength) {
		rxDrop(buf, FALSE);
		return;
	}
	if (nwkHdrParse(&rx.hdr, frame) != hdrLen) {
		rxDrop(buf, TRUE);
		return;
	}
	if (rx.hdr.radius == 0) {
		rxDrop(buf, TRUE);
		return;
	}

	own = NIB_NETWORK_ADDRESS();
	dst = rx.hdr.dstAddr;
	src = rx.hdr.srcAddr;

#if ZB_ED_ROLE
	if (rx.hdr.frameControl.endDevInitiator) {
		rxDrop(buf, FALSE);
		return;
	}
	if (!rx.unicast && !g_zbMacPib.rxOnWhenIdle) {
		rxDrop(buf, FALSE);
		return;
	}
	if (rx.macSrc != rxParentAddr()) {
		rxDrop(buf, FALSE);
		return;
	}
#endif
	if (ZB_NWK_IS_ADDRESS_BROADCAST(dst)) {
#if !ZB_ED_ROLE
		if (dst != NWK_BROADCAST_ALL_DEVICES && dst != NWK_BROADCAST_RX_ON_WHEN_IDLE &&
		    dst != NWK_BROADCAST_ROUTER_COORDINATOR &&
		    dst != NWK_BROADCAST_LOW_POWER_ROUTER) {
			rxDrop(buf, FALSE);
			return;
		}
#else
		if (dst != NWK_BROADCAST_ALL_DEVICES &&
		    (dst != NWK_BROADCAST_RX_ON_WHEN_IDLE || !g_zbMacPib.rxOnWhenIdle)) {
			rxDrop(buf, FALSE);
			return;
		}
#endif
	}
	if (ZBI_IS_UNICAST(dst)) {
		if (src == own) {
			rxDrop(buf, FALSE);
			return;
		}
#if ZB_ED_ROLE
		if (dst != own) {
			rxDrop(buf, FALSE);
			return;
		}
#endif
	}
	if (rx.hdr.frameControl.srcRoute) {
		uint8_t cnt = rx.hdr.srcRouteSubframe.relayCnt;
		uint8_t idx = rx.hdr.srcRouteSubframe.relayIdx;
		bool onRoute;

		if (cnt != 0 && idx >= cnt) {
			rxDrop(buf, TRUE);
			return;
		}
		onRoute = cnt != 0 && zbi_get16(rx.hdr.srcRouteSubframe.relayList + 2 * idx) == own;
		if (dst != own && !onRoute) {
			rxDrop(buf, FALSE);
			return;
		}
	}

	/* Security: the frame is unsecured before its content is used. */
	if (rx.hdr.frameControl.security) {
		uint8_t len = ind.msduLength;

		if (!ss_nwkUnsecure(buf, frame, (uint8_t)(hdrLen - SS_NWK_AUX_LEN), &len, rx.macSrc)) {
			/* Security has consumed the buffer. */
			return;
		}
		if (len < hdrLen) {
			rxDrop(buf, TRUE);
			return;
		}
		rx.secured = TRUE;
		rx.payloadLen = (uint8_t)(len - hdrLen);
	} else {
		rx.payloadLen = (uint8_t)(ind.msduLength - hdrLen);
	}
	rx.payload = frame + hdrLen;

	if (type == FRAME_TYPE_COMMAND) {
		if (rx.payloadLen < 1) {
			rxDrop(buf, TRUE);
			return;
		}
		cmdId = rx.payload[0];
	}

	/* Unsecured frames (nwk-frames.md 6.2). */
	if (!rx.secured) {
		if (g_zbNwkCtx.joined) {
			if (SS_IB().securityLevel != 0) {
				bool rejoinToMe = type == FRAME_TYPE_COMMAND &&
						  cmdId == NWK_CMD_REJOIN_REQUEST && dst == own;

				if (type == FRAME_TYPE_DATA || !rejoinToMe) {
					rxDrop(buf, FALSE);
					return;
				}
			}
		} else if (type == FRAME_TYPE_COMMAND && cmdId != NWK_CMD_REJOIN_RESPONSE) {
			/* Joining: only the rejoin response travels unsecured. */
			rxDrop(buf, FALSE);
			return;
		}
	}

#if ZB_ROUTER_ROLE
	if (rx.hdr.frameControl.endDevInitiator) {
		zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(src);
		bool knownEd = e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED;
		bool rejoin = type == FRAME_TYPE_COMMAND && cmdId == NWK_CMD_REJOIN_REQUEST;

		if (!knownEd && !rejoin) {
			rxSendLeave(src);
			rxDrop(buf, FALSE);
			return;
		}
	}
#endif

	/* Side effects of an accepted frame (nwk-frames.md 6.3). */
	{
		zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(rx.macSrc);

		if (e) {
			nwk_neighborLqi(e, rx.lqi);
		}
	}
#if ZB_ED_ROLE
	if (buf->hdr.pending) {
		buf->hdr.pending = 0;
		nwk_pollNow();
	}
#endif
	learn = rx.secured && rx.hdr.frameControl.srcIEEEAddr && NWK_HEADER_SRC_IEEE_INCLUDE;
#if ZB_ROUTER_ROLE
	/* Address conflicts (nwk-join.md 10), only without unique addresses. The
	 * conflict function takes the buffer when it returns TRUE. */
	if (!g_zbNIB.uniqueAddr) {
		if (rx.hdr.frameControl.dstIEEEAddr && dst == own &&
		    memcmp(rx.hdr.dstIeeeAddr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) != 0) {
			if (zb_NwkAddrConflictDetect(buf, own, rx.hdr.dstIeeeAddr)) {
				return;
			}
		}
		/* A learned pair, or a broadcast with our own source address. */
		if (rx.hdr.frameControl.srcIEEEAddr && (learn || src == own)) {
			if (zb_NwkAddrConflictDetect(buf, src, rx.hdr.srcIeeeAddr)) {
				return;
			}
		}
	}
#endif
	if (learn) {
		uint16_t ref = 0;

		zb_NwkAddrMapAdd(src, rx.hdr.srcIeeeAddr, &ref);
	}
#if ZB_ROUTER_ROLE
	/* A group frame comes back over any neighbour: no sign of a move
	 * (R22 3.6.2.3). */
	if (rx.macSrc != src && !ZB_NWK_IS_ADDRESS_BROADCAST(dst) &&
	    !rx.hdr.frameControl.multicastFlg) {
		zb_normal_neighbor_entry_t *c = nwk_edChildGet(src);

		if (c) {
			nwk_neighborPurge(c);
		}
	}
#endif

	/* Dispatch (nwk-frames.md 6.4). A group frame in member mode is broadcast;
	 * a non-member group frame is routed like a unicast, and a member on its
	 * way makes it a broadcast (nwk-routing.md 7.5). */
	groupFrame = rx.hdr.frameControl.multicastFlg != 0;
	groupMember = groupFrame && (rx.hdr.mcastControl.multicastMode == 1 ||
				     aps_group_search_by_addr(dst) != NULL);
	if (ZB_NWK_IS_ADDRESS_BROADCAST(dst) || (groupFrame && groupMember)) {
		/* A device never delivers its own broadcast or group frame. */
		if (src == own) {
#if ZB_ROUTER_ROLE
			/* Without a record it was sent by another device with our
			 * address (nwk-join.md 10). */
			if (!g_zbNIB.uniqueAddr && type != FRAME_TYPE_COMMAND &&
			    !nwk_brcKnown(src, rx.hdr.seqNum)) {
				nwk_localConflict();
			}
#endif
			/* A relay of our frame counts as a passive acknowledgement. */
			(void)nwk_brcReceive(&rx);
			rxDrop(buf, FALSE);
			return;
		}
		if (!nwk_brcReceive(&rx)) {
			rxDrop(buf, FALSE);
			return;
		}
		rxDeliver(&rx);
		return;
	}
	if (dst == own && !groupFrame) {
#if ZB_ROUTER_ROLE
		if (rx.hdr.frameControl.srcRoute) {
			nwk_routeRecordArrived(src);
		}
#endif
		rxDeliver(&rx);
		return;
	}
#if ZB_ROUTER_ROLE
	if (!rxRelayable(type, cmdId) || rx.hdr.radius <= 1) {
		rxDrop(buf, FALSE);
		return;
	}
	rxRelay(&rx);
#else
	rxDrop(buf, FALSE);
#endif
}
