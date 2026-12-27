/* SPDX-License-Identifier: Apache-2.0 */
/* NWK command payloads: parse and build (nwk-frames.md 3), the header and
 * frame of an own command, and the sequence, radius and security helpers of
 * nwk-frames.md 2.
 *
 * Offsets in the comments count from the command identifier at offset 0. The
 * structures of nwk.h are not laid out like the wire format (some fields come
 * before others, some options are bit fields), so every field is copied by
 * name. Multi-octet fields are little-endian. */
#include "nwk_int.h"

#define NWK_CMD_ROUTE_REQ_MIN   6
#define NWK_CMD_ROUTE_REPLY_MIN 8
#define NWK_CMD_STATUS_LEN      4
#define NWK_CMD_LEAVE_LEN       2
#define NWK_CMD_RREC_MIN        2
#define NWK_CMD_REJOIN_REQ_LEN  2
#define NWK_CMD_REJOIN_RSP_LEN  4
#define NWK_CMD_LINK_MIN        2
#define NWK_CMD_LINK_ENTRY_LEN  3
#define NWK_CMD_REPORT_MIN      10
#define NWK_CMD_UPDATE_LEN      13
#define NWK_CMD_TIMEOUT_LEN     3

/* The capability information is one octet (nwk.h has no definition of its
 * own; the MAC header defines it). */

/* The largest route record that fits a frame: two octets of count and
 * relay list entries of two octets each. */
#define NWK_CMD_RREC_MAX_RELAY ((NWK_MAX_FRAME - 2) / 2)

uint8_t nwk_nextSeq(void)
{
	return NWK_NIB().seqNum++;
}

uint8_t nwk_maxRadius(void)
{
	return (uint8_t)(2 * NWK_NIB().maxDepth);
}

bool nwk_securityInUse(void)
{
	return NWK_NIB().secAllFrames != 0 && nwk_keyUsable();
}

void nwk_cmdHdrInit(nwk_hdr_t *h, uint16_t dst, uint8_t radius, const uint8_t *dstIeee)
{
	memset(h, 0, sizeof(*h));
	h->dstAddr = dst;
	h->srcAddr = NIB_NETWORK_ADDRESS();
	h->frameControl.frameType = FRAME_TYPE_COMMAND;
	h->frameControl.protocolVer = 2;
	h->frameControl.srcIEEEAddr = 1;
	memcpy(h->srcIeeeAddr, NIB_IEEE_ADDRESS(), sizeof(extAddr_t));
	if (dstIeee != NULL) {
		h->frameControl.dstIEEEAddr = 1;
		memcpy(h->dstIeeeAddr, dstIeee, sizeof(extAddr_t));
	}
	h->radius = (radius != 0) ? radius : nwk_maxRadius();
	h->seqNum = nwk_nextSeq();
}

bool nwk_cmdFrame(nwk_frame_t *f, const nwk_hdr_t *h, const nwkCmd_t *cmd, uint8_t handle)
{
	zb_buf_t *buf = zb_buf_allocate();
	uint8_t *p;

	if (buf == NULL) {
		return FALSE;
	}
	/* Room in front for the MAC and NWK headers and the auxiliary header,
	 * and for the MIC behind; nwk_cmdBuild may write NWK_ALLOC_LEN octets. */
	ZB_BUF_INITIAL_ALLOC(buf, NWK_ALLOC_LEN, p, uint8_t *);
	f->len = nwk_cmdBuild(p, cmd);
	if (f->len == 0) {
		zb_buf_free(buf);
		return FALSE;
	}
	f->buf = buf;
	f->hdr = *h;
	f->payload = p;
	f->handle = handle;
	f->flags = nwk_securityInUse() ? NWK_TXF_SECURE : 0;
	return TRUE;
}

/* Shortest valid command of each identifier; 0: not supported. */
static const uint8_t cmdMinLen[] = {
	[NWK_CMD_ROUTE_REQUEST] = NWK_CMD_ROUTE_REQ_MIN,
	[NWK_CMD_ROUTE_REPLY] = NWK_CMD_ROUTE_REPLY_MIN,
	[NWK_CMD_NETWORK_STATUS] = NWK_CMD_STATUS_LEN,
	[NWK_CMD_LEAVE] = NWK_CMD_LEAVE_LEN,
	[NWK_CMD_ROUTE_RECORD] = NWK_CMD_RREC_MIN,
	[NWK_CMD_REJOIN_REQUEST] = NWK_CMD_REJOIN_REQ_LEN,
	[NWK_CMD_REJOIN_RESPONSE] = NWK_CMD_REJOIN_RSP_LEN,
	[NWK_CMD_LINK_STATUS] = NWK_CMD_LINK_MIN,
	[NWK_CMD_NETWORK_REPORT] = NWK_CMD_REPORT_MIN,
	[NWK_CMD_NETWORK_UPDATE] = NWK_CMD_UPDATE_LEN,
	[NWK_CMD_ENDDEVTIMEOUT_REQUEST] = NWK_CMD_TIMEOUT_LEN,
	[NWK_CMD_ENDDEVTIMEOUT_RESPONSE] = NWK_CMD_TIMEOUT_LEN,
};

/* Octets the command of p needs for the addresses and list entries it says it
 * holds. The caller has checked cmdMinLen, which covers the octet read here. */
static uint16_t cmdLen(const uint8_t *p)
{
	uint16_t len = cmdMinLen[p[0]];

	switch (p[0]) {
	case NWK_CMD_ROUTE_REQUEST:
		if (p[1] & 0x20) { /* destination IEEE address */
			len += sizeof(extAddr_t);
		}
		break;
	case NWK_CMD_ROUTE_REPLY:
		if (p[1] & 0x10) { /* originator IEEE address */
			len += sizeof(extAddr_t);
		}
		if (p[1] & 0x20) { /* responder IEEE address */
			len += sizeof(extAddr_t);
		}
		break;
	case NWK_CMD_ROUTE_RECORD:
		len += (uint16_t)(2u * p[1]);
		break;
	case NWK_CMD_LINK_STATUS:
		len += (uint16_t)(NWK_CMD_LINK_ENTRY_LEN * (p[1] & 0x1f));
		break;
	case NWK_CMD_NETWORK_REPORT:
		len += (uint16_t)(2u * (p[1] & 0x1f));
		break;
	default:
		break;
	}
	return len;
}

bool nwk_cmdParse(const uint8_t *p, uint8_t len, nwkCmd_t *out)
{
	if (len < 1 || p[0] >= sizeof(cmdMinLen) || len < cmdMinLen[p[0]] || len < cmdLen(p)) {
		return FALSE;
	}
	memset(out, 0, sizeof(*out));
	out->cmdId = p[0];

	switch (p[0]) {
#if ZB_ROUTER_ROLE
	case NWK_CMD_ROUTE_REQUEST: {
		nwkCmd_routeReq_t *r = &out->rreq;

		r->options.reservedL = p[1] & 0x07;
		r->options.manyToOne = (p[1] >> 3) & 0x03;
		r->options.dstIeeeAddr = (p[1] >> 5) & 0x01;
		r->options.multicast = (p[1] >> 6) & 0x01;
		r->options.reservedH = (p[1] >> 7) & 0x01;
		r->routeReqId = p[2];
		r->dstAddr = zbi_get16(p + 3);
		r->pathCost = p[5];
		if (r->options.dstIeeeAddr) {
			memcpy(r->dstIeeeAddr, p + 6, sizeof(extAddr_t));
		}
		return TRUE;
	}

	case NWK_CMD_ROUTE_REPLY: {
		nwkCmd_routeReply_t *r = &out->rrep;
		const uint8_t *q = p + NWK_CMD_ROUTE_REPLY_MIN;

		r->options.originatorIeeeAddr = (p[1] >> 4) & 0x01;
		r->options.responderIeeeAddr = (p[1] >> 5) & 0x01;
		r->options.multicast = (p[1] >> 6) & 0x01;
		r->routeReqId = p[2];
		r->originatorAddr = zbi_get16(p + 3);
		r->responderAddr = zbi_get16(p + 5);
		r->pathCost = p[7];
		if (r->options.originatorIeeeAddr) {
			memcpy(r->originatorIeeeAddr, q, sizeof(extAddr_t));
			q += sizeof(extAddr_t);
		}
		if (r->options.responderIeeeAddr) {
			memcpy(r->responderIeeeAddr, q, sizeof(extAddr_t));
		}
		return TRUE;
	}

	case NWK_CMD_ROUTE_RECORD:
		out->rrec.relayCnt = p[1];
		out->rrec.relayList = (uint8_t *)(p + NWK_CMD_RREC_MIN);
		return TRUE;

	case NWK_CMD_REJOIN_REQUEST:
		/* One octet, whatever the size of the structure. */
		memcpy(&out->rejoinReq.capabilityInfo, p + 1, 1);
		return TRUE;

	case NWK_CMD_LINK_STATUS:
		out->linkSt.options.entryCnt = p[1] & 0x1f;
		out->linkSt.options.firstFrame = (p[1] >> 5) & 0x01;
		out->linkSt.options.lastFrame = (p[1] >> 6) & 0x01;
		return TRUE;

	case NWK_CMD_NETWORK_REPORT:
		memcpy(out->nwkReport.epid, p + 2, sizeof(extPANId_t));
		out->nwkReport.panIds = (uint8_t *)(p + NWK_CMD_REPORT_MIN);
		out->nwkReport.options.reportInfoCnt = p[1] & 0x1f;
		out->nwkReport.options.reportCmdId = (p[1] >> 5) & 0x07;
		return TRUE;

	case NWK_CMD_ENDDEVTIMEOUT_REQUEST:
		out->endDevTimeoutReq.reqTimeoutEnum = p[1];
		out->endDevTimeoutReq.endDevCfg = p[2];
		return TRUE;
#else
	/* Not processed by an end device (nwk-frames.md 3): the length was all
	 * that mattered, and the dispatch drops the frame. */
	case NWK_CMD_ROUTE_REQUEST:
	case NWK_CMD_ROUTE_REPLY:
	case NWK_CMD_ROUTE_RECORD:
	case NWK_CMD_REJOIN_REQUEST:
	case NWK_CMD_LINK_STATUS:
	case NWK_CMD_NETWORK_REPORT:
	case NWK_CMD_ENDDEVTIMEOUT_REQUEST:
		return TRUE;
#endif

	case NWK_CMD_NETWORK_STATUS:
		/* The address is always sent (nwk-frames.md 3.3). */
		out->nwkStatus.statusCode = p[1];
		out->nwkStatus.dstAddr = zbi_get16(p + 2);
		return TRUE;

	case NWK_CMD_LEAVE:
		out->leave.options.rejoin = (p[1] >> 5) & 0x01;
		out->leave.options.request = (p[1] >> 6) & 0x01;
		out->leave.options.removeChildren = (p[1] >> 7) & 0x01;
		return TRUE;

	case NWK_CMD_REJOIN_RESPONSE:
		out->rejoinRsp.nwkAddr = zbi_get16(p + 1);
		out->rejoinRsp.rejoinStatus = p[3];
		return TRUE;

	case NWK_CMD_NETWORK_UPDATE:
		memcpy(out->nwkUpdate.epid, p + 2, sizeof(extPANId_t));
		out->nwkUpdate.updateId = p[10];
		out->nwkUpdate.newPanId = zbi_get16(p + 11);
		out->nwkUpdate.options.updateInfoCnt = p[1] & 0x1f;
		out->nwkUpdate.options.updateCmdId = (p[1] >> 5) & 0x07;
		return TRUE;

	case NWK_CMD_ENDDEVTIMEOUT_RESPONSE:
		out->endDevTimeoutRsp.status = p[1];
		out->endDevTimeoutRsp.parentInfo = p[2];
		return TRUE;

	default:
		/* Unknown identifier, and link power delta (0x0d), which is not
		 * supported: the caller drops the frame. */
		return FALSE;
	}
}

uint8_t nwk_cmdBuild(uint8_t *p, const nwkCmd_t *cmd)
{
#if ZB_ROUTER_ROLE
	uint8_t n;
	uint8_t i;
#endif

	/* An end device sends only the first three (nwk-frames.md 3). */
	switch (cmd->cmdId) {
	case NWK_CMD_LEAVE:
		p[1] = (uint8_t)(((cmd->leave.options.rejoin & 0x01) << 5) |
			    ((cmd->leave.options.request & 0x01) << 6) |
			    ((cmd->leave.options.removeChildren & 0x01) << 7));
		p[0] = cmd->cmdId;
		return NWK_CMD_LEAVE_LEN;

	case NWK_CMD_REJOIN_REQUEST:
		p[0] = cmd->cmdId;
		memcpy(p + 1, &cmd->rejoinReq.capabilityInfo, 1);
		return NWK_CMD_REJOIN_REQ_LEN;

	case NWK_CMD_ENDDEVTIMEOUT_REQUEST:
		p[0] = cmd->cmdId;
		p[1] = cmd->endDevTimeoutReq.reqTimeoutEnum;
		p[2] = cmd->endDevTimeoutReq.endDevCfg;
		return NWK_CMD_TIMEOUT_LEN;

#if ZB_ROUTER_ROLE
	case NWK_CMD_ROUTE_REQUEST: {
		const nwkCmd_routeReq_t *r = &cmd->rreq;
		uint8_t len = NWK_CMD_ROUTE_REQ_MIN;

		p[1] = (uint8_t)((r->options.reservedL & 0x07) | ((r->options.manyToOne & 0x03) << 3) |
			    ((r->options.dstIeeeAddr & 0x01) << 5) |
			    ((r->options.multicast & 0x01) << 6) |
			    ((r->options.reservedH & 0x01) << 7));
		p[2] = r->routeReqId;
		zbi_put16(p + 3, r->dstAddr);
		p[5] = r->pathCost;
		if (r->options.dstIeeeAddr) {
			memcpy(p + 6, r->dstIeeeAddr, sizeof(extAddr_t));
			len += sizeof(extAddr_t);
		}
		p[0] = cmd->cmdId;
		return len;
	}

	case NWK_CMD_ROUTE_REPLY: {
		const nwkCmd_routeReply_t *r = &cmd->rrep;
		uint8_t *q = p + NWK_CMD_ROUTE_REPLY_MIN;

		p[1] = (uint8_t)(((r->options.originatorIeeeAddr & 0x01) << 4) |
			    ((r->options.responderIeeeAddr & 0x01) << 5) |
			    ((r->options.multicast & 0x01) << 6));
		p[2] = r->routeReqId;
		zbi_put16(p + 3, r->originatorAddr);
		zbi_put16(p + 5, r->responderAddr);
		p[7] = r->pathCost;
		if (r->options.originatorIeeeAddr) {
			memcpy(q, r->originatorIeeeAddr, sizeof(extAddr_t));
			q += sizeof(extAddr_t);
		}
		if (r->options.responderIeeeAddr) {
			memcpy(q, r->responderIeeeAddr, sizeof(extAddr_t));
			q += sizeof(extAddr_t);
		}
		p[0] = cmd->cmdId;
		return (uint8_t)(q - p);
	}

	case NWK_CMD_NETWORK_STATUS:
		p[1] = cmd->nwkStatus.statusCode;
		zbi_put16(p + 2, cmd->nwkStatus.dstAddr);
		p[0] = cmd->cmdId;
		return NWK_CMD_STATUS_LEN;

	case NWK_CMD_ROUTE_RECORD:
		n = cmd->rrec.relayCnt;
		if (n > NWK_CMD_RREC_MAX_RELAY) {
			return 0;
		}
		p[0] = cmd->cmdId;
		p[1] = n;
		if (n != 0) {
			memcpy(p + NWK_CMD_RREC_MIN, cmd->rrec.relayList, 2u * n);
		}
		return (uint8_t)(NWK_CMD_RREC_MIN + 2u * n);

	case NWK_CMD_REJOIN_RESPONSE:
		p[0] = cmd->cmdId;
		zbi_put16(p + 1, cmd->rejoinRsp.nwkAddr);
		p[3] = cmd->rejoinRsp.rejoinStatus;
		return NWK_CMD_REJOIN_RSP_LEN;

	case NWK_CMD_LINK_STATUS:
		n = cmd->linkSt.options.entryCnt & 0x1f;
		p[0] = cmd->cmdId;
		p[1] = (uint8_t)(n | ((cmd->linkSt.options.firstFrame & 0x01) << 5) |
			    ((cmd->linkSt.options.lastFrame & 0x01) << 6));
		for (i = 0; i < n; i++) {
			const linkStatus_entry_t *e = &cmd->linkSt.linkStatusList[i];
			uint8_t *q = p + NWK_CMD_LINK_MIN + NWK_CMD_LINK_ENTRY_LEN * i;

			zbi_put16(q, e->neighborNwkAddr);
			q[2] = (uint8_t)((e->linkStatus.incomingCost & 0x07) |
				    ((e->linkStatus.outingCost & 0x07) << 4));
		}
		return (uint8_t)(NWK_CMD_LINK_MIN + NWK_CMD_LINK_ENTRY_LEN * n);

	case NWK_CMD_NETWORK_REPORT:
		n = cmd->nwkReport.options.reportInfoCnt & 0x1f;
		p[0] = cmd->cmdId;
		p[1] = (uint8_t)(n | ((cmd->nwkReport.options.reportCmdId & 0x07) << 5));
		memcpy(p + 2, cmd->nwkReport.epid, sizeof(extPANId_t));
		if (n != 0) {
			memcpy(p + NWK_CMD_REPORT_MIN, cmd->nwkReport.panIds, 2u * n);
		}
		return (uint8_t)(NWK_CMD_REPORT_MIN + 2u * n);

	case NWK_CMD_NETWORK_UPDATE:
		p[0] = cmd->cmdId;
		p[1] = (uint8_t)((cmd->nwkUpdate.options.updateInfoCnt & 0x1f) |
			    ((cmd->nwkUpdate.options.updateCmdId & 0x07) << 5));
		memcpy(p + 2, cmd->nwkUpdate.epid, sizeof(extPANId_t));
		p[10] = cmd->nwkUpdate.updateId;
		zbi_put16(p + 11, cmd->nwkUpdate.newPanId);
		return NWK_CMD_UPDATE_LEN;

	case NWK_CMD_ENDDEVTIMEOUT_RESPONSE:
		p[0] = cmd->cmdId;
		p[1] = cmd->endDevTimeoutRsp.status;
		p[2] = cmd->endDevTimeoutRsp.parentInfo;
		return NWK_CMD_TIMEOUT_LEN;
#endif

	default:
		return 0;
	}
}
