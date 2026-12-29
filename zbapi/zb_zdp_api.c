/* SPDX-License-Identifier: Apache-2.0 */
/* ZDP client functions of zb_api.h (zbapi.md 6): each serialises its request
 * as zdo.md 5.3 and hands it to ZDO's sender. Requests that do not leave the
 * device (own address, own binding table, own channel) are applied here.
 * Also the Device_annce and Parent_annce entry points. */
#include "zbi.h"
#include "zbi_tick.h"
#include "zdo_int.h"

/* Longest ZDP payload zdo_send_req accepts (zdp_client.c ZDP_SEND_MAX). */
#define ZBAPI_ZDP_MAX        64
/* Broadcast to all devices with an active receiver (zbapi.md 6). */
#define ZBAPI_ADDR_RX_ON     0xFFFD
/* Own channel change after a Mgmt_NWK_Update_req with 0xFE (zdo.md 8). */
#define ZBAPI_OWN_CHANNEL_MS 460u

/* Frame payload of every request starts with the TSN. */
#define ZBAPI_TSN_LEN 1

/* ---- sending ------------------------------------------------------------ */

/* Sends pdu (length len, first octet filled here with the TSN) to dst as a
 * unicast or broadcast request. *seqNo receives the TSN when given. A missing
 * buffer gives ZDO_INSUFFICIENT_SPACE; a send that fails later is not reported
 * (zbapi.md 3). */
static zdo_status_t zdpSend(uint16_t dst, uint16_t cluster, uint8_t *pdu, uint8_t len, uint8_t *seqNo, zdo_callback indCb)
{
	zdo_zdp_req_t req;
	zb_buf_t *probe;
	uint8_t tsn;

	if (len == 0 || len > ZBAPI_ZDP_MAX) {
		return ZDO_INVALID_REQUEST;
	}
	/* zdo_send_req does not report a missing buffer, so one is probed here. */
	probe = zb_buf_allocate();
	if (probe == NULL) {
		return ZDO_INSUFFICIENT_SPACE;
	}
	(void)zb_buf_free(probe);

	tsn = zdp_seqNext();
	pdu[0] = tsn;
	memset(&req, 0, sizeof req);
	req.zdu = pdu;
	req.zduLen = len;
	req.cluster_id = cluster;
	req.dst_addr_mode = SHORT_ADDR_MODE;
	req.dst_nwk_addr = dst;
	req.zdoRspReceivedIndCb = indCb;
	req.zdpSeqNum = tsn;
	zdo_send_req(&req);
	if (seqNo != NULL) {
		*seqNo = tsn;
	}
	return ZDO_SUCCESS;
}

/* Octets of a cluster list of n entries of 2 octets each, written at p. */
static uint8_t *putList(uint8_t *p, const uint16_t *list, uint8_t n)
{
	uint8_t i;

	for (i = 0; i < n; i++) {
		p = zbi_put16(p, list[i]);
	}
	return p;
}

/* ---- address and descriptor requests (zdo.md 5.3) ---------------------- */

zdo_status_t zb_zdoNwkAddrReq(uint16_t dstNwkAddr, zdo_nwk_addr_req_t *pReq, uint8_t *seqNo,
			      zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	memcpy(p, pReq->ieee_addr_interest, EXT_ADDR_LEN);
	p += EXT_ADDR_LEN;
	*p++ = pReq->req_type;
	*p++ = pReq->start_index;
	return zdpSend(dstNwkAddr, NWK_ADDR_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo, indCb);
}

zdo_status_t zb_zdoIeeeAddrReq(uint16_t dstNwkAddr, zdo_ieee_addr_req_t *pReq, uint8_t *seqNo,
			       zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	p = zbi_put16(p, pReq->nwk_addr_interest);
	*p++ = pReq->req_type;
	*p++ = pReq->start_index;
	return zdpSend(dstNwkAddr, IEEE_ADDR_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo, indCb);
}

zdo_status_t zb_zdoSimpleDescReq(uint16_t dstNwkAddr, zdo_simple_descriptor_req_t *pReq, uint8_t *seqNo,
				 zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	p = zbi_put16(p, pReq->nwk_addr_interest);
	*p++ = pReq->endpoint;
	return zdpSend(dstNwkAddr, SIMPLE_DESC_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo, indCb);
}

/* The four requests whose payload is the NWK address of interest only. */
static zdo_status_t addrOnlyReq(uint16_t dstNwkAddr, uint16_t cluster, const zdo_node_descriptor_req_t *pReq,
				uint8_t *seqNo, zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_TSN_LEN + 2];

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	(void)zbi_put16(pdu + ZBAPI_TSN_LEN, pReq->nwk_addr_interest);
	return zdpSend(dstNwkAddr, cluster, pdu, sizeof pdu, seqNo, indCb);
}

zdo_status_t zb_zdoNodeDescReq(uint16_t dstNwkAddr, zdo_node_descriptor_req_t *pReq, uint8_t *seqNo,
			       zdo_callback indCb)
{
	return addrOnlyReq(dstNwkAddr, NODE_DESC_REQ_CLID, pReq, seqNo, indCb);
}

zdo_status_t zb_zdoPowerDescReq(uint16_t dstNwkAddr, zdo_power_descriptor_req_t *pReq, uint8_t *seqNo,
				zdo_callback indCb)
{
	return addrOnlyReq(dstNwkAddr, POWER_DESC_REQ_CLID, pReq, seqNo, indCb);
}

zdo_status_t zb_zdoActiveEpReq(uint16_t dstNwkAddr, zdo_active_ep_req_t *pReq, uint8_t *seqNo,
			       zdo_callback indCb)
{
	return addrOnlyReq(dstNwkAddr, ACTIVE_EP_REQ_CLID, pReq, seqNo, indCb);
}

zdo_status_t zb_zdoComplexDescReq(uint16_t dstNwkAddr, zdo_complex_descriptor_req_t *pReq, uint8_t *seqNo,
				  zdo_callback indCb)
{
	return addrOnlyReq(dstNwkAddr, COMPLEX_DESC_REQ_CLID, pReq, seqNo, indCb);
}

zdo_status_t zb_zdoUserDescReq(uint16_t dstNwkAddr, zdo_user_descriptor_req_t *pReq, uint8_t *seqNo,
			       zdo_callback indCb)
{
	return addrOnlyReq(dstNwkAddr, USER_DESC_REQ_CLID, pReq, seqNo, indCb);
}

zdo_status_t zb_zdoMatchDescReq(uint16_t dstNwkAddr, zdo_match_descriptor_req_t *pReq, uint8_t *seqNo,
				zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;
	uint8_t nIn, nOut;
	const uint16_t *out;
	const uint8_t listMax = (uint8_t)(sizeof(pReq->cluster_list) / sizeof(pReq->cluster_list[0]));

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	nIn = pReq->num_in_clusters;
	nOut = pReq->num_out_clusters;
	if ((uint16_t)nIn + nOut > listMax) {
		return ZDO_INVALID_REQUEST;
	}
	/* The in clusters come first in cluster_list, the out clusters after. */
	out = &pReq->cluster_list[nIn];
	p = zbi_put16(p, pReq->nwk_addr_interest);
	p = zbi_put16(p, pReq->profile_id);
	*p++ = nIn;
	p = putList(p, pReq->cluster_list, nIn);
	*p++ = nOut;
	p = putList(p, out, nOut);
	return zdpSend(dstNwkAddr, MATCH_DESC_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo, indCb);
}

zdo_status_t zb_zdoSystemServerDiscoveryReq(uint16_t serverMask, uint8_t *seqNo, zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_TSN_LEN + 2];

	(void)zbi_put16(pdu + ZBAPI_TSN_LEN, serverMask);
	return zdpSend(ZBAPI_ADDR_RX_ON, SYSTEM_SERVER_DISCOVERY_REQ_CLID, pdu, sizeof pdu, seqNo,
		       indCb);
}

/* ---- binding (zdo.md 6.7, 6.8) ----------------------------------------- */

/* Binding of this device's own table: the ZDP status of zdo.md 6.7. */
zdo_status_t localBindUnbind(bool isBinding, const zdo_bind_req_t *pReq)
{
	aps_me_bind_req_t req;
	aps_status_t st;

	if (pReq->src_endpoint == 0 || pReq->src_endpoint == 0xFF) {
		return ZDO_INVALID_EP;
	}
	if (pReq->dst_addr_mode == LONG_EXADDR_DSTENDPOINT && pReq->dst_endpoint == 0) {
		return ZDO_INVALID_EP;
	}
	if (pReq->dst_addr_mode != LONG_EXADDR_DSTENDPOINT &&
	    pReq->dst_addr_mode != SHORT_GROUPADDR_NODSTENDPOINT) {
		return ZDO_INVALID_EP;
	}

	memset(&req, 0, sizeof req);
	memcpy(req.ext_src_addr, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
	req.src_ep = pReq->src_endpoint;
	req.cid16_l = pReq->cid16_l;
	req.cid16_h = pReq->cid16_h;
	req.dst_addr_mode = pReq->dst_addr_mode;
	if (pReq->dst_addr_mode == LONG_EXADDR_DSTENDPOINT) {
		memcpy(req.dst_ext_addr, pReq->dst_ext_addr, EXT_ADDR_LEN);
		req.dst_ep = pReq->dst_endpoint;
	} else {
		req.dst_group_addr = pReq->dst_group_addr;
	}

	if (isBinding) {
		st = aps_me_bind_req(&req);
		if (st == APS_STATUS_SUCCESS) {
			return ZDO_SUCCESS;
		}
		return (st == APS_STATUS_TABLE_FULL) ? ZDO_TABLE_FULL : ZDO_NOT_SUPPORTED;
	}
	st = aps_me_unbind_req(&req);
	if (st == APS_STATUS_SUCCESS) {
		return ZDO_SUCCESS;
	}
	return (st == APS_STATUS_INVALID_BINDING) ? ZDO_NO_ENTRY : ZDO_NOT_SUPPORTED;
}

zdo_status_t zb_zdoBindUnbindReq(bool isBinding, zdo_bind_req_t *pReq, uint8_t *seqNo,
				 zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;
	uint16_t dst;
	uint16_t idx;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	if (memcmp(pReq->src_addr, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN) == 0) {
		return localBindUnbind(isBinding, pReq);
	}
	/* The request goes to the device that owns the source entry. */
	if (zb_ShortAddrByExtAddr(&dst, pReq->src_addr, &idx) != 0) {
		return ZDO_DEVICE_NOT_FOUND;
	}

	memcpy(p, pReq->src_addr, EXT_ADDR_LEN);
	p += EXT_ADDR_LEN;
	*p++ = pReq->src_endpoint;
	*p++ = pReq->cid16_l;
	*p++ = pReq->cid16_h;
	*p++ = pReq->dst_addr_mode;
	if (pReq->dst_addr_mode == SHORT_GROUPADDR_NODSTENDPOINT) {
		p = zbi_put16(p, pReq->dst_group_addr);
	} else if (pReq->dst_addr_mode == LONG_EXADDR_DSTENDPOINT) {
		memcpy(p, pReq->dst_ext_addr, EXT_ADDR_LEN);
		p += EXT_ADDR_LEN;
		*p++ = pReq->dst_endpoint;
	} else {
		return ZDO_INVALID_REQUEST;
	}
	return zdpSend(dst, isBinding ? BIND_REQ_CLID : UNBIND_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo,
		       indCb);
}

zdo_status_t zb_zdoEndDeviceBindReq(zdo_edBindReq_t *pReq, uint8_t *seqNo, zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;
	const uint8_t inMax = (uint8_t)(sizeof(pReq->in_cluster_lst) / sizeof(pReq->in_cluster_lst[0]));
	const uint8_t outMax = (uint8_t)(sizeof(pReq->out_cluster_lst) / sizeof(pReq->out_cluster_lst[0]));

	if (pReq == NULL || pReq->num_in_clusters > inMax || pReq->num_out_clusters > outMax) {
		return ZDO_INVALID_REQUEST;
	}
	p = zbi_put16(p, pReq->binding_target_addr);
	memcpy(p, pReq->src_ext_addr, EXT_ADDR_LEN);
	p += EXT_ADDR_LEN;
	*p++ = pReq->src_endpoint;
	p = zbi_put16(p, pReq->profile_id);
	*p++ = pReq->num_in_clusters;
	p = putList(p, pReq->in_cluster_lst, pReq->num_in_clusters);
	*p++ = pReq->num_out_clusters;
	p = putList(p, pReq->out_cluster_lst, pReq->num_out_clusters);
	return zdpSend(pReq->binding_target_addr, END_DEVICE_BIND_REQ_CLID, pdu, (uint8_t)(p - pdu),
		       seqNo, indCb);
}

/* ---- management requests (zdo.md 5.3, 6.9-6.16) ------------------------- */

/* Mgmt_LQI_req and Mgmt_Bind_req: the start index only. */
static zdo_status_t startIndexReq(uint16_t dst, uint16_t cluster, uint8_t startIndex, uint8_t *seqNo,
				  zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_TSN_LEN + 1];

	pdu[ZBAPI_TSN_LEN] = startIndex;
	return zdpSend(dst, cluster, pdu, sizeof pdu, seqNo, indCb);
}

zdo_status_t zb_mgmtLqiReq(uint16_t dstNwkAddr, zdo_mgmt_lqi_req_t *pReq, uint8_t *seqNo, zdo_callback indCb)
{
	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	return startIndexReq(dstNwkAddr, MGMT_LQI_REQ_CLID, pReq->start_index, seqNo, indCb);
}

zdo_status_t zb_mgmtBindReq(uint16_t dstNwkAddr, zdo_mgmt_bind_req_t *pReq, uint8_t *seqNo,
			    zdo_callback indCb)
{
	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	return startIndexReq(dstNwkAddr, MGMT_BIND_REQ_CLID, pReq->start_index, seqNo, indCb);
}

zdo_status_t zb_mgmtLeaveReq(uint16_t dstNwkAddr, zdo_mgmt_leave_req_t *pReq, uint8_t *seqNo,
			     zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_TSN_LEN + EXT_ADDR_LEN + 1];
	uint8_t flags = 0;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	if (pReq->lr_bitfields.remove_children) {
		flags |= 0x40;
	}
	if (pReq->lr_bitfields.rejoin) {
		flags |= 0x80;
	}
	memcpy(pdu + ZBAPI_TSN_LEN, pReq->device_addr, EXT_ADDR_LEN);
	pdu[ZBAPI_TSN_LEN + EXT_ADDR_LEN] = flags;
	return zdpSend(dstNwkAddr, MGMT_LEAVE_REQ_CLID, pdu, sizeof pdu, seqNo, indCb);
}

/* Mgmt_Permit_Joining_req. 0xFF means "enabled without time limit" and is
 * sent as the value the receiver uses for it (zdo.md 6.11). */
zdo_status_t zb_mgmtPermitJoinReq(uint16_t dstNwkAddr, uint8_t permitJoinDuration, uint8_t tcSignificance,
				  uint8_t *seqNo, zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_TSN_LEN + 2];
	uint8_t duration = (permitJoinDuration == 0xFF) ? 0xFE : permitJoinDuration;
	zdo_status_t st;

	if (dstNwkAddr == NIB_NETWORK_ADDRESS()) {
		/* Own address: local permit joining only, no frame, no TSN. */
#if ZB_ED_ROLE
		return ZDO_INVALID_REQUEST;
#else
		return zb_nlmePermitJoiningRequest(duration);
#endif
	}

	pdu[ZBAPI_TSN_LEN] = duration;
	pdu[ZBAPI_TSN_LEN + 1] = tcSignificance;
	if (ZBI_IS_UNICAST(dstNwkAddr)) {
		return zdpSend(dstNwkAddr, MGMT_PERMIT_JOINING_REQ_CLID, pdu, sizeof pdu, seqNo,
			       indCb);
	}
	/* Broadcast: no response is expected, so no callback; a router or
	 * coordinator applies the change locally as well. That comes first and
	 * its failure is reported: it needs a buffer, and a host told that the
	 * network is open or closed must not be wrong about this device. */
#if ZB_ROUTER_ROLE
	st = zb_nlmePermitJoiningRequest(duration);
	if (st != ZDO_SUCCESS) {
		return st;
	}
#endif
	st = zdpSend(dstNwkAddr, MGMT_PERMIT_JOINING_REQ_CLID, pdu, sizeof pdu, seqNo, NULL);
	return st;
}

/* ---- own channel change of Mgmt_NWK_Update_req 0xFE --------------------- */

#if ZB_ROUTER_ROLE || ZB_ED_ROLE
static ev_timer_event_t *ownChannelEvt;
static uint32_t ownChannelMask;

/* TRUE when mask holds exactly one channel of 11..26. */
static bool singleChannel(uint32_t mask)
{
	return mask != 0 && (mask & (mask - 1)) == 0 &&
	       (mask & ~ZB_TRANSCEIVER_ALL_CHANNELS_MASK) == 0;
}

static int ownChannelRun(void)
{
#if ZB_ED_ROLE
	/* An end device rejoins on the new channel (zdo.md 4.6). */
	if (g_zbNwkCtx.joined) {
		(void)zdo_nwkRejoinStart(ownChannelMask,
					 zdo_cfg_attributes.config_nwk_scan_duration);
	}
#else
	{
		uint8_t ch = 0;

		while (((ownChannelMask >> ch) & 1) == 0) {
			ch++;
		}
		zb_MacChannelSet(ch);
		g_zbMacPib.phyChannelCur = ch;
		g_zbNIB.txTotal = 0;
		g_zbNIB.txFail = 0;
		zb_info_save(NULL);
	}
#endif
	return -1; /* one shot */
}

static int ownChannelCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&ownChannelEvt, ownChannelRun());
}

static void ownChannelLater(uint32_t mask)
{
	ownChannelMask = mask;
	if (!zbi_timerStart(&ownChannelEvt, ownChannelCb, ZBAPI_OWN_CHANNEL_MS)) {
		(void)ownChannelRun(); /* at once instead */
	}
}
#endif

zdo_status_t zb_mgmtNwkUpdateReq(uint16_t dstNwkAddr, zdo_mgmt_nwk_update_req_t *pReq, uint8_t *seqNo,
				 zdo_callback indCb)
{
	uint8_t pdu[ZBAPI_ZDP_MAX];
	uint8_t *p = pdu + ZBAPI_TSN_LEN;
	uint8_t dur;
	zdo_status_t st;

	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	dur = pReq->scan_duration;
	if (dur == 0xFE && !singleChannel(pReq->scan_ch)) {
		return ZDO_INVALID_REQUEST;
	}

	p = zbi_put32(p, pReq->scan_ch);
	*p++ = dur;
	if (dur <= 5) {
		*p++ = pReq->scan_cnt;
	} else if (dur == 0xFE || dur == 0xFF) {
		/* The own update id is incremented and sent. */
		g_zbNIB.updateId++;
		*p++ = g_zbNIB.updateId;
		if (dur == 0xFF) {
			p = zbi_put16(p, pReq->nwk_manager_addr);
		}
	}
	st = zdpSend(dstNwkAddr, MGMT_NWK_UPDATE_REQ_CLID, pdu, (uint8_t)(p - pdu), seqNo, indCb);
#if ZB_ROUTER_ROLE || ZB_ED_ROLE
	if (st == ZDO_SUCCESS && dur == 0xFE) {
		ownChannelLater(pReq->scan_ch);
	}
#endif
	return st;
}

/* ---- Device_annce and Parent_annce -------------------------------------- */

uint8_t zb_zdoSendDevAnnance(void)
{
	zdo_devAnnounce();
	return RET_OK;
}

void zb_zdoSendParentAnnce(void)
{
	zdo_parentAnnceStart();
}
