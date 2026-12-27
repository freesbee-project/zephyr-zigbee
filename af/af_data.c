/* SPDX-License-Identifier: Apache-2.0 */
/* AF data path (af.md 2 to 7): application data requests, APS confirms,
 * indications delivered to ZDO and to application endpoints, and reassembled
 * data. Endpoint registry and descriptors are open SDK code; this file only
 * reads them.
 *
 * Ownership: an indication handed in as a packet buffer is consumed on every
 * path; application endpoints receive an event-buffer copy and own it. */
#include "zbi.h"
#include "zb_af.h"
#include "aps_api.h"
#include "aps_if.h"
#include "zb_buffer.h"
#include "ev_buffer.h"

/* An application copy: aps_data_ind_t, then the 16-bit ASDU length, then the
 * ASDU. Same layout as the reassembled data built by APS (aps.md 8.2). */
#define IND_LEN_OFF  ((uint16_t)sizeof(aps_data_ind_t))
#define IND_ASDU_OFF ((uint32_t)sizeof(aps_data_ind_t) + 2u)

/* Largest unfragmented payload: the APS request takes an 8-bit length. */
#define AF_UNFRAG_MAX 255u

/* Endpoint with number ep, or NULL. ZDO (0) is not in this table. */
static af_endpoint_descriptor_t *epFind(uint8_t ep)
{
	af_endpoint_descriptor_t *tbl = af_epDescriptorGet();
	uint8_t n = af_availableEpNumGet();
	uint8_t i;

	if (tbl == NULL || ep == ZDO_EP) {
		return NULL;
	}
	for (i = 0; i < n; i++) {
		if (tbl[i].ep == ep) {
			return &tbl[i];
		}
	}
	return NULL;
}

/* The endpoint takes a frame of this profile (af.md 4.3): its own profile,
 * the wildcard, or the Light Link profile; and it has a receive callback. */
static bool profileOk(uint16_t profile, const af_endpoint_descriptor_t *d)
{
	const af_simple_descriptor_t *sd = d->correspond_simple_desc;

	if (sd == NULL || d->cb_rx == NULL) {
		return FALSE;
	}
	return (bool)(profile == sd->app_profile_id || profile == WILDCARD_PROFILE_ID ||
		      profile == LL_PROFILE_ID);
}

/* Event-buffer copy of an indication for one application endpoint. The
 * endpoint's receive callback takes ownership. FALSE: no buffer. */
static bool deliverCopy(const af_endpoint_descriptor_t *d, const aps_data_ind_t *src,
			const uint8_t *asdu, uint16_t len)
{
	aps_data_ind_t ind;
	uint8_t *ev;

	if (IND_ASDU_OFF + (uint32_t)len > 0xFFFFu) {
		return FALSE;
	}
	ind = *src;
	ind.dst_ep = d->ep;
	if (ind.profile_id == WILDCARD_PROFILE_ID) {
		ind.profile_id = d->correspond_simple_desc->app_profile_id;
	}
	ev = aps_evInd(&ind, asdu, len);
	if (ev == NULL) {
		return FALSE;
	}
	d->cb_rx(ev);
	return TRUE;
}

/* Application delivery by destination endpoint (af.md 4.3). 0xFF goes to
 * every matching application endpoint; the rest stop when memory runs out. */
static void deliverApp(const aps_data_ind_t *ind, const uint8_t *asdu, uint16_t len)
{
	af_endpoint_descriptor_t *tbl;
	af_endpoint_descriptor_t *d;
	uint8_t n;
	uint8_t i;

	tbl = af_epDescriptorGet();
	n = af_availableEpNumGet();
	if (tbl == NULL) {
		return;
	}
	for (i = 0; i < n; i++) {
		bool one = ind->dst_ep != AF_BROADCAST_EP;

		d = &tbl[i];
		if (d->ep == ZDO_EP || (one ? d->ep != ind->dst_ep : d->ep == AF_BROADCAST_EP)) {
			continue;
		}
		if (profileOk(ind->profile_id, d) && !deliverCopy(d, ind, asdu, len)) {
			break;
		}
		if (one) {
			break;
		}
	}
}

/* The ASDU of a packet-buffer indication lies inside that buffer. */
static bool asduInBuf(const zb_buf_t *buf, const aps_data_ind_t *ind)
{
	const uint8_t *start = buf->buf;
	const uint8_t *end = buf->buf + ZB_BUF_SIZE;

	return ind->asdu >= start && ind->asdu <= end &&
	       (uint32_t)ind->asduLength <= (uint32_t)(end - ind->asdu);
}

/* Data request (af.md 2). */
uint8_t af_dataSend(uint8_t srcEp, epInfo_t *pDstEpInfo, uint16_t clusterId, uint16_t cmdPldLen, uint8_t *cmdPld, uint8_t *apsCnt)
{
	aps_data_req_t req;
	uint8_t mode;
	uint8_t cnt;
	bool frag;

	/* The counter is new even when the request is refused (af.md 2.1). */
	cnt = aps_get_counter_value();
	if (apsCnt != NULL) {
		*apsCnt = cnt;
	}
	if (pDstEpInfo == NULL || cmdPld == NULL) {
		return 1;
	}

	mode = pDstEpInfo->dstAddrMode;
	if (mode > APS_LONG_DSTADDR_WITHEP) {
		mode = APS_DSTADDR_EP_NOTPRESETNT; /* reserved values act as binding */
	}

	memset(&req, 0, sizeof req);
	req.asdu = cmdPld;
	req.profile_id = pDstEpInfo->profileId;
	req.cluster_id = clusterId;
	req.src_endpoint = srcEp;
	req.tx_options = pDstEpInfo->txOptions;
	req.radius = pDstEpInfo->radius;
	req.dst_addr_mode = mode;
	req.enableNWKsecurity = (pDstEpInfo->txOptions & APS_TX_OPT_DISABLE_NWK_KEY) == 0;
	req.apsCnt = cnt;
	req.useAlias = pDstEpInfo->useAlias;
	req.aliasSrcAddr = pDstEpInfo->aliasSrcAddr;
	req.aliasSeqNum = pDstEpInfo->aliasSeqNum;
	if (mode != APS_DSTADDR_EP_NOTPRESETNT) {
		/* Both unions begin with the short address and the extended one. */
		memcpy(&req.aps_addr, &pDstEpInfo->dstAddr,
		       mode == APS_LONG_DSTADDR_WITHEP ? sizeof(addrExt_t) : sizeof(uint16_t));
		if (mode != APS_SHORT_GROUPADDR_NOEP) {
			req.aps_addr.dst_endpoint = pDstEpInfo->dstEp;
		}
	}

	frag = (pDstEpInfo->txOptions & APS_TX_OPT_FRAG_PERMITTED) != 0;
	if (frag && cmdPldLen > aps_ib.aps_fragment_payload_size) {
		if (aps_ib.aps_fragment_payload_size == 0 || mode == APS_DSTADDR_EP_NOTPRESETNT) {
			return 1;
		}
		if (mode == APS_SHORT_GROUPADDR_NOEP ||
		    (mode == APS_SHORT_DSTADDR_WITHEP &&
		     !ZBI_IS_UNICAST(pDstEpInfo->dstAddr.shortAddr))) {
			return 11;
		}
		req.tx_options |= APS_TX_OPT_ACK_TX | APS_TX_OPT_FRAG_PERMITTED;
		return apsDataFragmentRequest(&req, cmdPld, cmdPldLen);
	}

	if (cmdPldLen > AF_UNFRAG_MAX) {
		return 6;
	}
	/* Sent as an ordinary frame, without the extended header. */
	req.tx_options &= (uint8_t)~APS_TX_OPT_FRAG_PERMITTED;
	req.asdu_length = (uint8_t)cmdPldLen;
	return apsDataRequest(&req, cmdPld, (uint8_t)cmdPldLen);
}

/* Confirm (af.md 3). arg is an event buffer, freed here. */
void af_dataCnfHandler(void *arg)
{
	apsdeDataConf_t *cnf = (apsdeDataConf_t *)arg;
	af_endpoint_descriptor_t *d;

	if (cnf == NULL) {
		return;
	}
	if (cnf->srcEndpoint == ZDO_EP) {
		d = af_zdoSimpleDescriptorGet();
	} else {
		d = epFind(cnf->srcEndpoint);
	}
	if (d != NULL && d->cb_cnf != NULL) {
		d->cb_cnf(arg);
	}
	ev_buf_free((uint8_t *)arg);
}

/* Indication (af.md 4). arg is a packet buffer whose start is the
 * aps_data_ind_t, or an event buffer of APS local delivery (aps.md 7.4 binding
 * to the own device), which has the same header and no length field. */
void af_aps_data_entry(void *arg)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)arg;
	af_endpoint_descriptor_t *z;
	zb_buf_t *buf;

	if (arg == NULL) {
		return;
	}
	if (is_ev_buf(arg)) {
		/* A ZDO indication needs a packet buffer, so it is dropped here. */
		if (ind->dst_ep != ZDO_EP) {
			deliverApp(ind, ind->asdu, ind->asduLength);
		}
		ev_buf_free((uint8_t *)arg);
		return;
	}

	buf = (zb_buf_t *)arg;
	if (ind->dst_ep == ZDO_EP) {
		z = af_zdoSimpleDescriptorGet();
		if (ind->profile_id == ZDO_PROFILE_ID && z != NULL && z->cb_rx != NULL) {
			z->cb_rx(buf); /* ZDO owns and frees the buffer */
			return;
		}
		zb_buf_free(buf);
		return;
	}
	if (asduInBuf(buf, ind)) {
		deliverApp(ind, ind->asdu, ind->asduLength);
	}
	zb_buf_free(buf);
}

/* Reassembled data (af.md 5). arg is an event buffer, owned here until an
 * application endpoint takes it. */
void af_aps_data_fragment_entry(void *arg)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)arg;
	af_endpoint_descriptor_t *d = NULL;

	if (arg == NULL) {
		return;
	}
	if (ind->dst_ep != ZDO_EP && ind->dst_ep != AF_BROADCAST_EP &&
	    ind->dst_addr_mode != APS_SHORT_GROUPADDR_NOEP &&
	    zbi_get16((const uint8_t *)arg + IND_LEN_OFF) == ind->asduLength) {
		d = epFind(ind->dst_ep);
	}
	if (d != NULL && profileOk(ind->profile_id, d)) {
		if (ind->profile_id == WILDCARD_PROFILE_ID) {
			ind->profile_id = d->correspond_simple_desc->app_profile_id;
		}
		d->cb_rx(arg);
		return;
	}
	ev_buf_free((uint8_t *)arg);
}
