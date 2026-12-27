/* SPDX-License-Identifier: Apache-2.0 */
/* ZDP server (zdo.md 6.1 to 6.8, 6.6): address, descriptor, active endpoint,
 * match descriptor, system server discovery, bind and unbind requests, and
 * End_Device_Bind (served by the coordinator). Who defines what: zdo_int.h.
 *
 * Every Indicate function gets a packet buffer that holds an aps_data_ind_t
 * with the ASDU starting at the TSN; it frees the buffer on every path, or
 * hands it to a timer that does. Responses are copied by AF, so they need no
 * packet buffer. */
#include "zdo_int.h"
#include "zb_af.h"
#include "aps_api.h"
#include "nwk.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"
#include "ev_timer.h"
#include "ev_buffer.h"
#include "zb_buffer.h"

#define ZDP_RSP_MAX         ZDO_CMD_PAYLOAD_MAX
/* Address requests are answered 200 ms after reception (zdo.md 6.2). */
#define ZDP_ADDR_WAIT_MS    200
/* End_Device_Bind: wait for the partner, and between the steps (zdo.md 6.8). */
#define ZDP_EDB_WAIT_MS     20000
#define ZDP_CHILD_MAX       15
#define ZDP_EP_MAX          240
/* Green Power endpoint: accepted by router-class devices only. */
#define ZDP_EP_GP           242
#define ZDP_ACTIVE_EP_MAX   MAX_ACTIVE_EP_NUMBER
#define ZDP_MATCH_MAX       16
#define ZDP_EDB_CLUSTER_MAX 16

/* A simple descriptor response may be longer. A secured frame of 116 octets
 * leaves 82 for it behind the NWK and APS headers, AF takes 80; the source
 * IEEE address in the NWK header leaves 74. */
#define ZDP_SIMPLE_RSP_MAX      80u
#define ZDP_SIMPLE_RSP_IEEE_MAX 74u

#define ZDP_ADDR_LEN 8

/* Fixed sizes of the request fields used here, with the TSN. */
#define ZDP_NWK_REQ_LEN     11 /* TSN, IEEE (8), type, start index */
#define ZDP_IEEE_REQ_LEN    5  /* TSN, NWK (2), type, start index */
#define ZDP_DESC_REQ_LEN    3  /* TSN, NWK (2) */
#define ZDP_SIMPLE_REQ_LEN  4
#define ZDP_MATCH_FIXED_LEN 6  /* TSN, NWK, profile, in count */
#define ZDP_BIND_FIXED_LEN  13 /* TSN, source IEEE, endpoint, cluster, mode */
#define ZDP_BIND_GROUP_LEN  15
#define ZDP_BIND_EXT_LEN    22

/* ---- common helpers ------------------------------------------------------ */

static uint16_t ownShort(void)
{
	return NIB_NETWORK_ADDRESS();
}

static bool isOwnIeee(const uint8_t *ext)
{
	return memcmp(ext, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) == 0;
}

static bool isBroadcastReq(const aps_data_ind_t *ind)
{
	return !ZBI_IS_UNICAST(ind->dst_addr);
}

/* Response to the requester: the request cluster with bit 15 set. */
static void rspSend(const aps_data_ind_t *ind, const uint8_t *pdu, uint8_t len)
{
	(void)zdp_frameSend(ind->src_short_addr, (uint16_t)(ind->cluster_id | 0x8000), pdu, len);
}

#if ZB_ROUTER_ROLE
/* An end-device child of this device (zdo.md 6.2). */
static bool isEdChild(const zb_normal_neighbor_entry_t *e)
{
	return e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED &&
	       e->relationship == NEIGHBOR_IS_CHILD;
}

static uint8_t edChildCount(void)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t i, n = 0;

	for (i = 0; (e = zb_NeighborEntryGetFromIdx(i)) != NULL; i++) {
		if (isEdChild(e)) {
			n++;
		}
	}
	return n;
}

/* Short address of the k-th end-device child in table order. */
static uint16_t edChildAt(uint8_t k)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t i, n = 0;

	for (i = 0; (e = zb_NeighborEntryGetFromIdx(i)) != NULL; i++) {
		if (isEdChild(e)) {
			if (n == k) {
				return zb_shortAddrByIdx(e->addrmapIdx);
			}
			n++;
		}
	}
	return ZBI_ADDR_NONE;
}
#endif /* ZB_ROUTER_ROLE */

/* Whether addr is this device or one of its end-device children. */
static bool findByShort(uint16_t addr, addrExt_t ieee)
{
	if (addr == ownShort()) {
		memcpy(ieee, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
		return TRUE;
	}
#if ZB_ROUTER_ROLE
	{
		zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(addr);

		if (isEdChild(e)) {
			zb_ExtAddrByIdx(e->addrmapIdx, ieee);
			return TRUE;
		}
	}
#endif
	return FALSE;
}

static bool findByExt(const uint8_t *ext, uint16_t *addr)
{
	addrExt_t key;

	memcpy(key, ext, sizeof(addrExt_t));
	if (isOwnIeee(key)) {
		*addr = ownShort();
		return TRUE;
	}
#if ZB_ROUTER_ROLE
	{
		zb_normal_neighbor_entry_t *e = nwk_neTblGetByExtAddr(key);

		if (isEdChild(e)) {
			*addr = zb_shortAddrByIdx(e->addrmapIdx);
			return TRUE;
		}
	}
#endif
	return FALSE;
}

/* Status for an address of interest that is not this device (zdo.md 6.1).
 * descriptor: TRUE for node, power, simple and match requests. */
static uint8_t mismatchStatus(uint16_t addr, bool descriptor)
{
#if ZB_ROUTER_ROLE
	if (descriptor && isEdChild(nwk_neTblGetByShortAddr(addr))) {
		return ZDO_NO_DESCRIPTOR;
	}
	(void)addr;
	return ZDO_DEVICE_NOT_FOUND;
#else
	(void)addr;
	(void)descriptor;
	return ZDO_INVALID_REQUEST;
#endif
}

/* Registered endpoints up to the Green Power one, ascending, at most max
 * (zdo.md 6.4). */
static uint8_t appEndpoints(uint8_t *list, uint8_t max)
{
	uint16_t ep;
	uint8_t n = 0;

	for (ep = 1; ep <= ZDP_EP_GP && n < max; ep++) {
		if (af_simpleDescGet((uint8_t)ep) != NULL) {
			list[n++] = (uint8_t)ep;
		}
	}
	return n;
}

/* Whether one of the cnt little-endian cluster ids at req is in lst. */
static bool listMatch(const uint16_t *lst, uint8_t n, const uint8_t *req, uint8_t cnt)
{
	uint8_t i, k;

	if (lst == NULL) {
		return FALSE;
	}
	for (k = 0; k < cnt; k++) {
		uint16_t cluster = zbi_get16(req + 2 * k);

		for (i = 0; i < n; i++) {
			if (lst[i] == cluster) {
				return TRUE;
			}
		}
	}
	return FALSE;
}

/* What every request answered at once has in common: the length and, unless the
 * handler answers broadcasts, the unicast destination are checked, the response
 * gets the TSN, fn builds the rest and returns its length (0: no response), and
 * the request is released. */
#define ZDP_BCAST_TOO 0x80 /* in minLen */

void zdp_serve(void *buf, uint8_t minLen, zdp_serveFn fn)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	const aps_data_ind_t *ind = (const aps_data_ind_t *)b->buf;
	uint8_t pdu[ZDP_SIMPLE_RSP_MAX];
	uint8_t n;

	if (ind->asdu != NULL && ind->asduLength >= (minLen & ~ZDP_BCAST_TOO) &&
	    ((minLen & ZDP_BCAST_TOO) || !isBroadcastReq(ind))) {
		pdu[0] = ind->asdu[0];
		n = fn(ind, ind->asdu, pdu);
		if (n != 0) {
			rspSend(ind, pdu, n);
		}
	}
	(void)zb_buf_free(b);
}

/* ---- NWK_addr_req and IEEE_addr_req (zdo.md 6.2) ------------------------- */

/* Processing 200 ms after reception; buf is freed here. */
static void addrReqProcess(zb_buf_t *b)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	const uint8_t *a = ind->asdu;
	bool isNwk = ind->cluster_id == NWK_ADDR_REQ_CLID;
	/* The device asked about. */
	addrExt_t devIeee;
	uint16_t devNwk = ZBI_ADDR_NONE;
	uint8_t type, start, status, n;
	bool found;
	uint8_t pdu[ZDP_RSP_MAX];

	if (isNwk) {
		memcpy(devIeee, a + 1, sizeof(addrExt_t));
		type = a[9];
		start = a[10];
		found = findByExt(devIeee, &devNwk);
	} else {
		devNwk = zbi_get16(a + 1);
		type = a[3];
		start = a[4];
		memset(devIeee, 0xff, sizeof devIeee);
		found = findByShort(devNwk, devIeee);
	}

	status = !found ? ZDO_DEVICE_NOT_FOUND : type > 1 ? ZDO_INVALID_REQUEST : ZDO_SUCCESS;
	/* Only SUCCESS is answered to a broadcast request. */
	if (isBroadcastReq(ind) && status != ZDO_SUCCESS) {
		return;
	}

	pdu[0] = a[0];
	pdu[1] = status;
	/* The address pair (zdo.md 6.2 table): this device's own for the extended
	 * response and for a bad IEEE_addr_req, else that of the device asked
	 * about. */
	if (found && (type == 1 || (type > 1 && !isNwk))) {
		memcpy(pdu + 2, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
		(void)zbi_put16(pdu + 10, ownShort());
	} else {
		memcpy(pdu + 2, devIeee, sizeof(addrExt_t));
		(void)zbi_put16(pdu + 10, devNwk);
	}
	n = 12;

#if ZB_ROUTER_ROLE
	/* Child list: type 1 on a successful answer. An end device gives no list. */
	if (status == ZDO_SUCCESS && type == 1) {
		uint8_t total = edChildCount();
		uint8_t cnt, k;

		if (total == 0) {
			pdu[n++] = 0;
		} else if (start >= total) {
			pdu[n++] = 0;
			pdu[n++] = start;
		} else {
			cnt = (uint8_t)(total - start);
			if (cnt > ZDP_CHILD_MAX) {
				cnt = ZDP_CHILD_MAX;
			}
			pdu[n++] = cnt;
			pdu[n++] = start;
			for (k = 0; k < cnt; k++) {
				(void)zbi_put16(pdu + n, edChildAt((uint8_t)(start + k)));
				n += 2;
			}
		}
	}
#endif
	rspSend(ind, pdu, n);
}

static int addrReqRun(void *arg)
{
	zb_buf_t *b = (zb_buf_t *)arg;

	addrReqProcess(b);
	(void)zb_buf_free(b);
	return -1;
}

static void addrReqPost(zb_buf_t *b, uint8_t minLen)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;

	/* A lost timer only means no answer; the requester asks again. */
	if (ind->asduLength < minLen || ind->asdu == NULL ||
	    ev_timer_taskPost(addrReqRun, b, ZDP_ADDR_WAIT_MS) == NULL) {
		(void)zb_buf_free(b);
	}
}

void zdo_nwkAddrIndicate(void *buf)
{
	addrReqPost((zb_buf_t *)buf, ZDP_NWK_REQ_LEN);
}

void zdo_ieeeAddrIndicate(void *buf)
{
	addrReqPost((zb_buf_t *)buf, ZDP_IEEE_REQ_LEN);
}

/* ---- Node_Desc, Power_Desc, Simple_Desc (zdo.md 6.3) --------------------- */

/* Simple descriptor (zdo.md 6.3 and the SDK layout): the bytes after the
 * length octet. Returns the number of octets written. */
/* The 13 octets of the node descriptor (R22 2.3.2.3). */
static uint8_t nodeDescEncode(uint8_t *p, const node_descriptor_t *nd)
{
	p[0] = (uint8_t)(nd->logical_type | (nd->complex_descriptor_ava << 3) |
		    (nd->user_descriptor_ava << 4) | (nd->reserved << 5));
	p[1] = (uint8_t)(nd->aps_flag | (nd->freq_band << 3));
	p[2] = nd->mac_capability_flag;
	p[3] = nd->mcL8;
	p[4] = nd->mcH8;
	p[5] = nd->max_buff_size;
	(void)zbi_put16(p + 6, nd->max_in_tr_size);
	(void)zbi_put16(p + 8, nd->server_mask);
	(void)zbi_put16(p + 10, nd->max_out_tr_size);
	p[12] = nd->desc_capability_field;
	return 13;
}

static uint8_t simpleDescEncode(uint8_t *p, const af_simple_descriptor_t *sd)
{
	uint8_t *q = p;
	uint8_t i;

	*q++ = sd->endpoint;
	q = zbi_put16(q, sd->app_profile_id);
	q = zbi_put16(q, sd->app_dev_id);
	*q++ = (uint8_t)(sd->app_dev_ver & 0x0f);
	*q++ = sd->app_in_cluster_count;
	for (i = 0; i < sd->app_in_cluster_count; i++) {
		q = zbi_put16(q, sd->app_in_cluster_lst[i]);
	}
	*q++ = sd->app_out_cluster_count;
	for (i = 0; i < sd->app_out_cluster_count; i++) {
		q = zbi_put16(q, sd->app_out_cluster_lst[i]);
	}
	return (uint8_t)(q - p);
}

/* Endpoint check of the simple descriptor request (zdo.md 6.3). */
static bool simpleEpAccepted(uint8_t ep)
{
	if (ep == 0) {
		return FALSE;
	}
	if (ep <= ZDP_EP_MAX) {
		return TRUE;
	}
#if ZB_ROUTER_ROLE
	return ep == ZDP_EP_GP;
#else
	return FALSE;
#endif
}

static uint8_t descriptorsRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu)
{
	uint16_t addr;
	uint8_t n = 4; /* TSN, status, address */
	uint8_t status = ZDO_SUCCESS;

	if (ind->cluster_id == SIMPLE_DESC_REQ_CLID && ind->asduLength < ZDP_SIMPLE_REQ_LEN) {
		return 0;
	}

	addr = zbi_get16(a + 1);
	if (addr != ownShort()) {
		status = mismatchStatus(addr, TRUE);
		if (ind->cluster_id == SIMPLE_DESC_REQ_CLID) {
			pdu[n++] = 0; /* length 0 on any error */
		}
	} else if (ind->cluster_id == NODE_DESC_REQ_CLID) {
		node_descriptor_t nd;

		af_nodeDescriptorCopy(&nd);
		n = (uint8_t)(n + nodeDescEncode(pdu + n, &nd));
	} else if (ind->cluster_id == POWER_DESC_REQ_CLID) {
		power_descriptor_t pd;

		af_powerDescriptorCopy(&pd);
		pdu[n++] = (uint8_t)(pd.current_power_mode | (pd.available_power_sources << 4));
		pdu[n++] = (uint8_t)(pd.current_power_source | (pd.current_power_source_level << 4));
	} else {
		uint8_t ep = a[3];
		const af_simple_descriptor_t *sd = NULL;
		unsigned int size = 0;

		if (!simpleEpAccepted(ep)) {
			status = ZDO_INVALID_EP;
		} else {
			sd = af_simpleDescGet(ep);
			if (sd == NULL) {
				status = ZDO_NOT_ACTIVE;
			} else {
				size = 8u + 2u * ((unsigned int)sd->app_in_cluster_count +
						  sd->app_out_cluster_count);
				if (4u + 1u + size >
				    (NWK_HEADER_SRC_IEEE_INCLUDE ? ZDP_SIMPLE_RSP_IEEE_MAX
								 : ZDP_SIMPLE_RSP_MAX)) {
					status = ZDO_INSUFFICIENT_SPACE;
				}
			}
		}
		if (status == ZDO_SUCCESS) {
			pdu[n++] = (uint8_t)size;
			n = (uint8_t)(n + simpleDescEncode(pdu + n, sd));
		} else {
			pdu[n++] = 0;
		}
	}
	pdu[1] = status;
	(void)zbi_put16(pdu + 2, addr);
	return n;
}

void zdo_descriptorsIndicate(void *buf)
{
	zdp_serve(buf, ZDP_DESC_REQ_LEN, descriptorsRsp);
}

/* ---- Active_EP_req (zdo.md 6.4) ------------------------------------------ */

static uint8_t activeEpRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu)
{
	uint16_t addr = zbi_get16(a + 1);
	uint8_t cnt = 0;

	if (addr == ownShort()) {
		pdu[1] = ZDO_SUCCESS;
		cnt = appEndpoints(pdu + 5, ZDP_ACTIVE_EP_MAX);
	} else {
		pdu[1] = mismatchStatus(addr, FALSE);
	}
	(void)zbi_put16(pdu + 2, addr);
	pdu[4] = cnt;
	return (uint8_t)(5 + cnt);
}

void zdo_activeEpIndicate(void *buf)
{
	zdp_serve(buf, ZDP_DESC_REQ_LEN, activeEpRsp);
}

/* ---- Match_Desc_req (zdo.md 6.5) ----------------------------------------- */

static uint8_t matchRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu)
{
	bool bcast = isBroadcastReq(ind);
	uint16_t addr, profile;
	uint8_t nIn, nOut;
	uint8_t ep, cnt = 0;
	uint8_t status;

	nIn = a[5];
	if (nIn > ZDP_MATCH_MAX || ind->asduLength < ZDP_MATCH_FIXED_LEN + 2 * nIn + 1) {
		return 0;
	}
	nOut = a[6 + 2 * nIn];
	if ((uint16_t)nIn + nOut > ZDP_MATCH_MAX ||
	    ind->asduLength < ZDP_MATCH_FIXED_LEN + 2 * ((uint16_t)nIn + nOut) + 1) {
		return 0;
	}
	addr = zbi_get16(a + 1);
	profile = zbi_get16(a + 3);

	if (addr != ownShort() && ZBI_IS_UNICAST(addr)) {
		/* Address of interest is neither this device nor a broadcast. */
		status = mismatchStatus(addr, TRUE);
#if ZB_ROUTER_ROLE
		if (bcast && status == ZDO_NO_DESCRIPTOR) {
			return 0;
		}
#else
		if (bcast) {
			return 0;
		}
#endif
		pdu[1] = status;
		(void)zbi_put16(pdu + 2, addr);
		pdu[4] = 0;
		return 5;
	}

	for (ep = 1; ep <= ZDP_EP_GP && cnt < ZDP_ACTIVE_EP_MAX; ep++) {
		const af_simple_descriptor_t *sd = af_simpleDescGet(ep);

		if (sd == NULL ||
		    (profile != WILDCARD_PROFILE_ID && sd->app_profile_id != profile)) {
			continue;
		}
		if (listMatch(sd->app_in_cluster_lst, sd->app_in_cluster_count, a + 6, nIn) ||
		    listMatch(sd->app_out_cluster_lst, sd->app_out_cluster_count, a + 7 + 2 * nIn,
			      nOut)) {
			pdu[5 + cnt++] = ep;
		}
	}

	if (cnt == 0 && bcast) {
		return 0;
	}
	pdu[1] = ZDO_SUCCESS;
	(void)zbi_put16(pdu + 2, ownShort());
	pdu[4] = cnt;
	return (uint8_t)(5 + cnt);
}

void zdo_matchDescriptorIndicate(void *buf)
{
	zdp_serve(buf, ZDP_MATCH_FIXED_LEN | ZDP_BCAST_TOO, matchRsp);
}

/* ---- System_Server_Discovery_req (zdo.md 6.6) ---------------------------- */

static uint8_t sysServerRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu)
{
	node_descriptor_t nd;
	uint16_t res;

	af_nodeDescriptorCopy(&nd);
	res = (uint16_t)(nd.server_mask & zbi_get16(a + 1));
	if (res == 0) {
		return 0;
	}
	pdu[1] = ZDO_SUCCESS;
	(void)zbi_put16(pdu + 2, res);
	return 4;
}

void zdo_SysServerDiscoveryIndicate(void *buf)
{
	zdp_serve(buf, 3 | ZDP_BCAST_TOO, sysServerRsp);
}

/* ---- Bind_req and Unbind_req (zdo.md 6.7) -------------------------------- */

static uint8_t bindRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu)
{
	bool unbind = ind->cluster_id == UNBIND_REQ_CLID;
	uint8_t srcEp, mode, dstEp = 0;
	uint16_t group = 0;
	uint8_t status;
	zdo_bind_req_t req;

	srcEp = a[9];
	mode = a[12];
	if (mode == LONG_EXADDR_DSTENDPOINT) {
		if (ind->asduLength < ZDP_BIND_EXT_LEN) {
			return 0;
		}
		dstEp = a[21];
	} else if (mode == SHORT_GROUPADDR_NODSTENDPOINT) {
		if (ind->asduLength < ZDP_BIND_GROUP_LEN) {
			return 0;
		}
		group = zbi_get16(a + 13);
	}

	if (!isOwnIeee(a + 1)) {
		status = ZDO_NOT_SUPPORTED;
	} else {
		memset(&req, 0, sizeof req);
		req.src_endpoint = srcEp;
		req.cid16_l = a[10];
		req.cid16_h = a[11];
		req.dst_addr_mode = mode;
		if (mode == LONG_EXADDR_DSTENDPOINT) {
			memcpy(req.dst_ext_addr, a + 13, sizeof(addrExt_t));
			req.dst_endpoint = dstEp;
		} else {
			req.dst_group_addr = group;
		}
		status = localBindUnbind(!unbind, &req);
	}

	pdu[1] = status;
	return 2;
}

void zdo_bindOrUnbindIndicate(void *buf)
{
	zdp_serve(buf, ZDP_BIND_FIXED_LEN, bindRsp);
}

/* ---- End_Device_Bind_req (zdo.md 6.8) ------------------------------------ */

/* Reply to a requester: TSN and status, to the address it asked from. */
static void edbReply(uint16_t dst, uint8_t tsn, uint8_t status)
{
	uint8_t pdu[2];

	pdu[0] = tsn;
	pdu[1] = status;
	(void)zdp_frameSend(dst, END_DEVICE_BIND_RSP_CLID, pdu, 2);
}

#if ZB_COORDINATOR_ROLE

/* One End_Device_Bind_req as parsed. */
typedef struct {
	uint16_t nwk;
	uint8_t tsn;
	uint8_t srcEp;
	uint16_t profile;
	addrExt_t ieee;
	uint8_t nIn;
	uint16_t in[ZDP_EDB_CLUSTER_MAX];
	uint8_t nOut;
	uint16_t out[ZDP_EDB_CLUSTER_MAX];
} _attribute_aligned_(4) edbReq_t;

/* One device of a matched pair. */
typedef struct {
	uint16_t nwk;
	uint8_t ep;
	addrExt_t ieee;
} _attribute_aligned_(4) edbDev_t;

/* The Bind_req or Unbind_req to send, one per common cluster: the two devices
 * once, and for each job the cluster and which of them is the source. */
typedef struct {
	edbDev_t dev[2]; /* the first and the second request */
	uint16_t cluster[ZDP_EDB_CLUSTER_MAX];
	uint16_t rev; /* bit i: job i goes from dev[1] to dev[0] */
} _attribute_aligned_(4) edbRun_t;

enum {
	EDB_IDLE,
	EDB_HELD,   /* the first request waits for its partner */
	EDB_RUNNING /* requests are being sent, one at a time */
};

/* The data of a procedure is an event buffer, held while one runs. */
typedef struct {
	/* The held request and the running jobs never exist together. */
	union {
		edbReq_t held;
		edbRun_t run;
	} u;
	uint8_t jobN;
	uint8_t cur;
	bool bind;
	bool first;
} _attribute_aligned_(4) edbData_t;

static uint8_t edbState;
static edbData_t *edb;
static ev_timer_event_t *edbTimer;

static int edbTimeout(void *arg);

static void edbDisarm(void)
{
	zbi_timerStop(&edbTimer);
}

static void edbFinish(void)
{
	edbState = EDB_IDLE;
	edbDisarm();
	if (edb != NULL) {
		(void)ev_buf_free((uint8_t *)edb);
		edb = NULL;
	}
}

static void edbArm(void)
{
	zbi_timerStart(&edbTimer, edbTimeout, ZDP_EDB_WAIT_MS);
}

void zdp_edbSecondTick(void)
{
	if (edbState != EDB_IDLE && edbTimer == NULL) {
		edbArm();
	}
}

/* Timer: the partner did not come, or a step got no response. */
static int edbTimeoutRun(void)
{
	if (edbState == EDB_HELD) {
		edbReply(edb->u.held.nwk, edb->u.held.tsn, ZDO_TIMEOUT);
	}
	edbFinish();
	return -1;
}

static int edbTimeout(void *arg)
{
	(void)arg;
	return zbi_timerNext(&edbTimer, edbTimeoutRun());
}

static void edbStepSend(void);

/* Response to a Bind_req or Unbind_req of the procedure. */
static void edbRspCb(void *p)
{
	zdo_zdpDataInd_t *ind = (zdo_zdpDataInd_t *)p;
	uint8_t st = ZDO_NOT_SUPPORTED;

	if (edbState != EDB_RUNNING) {
		return;
	}
	if (ind != NULL && ind->zpdu != NULL && ind->length >= 2) {
		st = ind->zpdu[1];
	}
	if (edb->first) {
		/* The first Unbind_req decides: NO_ENTRY means the binding is made. */
		edb->first = FALSE;
		edb->bind = (st == ZDO_NO_ENTRY);
		edb->cur = edb->bind ? 0 : 1;
	} else {
		edb->cur++;
	}
	if (edb->cur >= edb->jobN) {
		edbFinish();
		return;
	}
	edbStepSend();
}

static void edbStepSend(void)
{
	uint8_t rev = (edb->u.run.rev >> edb->cur) & 1;
	const edbDev_t *src = &edb->u.run.dev[rev];
	const edbDev_t *dst = &edb->u.run.dev[rev ^ 1];
	uint8_t pdu[22];
	zdo_zdp_req_t req;

	pdu[0] = zdp_seqNext();
	memcpy(pdu + 1, src->ieee, sizeof(addrExt_t));
	pdu[9] = src->ep;
	(void)zbi_put16(pdu + 10, edb->u.run.cluster[edb->cur]);
	pdu[12] = LONG_EXADDR_DSTENDPOINT;
	memcpy(pdu + 13, dst->ieee, sizeof(addrExt_t));
	pdu[21] = dst->ep;

	memset(&req, 0, sizeof req);
	req.zdu = pdu;
	req.zduLen = sizeof pdu;
	req.dst_nwk_addr = src->nwk;
	req.dst_addr_mode = SHORT_ADDR_MODE;
	req.cluster_id = edb->bind ? BIND_REQ_CLID : UNBIND_REQ_CLID;
	req.zdpSeqNum = pdu[0];
	req.zdoRspReceivedIndCb = edbRspCb;
	zdo_send_req(&req);
	edbArm();
}

static void edbDevSet(edbDev_t *d, const edbReq_t *r)
{
	d->nwk = r->nwk;
	d->ep = r->srcEp;
	memcpy(d->ieee, r->ieee, sizeof(addrExt_t));
}

/* Jobs of a matched pair (zdo.md 6.8): each cluster that one device
 * outputs and the other inputs; the output device is the source. Returns the
 * number of jobs, at most ZDP_EDB_CLUSTER_MAX. */
static uint8_t edbBuildJobs(edbRun_t *run, const edbReq_t *first, const edbReq_t *second)
{
	uint8_t n = 0, i, j, dir;

	edbDevSet(&run->dev[0], first);
	edbDevSet(&run->dev[1], second);
	run->rev = 0;
	for (dir = 0; dir < 2; dir++) {
		const edbReq_t *from = dir ? second : first;
		const edbReq_t *to = dir ? first : second;

		for (i = 0; i < from->nOut && n < ZDP_EDB_CLUSTER_MAX; i++) {
			for (j = 0; j < to->nIn && n < ZDP_EDB_CLUSTER_MAX; j++) {
				if (from->out[i] == to->in[j]) {
					run->rev |= (uint16_t)((uint16_t)dir << n);
					run->cluster[n++] = from->out[i];
				}
			}
		}
	}
	return n;
}

#endif /* ZB_COORDINATOR_ROLE */

void zdo_endDeviceBindIndicate(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	const uint8_t *a = ind->asdu;

	if (isBroadcastReq(ind) || a == NULL || ind->asduLength < 1) {
		(void)zb_buf_free(b);
		return;
	}
#if ZB_COORDINATOR_ROLE
	{
		edbReq_t r;
		uint16_t len = ind->asduLength;
		uint8_t nOut;
		uint8_t i;

		if (edbState == EDB_RUNNING) {
			/* A procedure is under way: the request is not answered. */
			(void)zb_buf_free(b);
			return;
		}
		/* TSN, target (2), source IEEE (8), endpoint, profile (2), in count. */
		if (len < 15) {
			(void)zb_buf_free(b);
			return;
		}
		memset(&r, 0, sizeof r);
		r.nwk = ind->src_short_addr;
		r.tsn = a[0];
		memcpy(r.ieee, a + 3, sizeof(addrExt_t));
		r.srcEp = a[11];
		r.profile = zbi_get16(a + 12);
		r.nIn = a[14];
		if (r.nIn > ZDP_EDB_CLUSTER_MAX || len < 16 + 2 * (uint16_t)r.nIn) {
			(void)zb_buf_free(b);
			return;
		}
		for (i = 0; i < r.nIn; i++) {
			r.in[i] = zbi_get16(a + 15 + 2 * i);
		}
		nOut = a[15 + 2 * r.nIn];
		if (nOut > ZDP_EDB_CLUSTER_MAX || len < 16 + 2 * ((uint16_t)r.nIn + nOut)) {
			(void)zb_buf_free(b);
			return;
		}
		r.nOut = nOut;
		for (i = 0; i < r.nOut; i++) {
			r.out[i] = zbi_get16(a + 16 + 2 * r.nIn + 2 * i);
		}

		if (r.srcEp == 0 || r.srcEp == 0xff) {
			edbReply(r.nwk, r.tsn, ZDO_INVALID_EP);
			if (edbState == EDB_HELD) {
				edbReply(edb->u.held.nwk, edb->u.held.tsn, ZDO_INVALID_EP);
			}
			edbFinish();
		} else if (edbState == EDB_IDLE) {
			edb = (edbData_t *)ev_buf_allocate(sizeof(edbData_t));
			if (edb == NULL) {
				edbReply(r.nwk, r.tsn, ZDO_TABLE_FULL);
				(void)zb_buf_free(b);
				return;
			}
			edb->u.held = r;
			edbState = EDB_HELD;
			edbArm();
		} else {
			/* EDB_HELD: this is the partner. */
			uint8_t jobs;
			edbRun_t run;

			edbDisarm();
			if (edb->u.held.profile != r.profile &&
			    edb->u.held.profile != WILDCARD_PROFILE_ID &&
			    r.profile != WILDCARD_PROFILE_ID) {
				jobs = 0;
			} else {
				jobs = edbBuildJobs(&run, &edb->u.held, &r);
			}
			if (jobs == 0) {
				edbReply(edb->u.held.nwk, edb->u.held.tsn, ZDO_NO_MATCH);
				edbReply(r.nwk, r.tsn, ZDO_NO_MATCH);
				edbFinish();
			} else {
				edbReply(edb->u.held.nwk, edb->u.held.tsn, ZDO_SUCCESS);
				edbReply(r.nwk, r.tsn, ZDO_SUCCESS);
				edb->u.run = run;
				edb->jobN = jobs;
				edbState = EDB_RUNNING;
				edb->first = TRUE;
				edb->bind = FALSE;
				edb->cur = 0;
				edbStepSend();
			}
		}
	}
#else
	/* Routers and end devices do not serve End_Device_Bind_req. */
	edbReply(ind->src_short_addr, a[0], ZDO_NOT_SUPPORTED);
#endif
	(void)zb_buf_free(b);
}
