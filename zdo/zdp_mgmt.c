/* SPDX-License-Identifier: Apache-2.0 */
/* ZDP management requests (zdo.md 6.9 to 6.12, 6.16), device and parent
 * announcements (5.4, 6.13, 6.14), the Mgmt_NWK_Update scans and channel
 * change, and the confirms of permit joining, direct join and route discovery.
 * Who defines what: zdo_int.h.
 *
 * Every request is an aps_data_ind_t at the start of its buffer with the ASDU
 * behind it; the length is checked before any field is read. The handler
 * frees the buffer or hands it on, except zdo_parentAnnounceNotify, whose
 * buffer belongs to the dispatcher. */
#include "zbi.h"
#include "zb_task_queue.h"
#include "zdo_int.h"
#include "ev.h"
#include "ev_timer.h"
#include "dGP_stub.h"

/* ASDU lengths, TSN included (zdo.md 5.3, 6.12). */
#define DEV_ANNCE_LEN            12u
#define MGMT_LEAVE_REQ_LEN       10u
#define MGMT_NWK_UPDATE_BASE     6u /* TSN, mask, duration */
#define MGMT_NWK_UPDATE_CNT_LEN  7u /* with scan count or update id */
#define MGMT_NWK_UPDATE_ATTR_LEN 9u /* with update id and manager address */

/* Records of the management responses (zdo.md 6.9, 6.10). */
#define LQI_RECORD_LEN         22u
#define MGMT_RECORDS_PER_FRAME 2u

/* zdp_serve gives a response ZDO_CMD_PAYLOAD_MAX octets. */
typedef char
	zdpLqiRoom[(5u + LQI_RECORD_LEN * MGMT_RECORDS_PER_FRAME <= ZDO_CMD_PAYLOAD_MAX) ? 1 : -1];

#define PARENT_ANNCE_MAX          10u /* addresses in one request */
#define PARENT_ANNCE_RSP_MAX      9u  /* addresses in one response frame */
#define PARENT_ANNCE_PROC_BASE_MS 1000u
#define PARENT_ANNCE_PROC_STEP_MS 50u
#define PARENT_ANNCE_JITTER_STEPS 32u

#define MGMT_LEAVE_LATER_MS   100u
#define CHANNEL_CHANGE_OWN_MS 460u
#define CHANNEL_CHANGE_RX_MS  46u
#define ZDO_CHANNEL_MIN       11u
#define ZDO_CHANNEL_MAX       26u

/* Routers and coordinators (0xFFFC): Parent_annce, and the many-to-one
 * destination of a route discovery. */
#define ZDO_ROUTER_BROADCAST 0xFFFCu

/* Mgmt_NWK_Update state of the scan in progress (zdo.md 6.16). */
typedef struct {
	uint32_t mask;
	uint16_t dst; /* requester, unicast */
	bool active;
	uint8_t tsn;
	uint8_t duration;
	uint8_t runsLeft;
} _attribute_aligned_(4) nwkUpdScan_t;

static nwkUpdScan_t nwkUpd;

#if ZB_ROUTER_ROLE
/* Parent announce round (zdo.md 5.4): cursor into the neighbour table,
 * children whose keep-alive had arrived when the first frame went out. */
static bool paRound;
static bool paFirst;
static uint8_t paCursor;
static uint32_t paKaSeen;
#endif

#if !ZB_ED_ROLE
static ev_timer_event_t *chgEvt; /* channel change of a router or coordinator */
static uint8_t chgChannel;
#endif

/* ---- helpers ------------------------------------------------------------- */

static bool isBroadcast(const aps_data_ind_t *ind)
{
	return ZB_NWK_IS_ADDRESS_BROADCAST(ind->dst_addr);
}

/* Response to the request: cluster | 0x8000 to the requester, the TSN first
 * (zdo.md 6.1). The caller does not answer broadcasts. */
static void respond(const aps_data_ind_t *ind, const uint8_t *payload, uint8_t len)
{
	zdp_frameSend(ind->src_short_addr, (uint16_t)(ind->cluster_id | 0x8000u), payload, len);
}

#if ZB_ROUTER_ROLE
/* A random parent announce timer value in seconds (aps.md 3.1). */
static uint8_t parentAnnounceTimerValue(void)
{
	return (uint8_t)(APS_PARENT_ANNOUNCE_BASE_TIMER +
		    zb_random() % (APS_PARENT_ANNOUNCE_JITTER_MAX + 1u));
}
#endif

/* A set of channels of 11..26 in the mask, and exactly one of them. */
static bool hasChannel(uint32_t mask)
{
	return (mask & ZB_TRANSCEIVER_ALL_CHANNELS_MASK) != 0;
}

static bool singleChannel(uint32_t mask)
{
	uint32_t m = mask & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;

	return m != 0 && (m & (m - 1u)) == 0;
}

/* The channel of a single-channel mask. */
static uint8_t channelOfMask(uint32_t mask)
{
	uint8_t ch;

	for (ch = ZDO_CHANNEL_MIN; ch <= ZDO_CHANNEL_MAX; ch++) {
		if (mask & ((uint32_t)1 << ch)) {
			return ch;
		}
	}
	return 0;
}

/* Number of channels of 11..26 in the mask. */
static uint8_t channelCount(uint32_t mask)
{
	uint8_t ch, n = 0;

	for (ch = ZDO_CHANNEL_MIN; ch <= ZDO_CHANNEL_MAX; ch++) {
		if (mask & ((uint32_t)1 << ch)) {
			n++;
		}
	}
	return n;
}

/* ---- Device_annce (zdo.md 6.13) ------------------------------------------ */

#if ZB_ROUTER_ROLE
/* Set by the open Green Power code (gp.c). */
extern gpDeviceAnnounceCheckCb_t g_gpDeviceAnnounceCheckCb;

/* A reception of an announce, accepted: address map, routes, many-to-one.
 * The application is told last. */
void zdo_deviceAnnounceIndicate(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	zdo_device_annce_req_t req;
	zb_normal_neighbor_entry_t *e;
	uint16_t ref = 0;

	if (ind->asduLength < DEV_ANNCE_LEN) {
		zb_buf_free(b);
		return;
	}
	memset(&req, 0, sizeof req);
	req.nwk_addr_local = zbi_get16(ind->asdu + 1);
	memcpy(req.ieee_addr_local, ind->asdu + 3, sizeof req.ieee_addr_local);
	/* The conflict handling may take the buffer over. */
	if (zb_NwkAddrConflictDetect(buf, req.nwk_addr_local, req.ieee_addr_local)) {
		return;
	}
	/* Green Power claims the announcements of its aliases (zdo.md 6.13). */
	if (g_gpDeviceAnnounceCheckCb != NULL &&
	    g_gpDeviceAnnounceCheckCb(req.nwk_addr_local, req.ieee_addr_local)) {
		zb_buf_free(b);
		return;
	}

	/* An end device recorded as a child that now announces through another
	 * parent: its child record goes, before the new pair is added. */
	e = nwk_neTblGetByExtAddr(req.ieee_addr_local);
	if (e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED &&
	    ind->srcMacAddr != req.nwk_addr_local) {
		nwk_deviceForget(req.ieee_addr_local);
	}
	(void)zb_NwkAddrMapAdd(req.nwk_addr_local, req.ieee_addr_local, &ref);

	nwk_routeForget(req.nwk_addr_local);
#if ZB_COORDINATOR_ROLE
	nwk_routeRecordForget(req.nwk_addr_local);
	zdo_manyToOneStart();
#endif

	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpDevAnnounceIndCb != NULL) {
		zdoAppIndCbLst->zdpDevAnnounceIndCb(&req);
	}
	zb_buf_free(b);
}
#else
void zdo_deviceAnnounceIndicate(void *buf)
{
	zb_buf_free((zb_buf_t *)buf);
}
#endif

/* ---- Device_annce sent by this device (zdo.md 5.4) ----------------------- */

/* The announce timer of a router or coordinator starts (aps.md 3.1). The end
 * device does not send Parent_annce. */
void zdo_parentAnnceStart(void)
{
#if ZB_ROUTER_ROLE
	paRound = FALSE;
	aps_ib.aps_parent_announce_timer = parentAnnounceTimerValue();
#endif
}

/* A child is listed in a Parent_annce when it is an end device neighbour and,
 * in a frame after the first, when no keep-alive came since the first frame. */
#if ZB_ROUTER_ROLE
static bool announceable(const zb_normal_neighbor_entry_t *e, uint8_t idx)
{
	if (e->deviceType != NWK_DEVICE_TYPE_ED) {
		return FALSE;
	}
	if (paFirst || !e->keepaliveRcvd) {
		return TRUE;
	}
	return (paKaSeen & ((uint32_t)1 << idx)) != 0;
}
#endif

/* The APS countdown reached zero: one Parent_annce broadcast with up to ten
 * end device addresses. A further frame follows when more remain; the timer
 * is then set again. */
void zdo_parentAnnounceSend(void)
{
#if ZB_ROUTER_ROLE
	uint8_t frame[2u + 8u * PARENT_ANNCE_MAX];
	zb_normal_neighbor_entry_t *e;
	uint8_t cnt, idx, n = 0, last = 0;
	bool more = FALSE;

	if (!paRound) {
		paRound = TRUE;
		paFirst = TRUE;
		paCursor = 0;
		paKaSeen = 0;
		cnt = zb_NeighborTableNumGet();
		for (idx = 0; idx < cnt && idx < 32u; idx++) {
			e = zb_NeighborEntryGetFromIdx(idx);
			if (e != NULL && e->keepaliveRcvd) {
				paKaSeen |= (uint32_t)1 << idx;
			}
		}
	}

	cnt = zb_NeighborTableNumGet();
	for (idx = paCursor; idx < cnt && idx < 32u; idx++) {
		e = zb_NeighborEntryGetFromIdx(idx);
		if (e == NULL || !announceable(e, idx)) {
			continue;
		}
		if (n == PARENT_ANNCE_MAX) {
			more = TRUE;
			break;
		}
		zb_ExtAddrByIdx(e->addrmapIdx, frame + 2u + 8u * n);
		n++;
		last = idx;
	}

	if (n == 0) {
		paRound = FALSE; /* no such neighbour: no frame */
		return;
	}
	frame[0] = zdp_seqNext();
	frame[1] = n;
	(void)zdp_frameSend(ZDO_ROUTER_BROADCAST, PARENT_ANNCE_CLID, frame, (uint8_t)(2u + 8u * n));

	paFirst = FALSE;
	paCursor = (uint8_t)(last + 1u);
	if (more) {
		aps_ib.aps_parent_announce_timer = parentAnnounceTimerValue();
	} else {
		paRound = FALSE;
	}
#endif
}

/* ---- Parent_annce from another device (zdo.md 6.14) ---------------------- */

#if ZB_ROUTER_ROLE
/* The processing of a received Parent_annce, 1000 + random x 50 ms later.
 * The request buffer still holds the ASDU and is freed here. */
static int parentAnnounceDoCb(void *arg)
{
	zb_buf_t *b = (zb_buf_t *)arg;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	const uint8_t *a = ind->asdu;
	uint8_t n = a[1];
	uint8_t i, m = 0;
	uint8_t rsp[3u + 8u * PARENT_ANNCE_MAX];

	for (i = 0; i < n; i++) {
		addrExt_t ext;
		zb_normal_neighbor_entry_t *e;

		memcpy(ext, a + 2u + 8u * i, EXT_ADDR_LEN);
		e = nwk_neTblGetByExtAddr(ext);
		if (e == NULL || e->deviceType != NWK_DEVICE_TYPE_ED) {
			continue;
		}
		if (e->keepaliveRcvd) {
			memcpy(rsp + 3u + 8u * m, ext, EXT_ADDR_LEN);
			m++;
		} else {
			nwk_deviceForget(ext);
		}
	}

	if (m != 0) {
		/* Frames of at most nine; ten matches give a second frame with the
		 * last one (zdo.md 6.14). */
		uint8_t first = (m > PARENT_ANNCE_RSP_MAX) ? PARENT_ANNCE_RSP_MAX : m;

		rsp[0] = a[0];
		rsp[1] = 0x00; /* SUCCESS */
		rsp[2] = first;
		zdp_frameSend(ind->src_short_addr, PARENT_ANNCE_RSP_CLID, rsp,
			      (uint8_t)(3u + 8u * first));
		if (m > first) {
			rsp[2] = 1;
			memcpy(rsp + 3u, rsp + 3u + 8u * (m - 1u), EXT_ADDR_LEN);
			zdp_frameSend(ind->src_short_addr, PARENT_ANNCE_RSP_CLID, rsp, 11u);
		}
	}
	zb_buf_free(b);
	return -1;
}
#endif

/* Parent_annce request (R C): a broadcast restarts a running own countdown at
 * once; the list is handled after the processing delay. */
void zdo_parentAnnounceIndicate(void *buf)
{
#if ZB_ROUTER_ROLE
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	uint8_t n;
	uint32_t delay;

	if (ind->asduLength < 2u) {
		zb_buf_free(b);
		return;
	}
	n = ind->asdu[1];
	if (isBroadcast(ind) && aps_ib.aps_parent_announce_timer != 0) {
		aps_ib.aps_parent_announce_timer = parentAnnounceTimerValue();
	}
	if (n > PARENT_ANNCE_MAX || ind->asduLength < 2u + 8u * n) {
		zb_buf_free(b);
		return;
	}
	delay = PARENT_ANNCE_PROC_BASE_MS +
		PARENT_ANNCE_PROC_STEP_MS * (uint32_t)(zb_random() % PARENT_ANNCE_JITTER_STEPS);
	if (ev_timer_taskPost(parentAnnounceDoCb, b, delay) == NULL) {
		/* No timer: the procedure ends, nothing is answered. */
		zb_buf_free(b);
	}
#else
	zb_buf_free((zb_buf_t *)buf);
#endif
}

/* Parent_annce_rsp (R C, zdo.md 6.14): the listed end devices that are
 * neighbours are removed. The buffer is freed by the dispatcher. */
void zdo_parentAnnounceNotify(void *buf)
{
#if ZB_ROUTER_ROLE
	aps_data_ind_t *ind = (aps_data_ind_t *)((zb_buf_t *)buf)->buf;
	const uint8_t *a = ind->asdu;
	uint8_t n, i;

	if (ind->asduLength < 3u || a[1] != 0x00u || a[2] == 0) {
		return;
	}
	n = a[2];
	if (n > (ind->asduLength - 3u) / 8u) {
		return; /* more than the addresses present */
	}
	for (i = 0; i < n; i++) {
		addrExt_t ext;
		zb_normal_neighbor_entry_t *e;

		memcpy(ext, a + 3u + 8u * i, EXT_ADDR_LEN);
		e = nwk_neTblGetByExtAddr(ext);
		if (e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED) {
			nwk_deviceForget(ext);
		}
	}
#else
	(void)buf; /* the dispatcher frees it */
#endif
}

/* ---- Mgmt_Lqi_req (zdo.md 6.9) ------------------------------------------- */

/* One neighbour table record (zdo.md 6.9 table). */
static void lqiRecord(uint8_t *p, const zb_normal_neighbor_entry_t *e)
{
	memset(p, 0, LQI_RECORD_LEN);
	if (e == NULL) {
		return;
	}
	memcpy(p, g_zbNIB.extPANId, EXT_ADDR_LEN);
	zb_ExtAddrByIdx(e->addrmapIdx, p + 8u);
	zbi_put16(p + 16u, zb_shortAddrByIdx(e->addrmapIdx));
	p[18] = (uint8_t)((e->deviceType & 3u) | ((e->rxOnWhileIdle & 3u) << 2) |
		     ((e->relationship & 7u) << 4));
	p[19] = 2; /* permit joining unknown */
	p[20] = e->depth;
	p[21] = e->lqi;
}

/* The head of a Mgmt_Lqi_rsp or Mgmt_Bind_rsp for a table of total entries.
 * Returns the number of records that go behind it. */
static uint8_t pageHead(const aps_data_ind_t *ind, uint8_t *payload, uint8_t total)
{
	uint8_t start = ind->asdu[1];
	uint8_t count = 0;

	if (start < total) {
		count = (uint8_t)(total - start);
		if (count > MGMT_RECORDS_PER_FRAME) {
			count = MGMT_RECORDS_PER_FRAME;
		}
	}
	payload[0] = ind->asdu[0];
	payload[1] = 0x00; /* SUCCESS */
	payload[2] = total;
	payload[3] = start;
	payload[4] = count;
	return count;
}

static uint8_t lqiRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *payload)
{
	uint8_t count, i;

	count = pageHead(ind, payload, zb_NeighborTableNumGet());
	for (i = 0; i < count; i++) {
		lqiRecord(payload + 5u + LQI_RECORD_LEN * i,
			  zb_NeighborEntryGetFromIdx((uint8_t)(payload[3] + i)));
	}
	return (uint8_t)(5u + LQI_RECORD_LEN * count);
}

void zdo_mgmtLqiIndicate(void *buf)
{
	zdp_serve(buf, 2, lqiRsp);
}

/* ---- Mgmt_Bind_req (zdo.md 6.10) ----------------------------------------- */

/* One binding record: own IEEE, source endpoint, cluster, mode, and the group
 * or the IEEE address with its endpoint. Returns its length. */
static uint8_t bindRecord(uint8_t *p, const aps_binding_entry_t *e)
{
	uint8_t *q = p;

	memcpy(q, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
	q += EXT_ADDR_LEN;
	*q++ = e->srcEp;
	q = zbi_put16(q, e->clusterId);
	*q++ = e->dstAddrMode;
	if (e->dstAddrMode == 0x01u) {
		q = zbi_put16(q, e->groupAddr);
	} else {
		memcpy(q, e->dstExtAddrInfo.extAddr, EXT_ADDR_LEN);
		q += EXT_ADDR_LEN;
		*q++ = e->dstExtAddrInfo.dstEp;
	}
	return (uint8_t)(q - p);
}

static uint8_t bindTblRsp(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *payload)
{
	const aps_binding_entry_t *tbl;
	uint8_t count, i, pos;

	count = pageHead(ind, payload, aps_bindingTblEntryNum());
	tbl = aps_bindingTblEntryGet();
	pos = 5;
	for (i = 0; i < count; i++) {
		pos += bindRecord(payload + pos, &tbl[payload[3] + i]);
	}
	return pos;
}

void zdo_mgmtBindIndicate(void *buf)
{
	zdp_serve(buf, 2, bindTblRsp);
}

/* ---- Mgmt_Leave_req (zdo.md 6.12) ---------------------------------------- */

/* The NLME-LEAVE request of a delayed leave goes to NWK. */
static int leaveNowCb(void *arg)
{
	zb_buf_t *b = (zb_buf_t *)arg;

	if (zb_PrimitivePost(ZB_Q_HIGH2NWK, NWK_NLME_LEAVE_REQ, b) != ZB_RET_OK) {
		zb_buf_free(b);
	}
	return -1;
}

void zdo_mgmtLeaveIndicate(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	const uint8_t *a;
	addrExt_t target;
	zb_normal_neighbor_entry_t *e;
	bool self, removeChildren, rejoin;
	uint8_t status;
	uint8_t payload[2];
	zb_buf_t *leave = NULL;
	nlme_leave_req_t req;

	if (ind->asduLength != MGMT_LEAVE_REQ_LEN || isBroadcast(ind)) {
		zb_buf_free(b);
		return;
	}
	a = ind->asdu;
	memcpy(target, a + 1, EXT_ADDR_LEN);
	removeChildren = (a[9] & 0x40u) != 0;
	rejoin = (a[9] & 0x80u) != 0;

#if ZB_ED_ROLE
	/* An end device obeys its parent only. */
	if (ind->srcMacAddr != zb_NeighborParentShortAddrGet()) {
		zb_buf_free(b);
		return;
	}
#endif
	self = ZB_IS_64BIT_ADDR_ZERO(target) || ZB_64BIT_ADDR_CMP(target, NIB_IEEE_ADDRESS());
#if ZB_COORDINATOR_ROLE
	if (self) {
		zb_buf_free(b); /* dropped, R22 3.6.1.10.3.1 */
		return;
	}
#elif ZB_ROUTER_ROLE
	if (self && !g_zbNIB.leaveReqAllowed) {
		zb_buf_free(b);
		return;
	}
#endif

	if (zdo_af_get_mgmtLeave_use_aps_sec() &&
	    (ind->security_status & SECURITY_IN_APSLAYER) == 0) {
		status = ZDO_NOT_AUTHORIZED;
	} else if (self) {
		status = ZDO_SUCCESS;
	} else {
		e = nwk_neTblGetByExtAddr(target);
		status = (e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED)
				 ? ZDO_SUCCESS
				 : NWK_STATUS_UNKNOWN_DEVICE;
	}

	if (status == ZDO_SUCCESS) {
		/* The leave is prepared before the answer; no buffer, no answer. */
		leave = zb_buf_allocate();
		if (leave == NULL) {
			zb_buf_free(b);
			return;
		}
		memset(&req, 0, sizeof req);
		memcpy(req.deviceAddr, self ? NIB_IEEE_ADDRESS() : target, EXT_ADDR_LEN);
		if (!self) {
			req.removeChildren = removeChildren;
			req.rejoin = rejoin;
		}
		memcpy(leave->buf, &req, sizeof req);
	}

	payload[0] = a[0];
	payload[1] = status;
	respond(ind, payload, 2u);

	if (leave != NULL) {
		/* Sent 100 ms after the answer; without a timer, at once. */
		if (ev_timer_taskPost(leaveNowCb, leave, MGMT_LEAVE_LATER_MS) == NULL) {
			(void)leaveNowCb(leave);
		}
	}
	zb_buf_free(b);
}

/* ---- Mgmt_Permit_Joining_req (R C, zdo.md 6.11) -------------------------- */

void zdo_mgmtPermitJoinIndicate(void *buf)
{
#if ZB_ROUTER_ROLE
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	nlme_permitJoining_req_t req;
	bool refused = FALSE;
	uint8_t payload[2];

	if (ind->asduLength < 3u) {
		zb_buf_free(b);
		return;
	}
	req.permitDuration = ind->asdu[1];
	if (req.permitDuration == 0xFFu) {
		req.permitDuration = 0xFEu;
	}
	/* The trust centre significance is ignored: always a policy change. */
#if ZB_COORDINATOR_ROLE
	refused = !SS_ALLOW_REMOTE_TC_POLICY_CHANGE;
#endif
	if (!refused &&
	    zbi_nwkRequest(NWK_NLME_PERMIT_JOINING_REQ, &req, sizeof req) != ZDO_SUCCESS) {
		zb_buf_free(b);
		return;
	}

	if (!isBroadcast(ind)) {
		payload[0] = ind->asdu[0];
		payload[1] = refused ? ZDO_INVALID_REQUEST : ZDO_SUCCESS;
		respond(ind, payload, 2u);
	}
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpPermitJoinIndCb != NULL) {
		zdoAppIndCbLst->zdpPermitJoinIndCb(&req);
	}
	zb_buf_free(b);
#else
	zb_buf_free((zb_buf_t *)buf);
#endif
}

/* ---- Mgmt_NWK_Update_req (zdo.md 6.16) ----------------------------------- */

/* Starts one energy scan of the saved mask. FALSE when no buffer or the
 * request was refused. */
static bool nwkUpdScanStart(void)
{
	nlme_edScan_req_t req;

	memset(&req, 0, sizeof req);
	req.scanChannels = nwkUpd.mask & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	req.scanDuration = nwkUpd.duration;
	return zbi_nwkRequest(NWK_NLME_ED_SCAN_REQ, &req, sizeof req) == ZDO_SUCCESS;
}

/* Applies a channel change of a router or coordinator (zdo.md 6.16): the MAC
 * channel and the PIB value, the transmit statistics cleared, zb_info saved. */
#if !ZB_ED_ROLE
static int channelApplyRun(void)
{
	zb_MacChannelSet(chgChannel);
	g_zbMacPib.phyChannelCur = chgChannel;
	g_zbNIB.txTotal = 0;
	g_zbNIB.txFail = 0;
	zb_info_save(NULL);
	return -1;
}

static int channelApplyCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&chgEvt, channelApplyRun());
}

static void channelChangeLater(uint8_t ch, uint32_t ms)
{
	chgChannel = ch;
	if (!zbi_timerStart(&chgEvt, channelApplyCb, ms)) {
		(void)channelApplyRun(); /* at once instead */
	}
}
#endif

/* Mgmt_NWK_Update_req: energy scans, channel change, or the attributes. */
void zdo_mgmtNwkUpdateIndicate(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	aps_data_ind_t *ind = (aps_data_ind_t *)b->buf;
	const uint8_t *a = ind->asdu;
	uint16_t len = ind->asduLength;
	uint32_t mask;
	uint8_t dur, status = 0;
	bool reply = FALSE;

	if (len < MGMT_NWK_UPDATE_BASE) {
		goto done;
	}
	mask = zbi_get32(a + 1);
	dur = a[5];

	if (dur <= ZDO_NWK_MANAGER_MAX_SCAN_DURATION) {
		uint8_t cnt;

		/* A broadcast scan request is dropped (zdo.md 6.16). */
		if (len < MGMT_NWK_UPDATE_CNT_LEN || isBroadcast(ind)) {
			goto done;
		}
		cnt = a[6];
		reply = TRUE;
		if (cnt == 0 || nwkUpd.active || !zdo_ifZdoNwkManagerIdle()) {
			status = ZDO_NOT_SUPPORTED;
		} else if (cnt > ZDO_NWK_MANAGER_MAX_SCAN_DURATION) {
			status = ZDO_INVALID_REQUEST;
		} else if (!hasChannel(mask)) {
			status = ZDO_INVALID_REQUEST;
		} else {
			nwkUpd.active = TRUE;
			nwkUpd.dst = ind->src_short_addr;
			nwkUpd.tsn = a[0];
			nwkUpd.mask = mask;
			nwkUpd.duration = dur;
			nwkUpd.runsLeft = cnt;
			reply = FALSE;
			if (!nwkUpdScanStart()) {
				nwkUpd.active = FALSE; /* no buffer: nothing is sent */
			}
		}
	} else if (dur == ZDO_NWK_MANAGER_CHANNEL_CHANGE) {
		uint8_t acc;

		if (len < MGMT_NWK_UPDATE_CNT_LEN) {
			goto done;
		}
		reply = !isBroadcast(ind);
		acc = zdo_af_get_accept_nwk_update_channel();
		if (!singleChannel(mask)) {
			status = ZDO_INVALID_REQUEST;
		} else if (acc != 0 && acc != 0xFFu && acc != channelOfMask(mask)) {
			status = ZDO_INVALID_REQUEST;
		} else {
			reply = FALSE; /* accepted: no answer */
			g_zbNIB.updateId = a[6];
#if ZB_ED_ROLE
			/* An end device rejoins on the new channel. */
			(void)zdo_nwkRejoinStart(mask, zdo_cfg_attributes.config_nwk_scan_duration);
#else
			channelChangeLater(channelOfMask(mask), CHANNEL_CHANGE_RX_MS);
#endif
		}
	} else if (dur == ZDO_NWK_MANAGER_ATTRIBUTES_CHANGE) {
		uint16_t mgr;

		if (len < MGMT_NWK_UPDATE_ATTR_LEN) {
			goto done;
		}
		mgr = zbi_get16(a + 7);
		/* Ignored on a centralised network from a manager other than 0x0000. */
		if (!ZB_IEEE_ADDR_IS_INVALID(ss_ib.trust_center_address) && mgr != 0) {
			goto done;
		}
		aps_ib.aps_channel_mask = mask;
		g_zbNIB.managerAddr = mgr;
		reply = FALSE;
	} else {
		status = ZDO_INVALID_REQUEST;
		reply = !isBroadcast(ind);
	}

	if (reply) {
		uint8_t payload[2];

		payload[0] = a[0];
		payload[1] = status;
		respond(ind, payload, 2u);
	}
done:
	zb_buf_free(b);
}

/* Sends the result of the last scan of a Mgmt_NWK_Update (zdo.md 6.16): TSN,
 * status, the mask, the transmit counters, and the energy values of the
 * requested channels in ascending order. Takes the buffer. */
void zdo_nwkUpdateNotifyRespSend(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;
	nlme_edScan_cnf_t cnf;
	uint8_t payload[11u + 16u];
	uint8_t cnt = 0;
	uint8_t i;

	memcpy(&cnf, b->buf, sizeof cnf);
	if (cnf.status == NWK_STATUS_SUCCESS) {
		cnt = channelCount(nwkUpd.mask);
		if (cnt > MAX_ED_SCAN_RESULTS_SUPPORTED) {
			cnt = MAX_ED_SCAN_RESULTS_SUPPORTED;
		}
	}
	payload[0] = nwkUpd.tsn;
	payload[1] = cnf.status;
	zbi_put32(payload + 2, nwkUpd.mask);
	zbi_put16(payload + 6, g_zbNIB.txTotal);
	zbi_put16(payload + 8, g_zbNIB.txFail);
	payload[10] = cnt;
	for (i = 0; i < cnt; i++) {
		payload[11u + i] = cnf.edList[i];
	}
	zdp_frameSend(nwkUpd.dst, MGMT_NWK_UPDATE_NOTIFY_CLID, payload, (uint8_t)(11u + cnt));
	nwkUpd.active = FALSE;
	zb_buf_free(b);
}

/* NLME-ED-SCAN.confirm of a Mgmt_NWK_Update scan, called first by the ED scan
 * confirm handler. FALSE: the scan belongs to another procedure and the buffer
 * is untouched. Otherwise the buffer is taken: the next scan starts, or the
 * result is sent after the last one. */
bool zdo_nwkUpdateScanCnf(void *buf)
{
	zb_buf_t *b = (zb_buf_t *)buf;

	if (!nwkUpd.active) {
		return FALSE;
	}
	nwkUpd.runsLeft--;
	if (nwkUpd.runsLeft > 0 && nwkUpdScanStart()) {
		zb_buf_free(b);
		return TRUE;
	}
	zdo_nwkUpdateNotifyRespSend(b);
	return TRUE;
}

/* ---- confirms of the commands sent through NWK ---------------------------- */

#if ZB_ROUTER_ROLE
/* NLME-PERMIT-JOINING.confirm: one status octet, nothing waits for it. */
void zdo_nlmePermitJoinCnf(void *buf)
{
	zb_buf_free((zb_buf_t *)buf);
}

/* NLME-DIRECT-JOIN.confirm of an accepted child: nothing waits for it. */
void zdo_nlmeDirectJoinCnf(void *buf)
{
	zb_buf_free((zb_buf_t *)buf);
}

/* NLME-ROUTE-DISCOVERY.confirm: nothing waits for it. */
void zdo_nlmeRouteDiscCnf(void *buf)
{
	zb_buf_free((zb_buf_t *)buf);
}
#endif
