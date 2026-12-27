/* SPDX-License-Identifier: Apache-2.0 */
/* Management primitives of the MAC (mac.md 9, 10, 12, 13): scan, start, reset,
 * association, disassociation, orphan handling and realignment. Defines every
 * function of the management section of mac_int.h.
 *
 * Buffers: a request buffer is reused for its confirm. Everything the confirm
 * needs is read from the request before the first write, since they overlap.
 * A buffer the MAC holds (queued, or in an indirect transaction) is given back
 * only in mac_mlmeTxDone. A confirm or indication the NWK queue refuses is
 * kept in a short retry list and posted from mac_mlmePoll.
 *
 * Timers are module-owned ev_timer_event_t objects. Their callbacks only set a
 * flag; the state change happens in mac_mlmePoll, in main context. */

#include "zbi.h"
#include "mac_int.h"

/* Parent roles are the router and the coordinator. The CMake build defines
 * ZB_COORDINATOR_ROLE without ZB_ROUTER_ROLE for the coordinator, so both are
 * tested. */
#if defined(ZB_ROUTER_ROLE) || defined(ZB_COORDINATOR_ROLE)
#define MLME_PARENT 1
#else
#define MLME_PARENT 0
#endif

#if !defined(ZB_ROUTER_ROLE) && defined(ZB_COORDINATOR_ROLE)
/* mac_int.h declares the indirect queue under ZB_ROUTER_ROLE only. */
uint8_t mac_indirectAdd(const mac_txFrame_t *f, uint8_t addrMode, const uint8_t *addr);
#endif

/* One base superframe is 15.36 ms: 960 symbols of 16 us. */
#define MLME_BASE_SF_US      15360u
#define MLME_POST_SLOTS      4
/* A scan request that finds the command buffer busy is tried again: 100 ms in all,
 * longer than a frame with all its retries. */
#define SCAN_REQ_RETRY_MS    5u
#define SCAN_REQ_TRIES       20u
#define SCAN_SWITCH_RETRY_MS 1u
/* The next channel waits this many retries for the frame on the air, then the
 * transmitter is taken for stuck. */
#define SCAN_SWITCH_TRIES    1000u
/* The longest wait for the completion of a scan request. Channel access with all
 * its retries takes about 500 ms with the default parameters and a coarse timer. */
#define SCAN_REQ_GUARD_MS    1000u

/* ---- module state -------------------------------------------------------- */

enum {
	AS_IDLE,     /* no association */
	AS_REQ,      /* request queued or in flight, buffer held */
	AS_REQ_WAIT, /* request acknowledged, waiting for the response */
	AS_POLL,     /* data request queued or in flight */
	AS_POLL_WAIT /* poll acknowledged, waiting for the response */
};

typedef struct {
	zb_buf_t *buf; /* request buffer, which receives the confirm */
	uint16_t respShort;
	addr_t coord; /* parent address of the request */
	addrExt_t respParent;
	uint8_t state;
	uint8_t respStatus;
	uint8_t respGot;      /* response accepted while the request was queued */
	uint8_t pollInFlight; /* a poll of an earlier association is still queued */
	uint8_t timerFired;
} _attribute_aligned_(4) mac_assoc_t;

typedef struct {
	zb_buf_t *buf; /* request buffer, which receives the confirm */
	uint32_t remain;    /* requested channels not visited yet */
	uint8_t active;
	uint8_t type;
	uint8_t duration;
	uint8_t page;
	uint8_t cur;         /* channel being scanned */
	uint8_t prevChannel; /* operating channel before the scan */
	uint8_t edCount;
	uint8_t beacons;
	uint8_t found; /* orphan scan: valid realignment seen */
	uint8_t dwellDone;
	uint8_t reqPending;    /* the request of this channel is not queued yet */
	uint8_t switchPending; /* the next channel waits for a frame on the air */
	uint8_t reqTries;
	uint8_t reqSent; /* the request is queued and not complete */
	uint16_t switchTries;
} _attribute_aligned_(4) mac_scan_t;

static mac_assoc_t g_assoc;
static mac_scan_t g_scan;
static zb_buf_t *g_startBuf; /* request of the pending realignment */
static ev_timer_event_t g_scanTimer;
static ev_timer_event_t g_assocTimer;

static zb_buf_t *g_postQ[MLME_POST_SLOTS]; /* the primitive is in hdr.id */
static uint8_t g_postCount;

/* ---- timers --------------------------------------------------------------- */

static void timerStart(ev_timer_event_t *t, uint32_t ms)
{
	ev_unon_timer(t);
	ev_on_timer(t, ms);
}

/* data: the flag to raise. */
static int flagTimerCb(void *data)
{
	*(uint8_t *)data = 1;
	/* One shot: a second expiry would be taken for the next wait's. */
	return -1;
}

static uint32_t respWaitMs(void)
{
	return (uint32_t)g_zbMacPib.respWaitTime * MLME_BASE_SF_US / 1000u;
}

/* ---- queue to the NWK layer ------------------------------------------------ */

/* Posts a confirm or indication. On overflow it is kept for mac_mlmePoll, so
 * the order is preserved and the caller's buffer is never lost. */
static void mlmePost(uint8_t prim, zb_buf_t *buf)
{
	if (g_postCount == 0 && zb_PrimitivePost(ZB_Q_MAC2NWK, prim, buf) == ZB_RET_OK) {
		return;
	}
	if (g_postCount < MLME_POST_SLOTS) {
		buf->hdr.id = prim;
		g_postQ[g_postCount++] = buf;
		return;
	}
	ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_TASK_POST);
	zb_buf_free(buf);
}

static void mlmePostRetry(void)
{
	while (g_postCount != 0 &&
	       zb_PrimitivePost(ZB_Q_MAC2NWK, g_postQ[0]->hdr.id, g_postQ[0]) == ZB_RET_OK) {
		g_postCount--;
		memmove(g_postQ, g_postQ + 1, g_postCount * sizeof(g_postQ[0]));
	}
}

/* ---- addresses and headers ------------------------------------------------- */

#if MLME_PARENT
static void addrExtSet(addr_t *a, const uint8_t *ext)
{
	a->addrMode = ZB_ADDR_64BIT_DEV;
	memcpy(a->addr.extAddr, ext, sizeof(addrExt_t));
}

static void addrShortSet(addr_t *a, uint16_t s)
{
	a->addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	a->addr.shortAddr = s;
}
#endif

/* ---- confirms ------------------------------------------------------------ */

static void scanReply(zb_buf_t *buf, uint8_t status, uint8_t type, uint8_t page, uint8_t size, uint32_t unscanned)
{
	zb_mac_mlme_scan_conf_t *c = (zb_mac_mlme_scan_conf_t *)buf;

	/* The panDesc union is never filled: PAN descriptors come as beacon
	 * notifications (mac.md 10). Only the energy list is written. */
	c->status = status;
	c->scanType = type;
	c->channelPage = page;
	c->resultListSize = size;
	c->unscannedChannels = unscanned;
	mlmePost(MAC_MLME_SCAN_CNF, buf);
}

static void startReply(zb_buf_t *buf, uint8_t status)
{
	mac_mlme_startCnf_t *c = (mac_mlme_startCnf_t *)buf;

	c->status = status;
	mlmePost(MAC_MLME_START_CNF, buf);
}

/* Confirm of MLME-ASSOCIATE. parent NULL gives an all-zero address. */
static void assocConfirm(zb_buf_t *buf, uint8_t status, const uint8_t *parent, uint16_t shortA)
{
	zb_mlme_associate_conf_t *c = (zb_mlme_associate_conf_t *)buf;

	memset(c, 0, sizeof(*c));
	if (parent != NULL) {
		memcpy(c->parentAddress, parent, sizeof(addrExt_t));
	}
	c->shortAddress = shortA;
	c->status = status;
	mlmePost(MAC_MLME_ASSOCIATE_CNF, buf);
}

#if MLME_PARENT
/* MLME-COMM-STATUS.indication, written into buf. src and dst must not point
 * into buf. */
static void commStatus(zb_buf_t *buf, uint8_t status, uint8_t isAssoc, const uint8_t *srcExt, const addr_t *dst)
{
	zb_mlme_comm_status_ind_t *c = (zb_mlme_comm_status_ind_t *)buf;

	memset(c, 0, sizeof(*c));
	c->panId = g_zbMacPib.panId;
	addrExtSet(&c->srcAddr, srcExt);
	c->dstAddr = *dst;
	c->status = status;
	c->isAssoc = isAssoc;
	mlmePost(MAC_MLME_COMM_STATUS_IND, buf);
}
#endif

#if MLME_PARENT
/* Coordinator realignment (mac.md 12.1), from our PAN. */
static uint8_t realignSend(uint16_t fcf, const addr_t *dst, uint16_t pan, uint8_t chan, uint16_t assigned, uint8_t kind,
		      zb_buf_t *buf)
{
	uint8_t p[8];

	p[0] = MAC_CMD_COORDINATOR_REALIGNMENT;
	zbi_put16(p + 1, pan);
	zbi_put16(p + 3, g_zbMacPib.shortAddress);
	p[5] = chan;
	zbi_put16(p + 6, assigned);
	return mac_cmdSend(fcf, MAC_PAN_ID_BROADCAST, g_zbMacPib.panId, dst, p, 8, kind, buf);
}
#endif

static void reqReply(uint8_t kind, zb_buf_t *buf, uint8_t status);

/* ---- MLME-START ------------------------------------------------------------ */

/* The request is read before startReply writes over it. */
static void startApply(const zb_mac_mlme_start_req_t *r)
{
	g_zbMacPib.beaconOrder = r->beaconOrder;
	g_zbMacPib.superframeOrder = (r->beaconOrder == 15) ? 15 : r->superframeOrder;
	g_zbMacPib.panId = r->panId;
	g_zbMacPib.phyPageCur = r->channelPage;
	zb_MacChannelSet(r->logicalChannel);
	g_zbMacPib.associationPermit = 0; /* pib.md: MAC clears it at start */
	mac_rxStateUpdate();
}

/* ---- scan ------------------------------------------------------------------ */

/* Ends the scan. The channel from before the scan is restored when any channel
 * was visited; the result is posted with the buffer of the request. */
static void scanFinish(void)
{
	uint8_t st;
	uint8_t size;
	zb_buf_t *buf = g_scan.buf;

	ev_unon_timer(&g_scanTimer);
	g_scan.dwellDone = 0;
	if (g_scan.cur != 0) {
		zb_MacChannelSet(g_scan.prevChannel);
	}
	g_scan.active = 0;
	g_scan.buf = NULL;
	g_zbMacCtx.status = ZB_MAC_STATE_NORMAL;
	mac_rxStateUpdate();

	st = MAC_SUCCESS;
	if (g_scan.type == ED_SCAN) {
		size = g_scan.edCount;
	} else {
		size = g_scan.type == ACTIVE_SCAN ? g_scan.beacons : 0;
		if (g_scan.type == ACTIVE_SCAN ? size == 0 : !g_scan.found) {
			st = MAC_STA_NO_BEACON;
		}
	}
	scanReply(buf, st, g_scan.type, g_scan.page, size, g_scan.remain);
}

/* Beacon request (active) or orphan notification (orphan), sent on the channel
 * just tuned. Both are broadcast without acknowledgement. */
static bool scanSendRequest(void)
{
	uint8_t cmd;
	uint8_t kind;
	uint16_t fcf;
	uint16_t srcPan = 0;

	if (g_scan.type == ACTIVE_SCAN) {
		fcf = 0x0803;
		cmd = MAC_CMD_BEACON_REQUEST;
		kind = MAC_TXK_BEACON_REQ;
	} else {
		fcf = 0xC803;
		srcPan = MAC_PAN_ID_BROADCAST;
		cmd = MAC_CMD_ORPHAN_NOTIFICATION;
		kind = MAC_TXK_ORPHAN_REQ;
	}
	return mac_cmdSend(fcf, MAC_PAN_ID_BROADCAST, srcPan, NULL, &cmd, 1, kind, NULL) ==
	       MAC_SUCCESS;
}

static void scanStartDwell(void)
{
	uint32_t ms;

	if (g_scan.type == ORPHAN_SCAN) {
		ms = respWaitMs();
	} else {
		ms = (((uint32_t)1 << g_scan.duration) + 1u) * MLME_BASE_SF_US / 1000u;
	}
	timerStart(&g_scanTimer, ms);
}

/* The dwell starts when the transmission of the request has ended, whatever its
 * result: channel access takes a part of the time otherwise, and the answers
 * come after the channel was left (mac.md 10). Until then the scan timer guards
 * against a completion that does not come.
 *
 * The command buffer may still hold an earlier frame, the poll of an end
 * device for instance: the request is tried again shortly. */
static void scanAsk(void)
{
	bool sent = scanSendRequest();

	if (!sent && g_scan.reqTries < SCAN_REQ_TRIES) {
		g_scan.reqTries++;
		g_scan.reqPending = 1;
		timerStart(&g_scanTimer, SCAN_REQ_RETRY_MS);
		return;
	}
	g_scan.reqPending = 0;
	if (sent) {
		g_scan.reqSent = 1;
		timerStart(&g_scanTimer, SCAN_REQ_GUARD_MS);
	} else {
		scanStartDwell();
	}
}

/* A scan request has been sent or has failed. While reqSent is set the command
 * buffer holds that request, so the completion is its own; a later one, after
 * the guard, finds reqSent clear. */
static void scanRequestDone(void)
{
	if (!g_scan.active || !g_scan.reqSent) {
		return;
	}
	g_scan.reqSent = 0;
	/* The guard may have expired in this pass of the task procedure. */
	g_scan.dwellDone = 0;
	scanStartDwell();
}

/* Visits the lowest requested channel that is not visited yet, or ends the
 * scan when none is left. */
static void scanNext(void)
{
	uint8_t ch;
	uint32_t bit;

	/* The channel is not changed under a frame and its acknowledgement. */
	if (mac_txInFlight() && g_scan.switchTries < SCAN_SWITCH_TRIES) {
		g_scan.switchTries++;
		g_scan.switchPending = 1;
		timerStart(&g_scanTimer, SCAN_SWITCH_RETRY_MS);
		return;
	}
	g_scan.switchPending = 0;
	g_scan.switchTries = 0;
	if (g_scan.remain == 0) {
		scanFinish();
		return;
	}
	for (ch = ZB_MAC_CHANNEL_START; ch <= ZB_MAC_CHANNEL_STOP; ch++) {
		if (g_scan.remain & ((uint32_t)1 << ch)) {
			break;
		}
	}
	bit = (uint32_t)1 << ch;
	g_scan.remain &= ~bit;
	g_scan.cur = ch;

	zb_MacChannelSet(ch);
	if (g_scan.type == ED_SCAN) {
		rf_startEDScan();
		scanStartDwell();
	} else {
		g_scan.reqTries = 0;
		scanAsk();
	}
}

/* End of the dwell on one channel. */
static void scanDwellEnd(void)
{
	uint8_t e;

	if (g_scan.switchPending) {
		scanNext();
		return;
	}
	if (g_scan.reqPending) {
		scanAsk();
		return;
	}
	if (g_scan.reqSent) {
		/* No completion of the request: listen all the same. */
		g_scan.reqSent = 0;
		scanStartDwell();
		return;
	}
	if (g_scan.type == ED_SCAN) {
		e = rf_stopEDScan();
		if (g_scan.edCount < MAX_ED_SCAN_RESULTS_SUPPORTED) {
			/* The list of the confirm, in the request buffer, which we hold. */
			((zb_mac_mlme_scan_conf_t *)g_scan.buf)
				->resultList.energyDetectList[g_scan.edCount] = e;
			g_scan.edCount++;
		}
	}
	/* A valid realignment ends the scan after its channel (mac.md 12.1). */
	if (g_scan.found) {
		scanFinish();
	} else {
		scanNext();
	}
}

void mac_scanReq(zb_buf_t *buf)
{
	zb_mac_mlme_scan_req_t *r = (zb_mac_mlme_scan_req_t *)buf;
	uint32_t chans = r->scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	uint8_t type = r->scanType;
	uint8_t dur = r->scanDuration;
	uint8_t page = r->channelPage;

	uint8_t st = MAC_SUCCESS;

	if (dur > 7 || (type != ED_SCAN && type != ACTIVE_SCAN && type != ORPHAN_SCAN)) {
		st = MAC_STA_INVALID_PARAMETER;
	} else if (g_scan.active) {
		/* The running scan is not disturbed. */
		st = MAC_STA_IN_SCAN_DOING;
	}
	if (st != MAC_SUCCESS) {
		scanReply(buf, st, type, page, 0, chans);
		return;
	}

	memset(&g_scan, 0, sizeof(g_scan));
	g_scan.buf = buf;
	g_scan.active = 1;
	g_scan.type = type;
	g_scan.duration = dur;
	g_scan.page = page;
	g_scan.remain = chans;
	g_scan.prevChannel = g_zbMacCtx.curChannel;

	if (type == ED_SCAN) {
		g_zbMacCtx.status = ZB_MAC_STATE_ED_SCAN;
	} else if (type == ACTIVE_SCAN) {
		g_zbMacCtx.status = ZB_MAC_STATE_ACTIVE_SCAN;
	} else {
		g_zbMacCtx.status = ZB_MAC_STATE_ORPHAN_SCAN;
	}
	mac_rxStateUpdate();
	scanNext();
}

void mac_mlmeBeaconSeen(void)
{
	if (g_scan.active && g_scan.type == ACTIVE_SCAN && g_scan.beacons != 0xFF) {
		g_scan.beacons++;
	}
}

bool mac_mlmeScanning(void)
{
	return g_scan.active != 0;
}

/* ---- MLME-START and MLME-RESET --------------------------------------------- */

void mac_startReq(zb_buf_t *buf)
{
	zb_mac_mlme_start_req_t *r = (zb_mac_mlme_start_req_t *)buf;
	uint8_t bo = r->beaconOrder;
	uint8_t so = r->superframeOrder;
	uint8_t st = MAC_SUCCESS;

	if (bo > 15 || (so > bo && so != 15) || g_zbNwkCtx.joined_pro) {
		st = MAC_STA_INVALID_PARAMETER;
	} else if (g_zbMacPib.shortAddress == MAC_SHORT_ADDR_NONE) {
		st = MAC_STA_NO_SHORT_ADDRESS;
	} else if (g_startBuf != NULL) {
		st = MAC_STA_TX_ACTIVE;
	}
#if MLME_PARENT
	else if (r->coordRealignment) {
		/* Broadcast realignment on the old channel and PAN, before the
		 * change. The change takes effect only when it was sent. */
		if (realignSend(0xC803, NULL, r->panId, r->logicalChannel, MAC_SHORT_ADDR_BROADCAST,
				MAC_TXK_REALIGN, buf) == MAC_SUCCESS) {
			g_startBuf = buf;
			return;
		}
		st = MAC_STA_CHANNEL_ACCESS_FAILURE;
	}
#endif
	if (st == MAC_SUCCESS) {
		startApply(r);
	}
	startReply(buf, st);
}

void mac_resetReq(zb_buf_t *buf)
{
	/* The PIB is kept whatever setAsDefault says (mac.md 13). */
	mac_mlme_reset_conf_t *c = (mac_mlme_reset_conf_t *)buf;

	c->status = MAC_SUCCESS;
	mlmePost(MAC_MLME_RESET_CNF, buf);
}

/* ---- association, child side ----------------------------------------------- */

static void assocFinish(uint8_t status, uint16_t shortA, const uint8_t *parent)
{
	zb_buf_t *buf = g_assoc.buf;

	ev_unon_timer(&g_assocTimer);
	g_assoc.timerFired = 0;
	g_assoc.state = AS_IDLE;
	g_assoc.buf = NULL;
	g_assoc.respGot = 0;
	mac_rxStateUpdate();
	assocConfirm(buf, status, parent, shortA);
}

static void assocFail(uint8_t status)
{
	assocFinish(status, MAC_SHORT_ADDR_NONE, NULL);
}

static uint8_t assocReqSend(zb_buf_t *buf, uint16_t pan, const addr_t *coord, uint8_t cap)
{
	uint8_t p[2];

	/* Parent address short: 0xC823; extended: 0xCC23 (mac.md 3.3). */
	p[0] = MAC_CMD_ASSOCIATION_REQUEST;
	p[1] = cap;
	return mac_cmdSend(coord->addrMode == ZB_ADDR_64BIT_DEV ? 0xCC23 : 0xC823, pan,
			   MAC_PAN_ID_BROADCAST, coord, p, 2, MAC_TXK_ASSOC_REQ, buf);
}

/* Data request of a joining device, extended source (mac.md 9.1). */
static uint8_t assocPollSend(void)
{
	uint8_t cmd = MAC_CMD_DATA_REQUEST;

	return mac_cmdSend(g_assoc.coord.addrMode == ZB_ADDR_64BIT_DEV ? 0xCC63 : 0xC863,
			   g_zbMacPib.panId, 0, &g_assoc.coord, &cmd, 1, MAC_TXK_ASSOC_POLL, NULL);
}

/* The response wait of the request ran out, or the poll wait did. */
static void assocTimeout(void)
{
	if (g_assoc.state == AS_REQ_WAIT) {
		if (assocPollSend() != MAC_SUCCESS) {
			assocFail(MAC_STA_NO_RESOURCES);
			return;
		}
		g_assoc.pollInFlight = 1;
		g_assoc.state = AS_POLL;
	} else if (g_assoc.state == AS_POLL_WAIT) {
		assocFail(MAC_STA_NO_DATA);
	}
}

void mac_assocReq(zb_buf_t *buf)
{
	zb_mlme_associate_req_t *r = (zb_mlme_associate_req_t *)buf;
	uint8_t chan = r->logicalChannel;
	uint16_t pan = r->coordPanId;
	addr_t coord = r->coordAddress;
	uint8_t cap;
	uint8_t st = MAC_SUCCESS;

	memcpy(&cap, &r->capbilityInfo, 1);

	if (g_assoc.state != AS_IDLE || g_assoc.pollInFlight) {
		st = MAC_STA_TX_ACTIVE;
	} else if (coord.addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST &&
		   coord.addrMode != ZB_ADDR_64BIT_DEV) {
		st = MAC_STA_INVALID_PARAMETER;
	}
	if (st != MAC_SUCCESS) {
		goto reject;
	}

	zb_MacChannelSet(chan);
	if (assocReqSend(buf, pan, &coord, cap) != MAC_SUCCESS) {
		st = MAC_STA_TX_ACTIVE;
		goto reject;
	}
	g_assoc.buf = buf;
	g_assoc.coord = coord;
	g_assoc.respGot = 0;
	g_assoc.state = AS_REQ;
	mac_rxStateUpdate();
	return;

reject:
	assocConfirm(buf, st, NULL, MAC_SHORT_ADDR_NONE);
}

bool mac_mlmeAssocRxOn(void)
{
	return g_assoc.state != AS_IDLE;
}

bool mac_mlmeAssocAwaitingData(void)
{
	return g_assoc.state == AS_POLL_WAIT;
}

/* Association response from the parent (mac.md 9.1). Accepted at any time
 * while a request is outstanding. */
void mac_rxAssocRsp(mac_rxFrame_t *rx)
{
	uint16_t shortA;
	uint8_t status;

	if (g_assoc.state == AS_IDLE || rx->payloadLen < 4 ||
	    rx->hdr.srcMode != ZB_ADDR_64BIT_DEV) {
		zb_buf_free(rx->buf);
		return;
	}
	shortA = zbi_get16(rx->payload + 1);
	status = rx->payload[3];
	memcpy(g_assoc.respParent, rx->hdr.src.extAddr, sizeof(addrExt_t));
	zb_buf_free(rx->buf);

	g_zbMacPib.shortAddress = shortA;
	g_assoc.respStatus = status;
	g_assoc.respShort = shortA;
	if (g_assoc.state == AS_REQ) {
		/* The request is still queued; its completion confirms. */
		g_assoc.respGot = 1;
		return;
	}
	assocFinish(status, shortA, g_assoc.respParent);
}

/* ---- association and orphan, parent side ----------------------------------- */

void mac_rxAssocReq(mac_rxFrame_t *rx)
{
#if MLME_PARENT
	/* Built in place: the handler has its own copy of the header. */
	zb_mlme_associate_ind_t *ind = (zb_mlme_associate_ind_t *)rx->buf;
	uint8_t cap;

	if (rx->payloadLen < 2 || rx->hdr.srcMode != ZB_ADDR_64BIT_DEV) {
		zb_buf_free(rx->buf);
		return;
	}
	cap = rx->payload[1];
	memset(ind, 0, sizeof(*ind));
	memcpy(ind->devAddress, rx->hdr.src.extAddr, sizeof(addrExt_t));
	memcpy(&ind->capbilityInfo, &cap, 1);
	ind->lqi = rx->lqi;

	if (macAppIndCb != NULL && macAppIndCb->macAssociationReqRcvCb != NULL &&
	    !macAppIndCb->macAssociationReqRcvCb(ind)) {
		zb_buf_free(rx->buf);
		return;
	}
	mlmePost(MAC_MLME_ASSOCIATE_IND, rx->buf);
#else
	zb_buf_free(rx->buf);
#endif
}

/* MLME-ASSOCIATE.response: queued as an indirect transaction (mac.md 9.2). */
void mac_assocRsp(zb_buf_t *buf)
{
#if MLME_PARENT
	zb_mlme_associate_resp_t *r = (zb_mlme_associate_resp_t *)buf;
	uint16_t shortA;
	uint8_t status;
	addr_t child;
	mac_txFrame_t f;
	uint8_t frame[MAC_MAX_HDR_LEN + 4];
	uint8_t len;
	uint8_t st;

	if (g_zbNwkCtx.joined_pro) {
		zb_buf_free(buf);
		return;
	}
	shortA = r->shortAddress;
	status = r->status;
	addrExtSet(&child, r->devAddress);

	len = mac_hdrWrite(frame, 0xCC63, ZB_MAC_DSN(), g_zbMacPib.panId, 0, &child);
	ZB_INC_MAC_DSN();
	frame[len] = MAC_CMD_ASSOCIATION_RESPONSE;
	zbi_put16(frame + len + 1, shortA);
	frame[len + 3] = status;

	f.frame = frame;
	f.len = len + 4;
	f.kind = MAC_TXK_ASSOC_RSP;
	f.buf = buf;
	f.trans = NULL;
	st = mac_indirectAdd(&f, ZB_ADDR_64BIT_DEV, child.addr.extAddr);
	if (st == MAC_SUCCESS) {
		return; /* the buffer goes with the transaction */
	}
	reqReply(MAC_TXK_ASSOC_RSP, buf, st);
#else
	zb_buf_free(buf);
#endif
}

void mac_rxOrphan(mac_rxFrame_t *rx)
{
#if MLME_PARENT
	if (rx->hdr.srcMode != ZB_ADDR_64BIT_DEV) {
		zb_buf_free(rx->buf);
		return;
	}
	memcpy(((mac_mlme_orphan_ind_t *)rx->buf)->orphanAddr, rx->hdr.src.extAddr,
	       sizeof(addrExt_t));
	mlmePost(MAC_MLME_ORPHAN_IND, rx->buf);
#else
	/* An end device may discard orphan notifications (mac.md 12.2). */
	zb_buf_free(rx->buf);
#endif
}

/* MLME-ORPHAN.response: a realignment to the orphan, with acknowledgement. */
void mac_orphanRsp(zb_buf_t *buf)
{
#if MLME_PARENT
	mac_mlme_orphan_resp_t *r = (mac_mlme_orphan_resp_t *)buf;
	addr_t orphan;
	uint16_t shortA = r->shortAddr;
	uint8_t st;

	if (!r->associated) {
		zb_buf_free(buf);
		return;
	}
	addrExtSet(&orphan, r->orphanAddr);
	st = realignSend(0xCC23, &orphan, g_zbMacPib.panId, g_zbMacCtx.curChannel, shortA,
			 MAC_TXK_ORPHAN_RSP, buf);
	if (st != MAC_SUCCESS) {
		reqReply(MAC_TXK_ORPHAN_RSP, buf, st);
	}
#else
	zb_buf_free(buf);
#endif
}

/* Orphan notification and realignment outside a scan are ignored, as is a
 * realignment that does not match (mac.md 12.1). */
void mac_rxRealign(mac_rxFrame_t *rx)
{
	const uint8_t *p = rx->payload;

	if (g_scan.active && g_scan.type == ORPHAN_SCAN && !g_scan.found && rx->payloadLen >= 8) {
		uint16_t pan = zbi_get16(p + 1);
		uint16_t sender = zbi_get16(p + 3);
		uint16_t assigned = zbi_get16(p + 6);

		if (pan == g_zbMacPib.panId && p[5] == g_scan.cur &&
		    assigned == g_zbMacPib.shortAddress) {
			g_zbMacPib.coordShortAddress = sender;
			if (rx->hdr.srcMode == ZB_ADDR_64BIT_DEV) {
				memcpy(g_zbMacPib.coordExtAddress, rx->hdr.src.extAddr,
				       sizeof(addrExt_t));
			} else {
				memset(g_zbMacPib.coordExtAddress, 0, sizeof(addrExt_t));
			}
			g_scan.found = 1;
		}
	}
	zb_buf_free(rx->buf);
}

void mac_rxPanConflict(mac_rxFrame_t *rx)
{
#if defined(ZB_COORDINATOR_ROLE)
	zb_mlme_sync_loss_ind_t *s = (zb_mlme_sync_loss_ind_t *)rx->buf;
	uint16_t pan = g_zbMacPib.panId;
	uint8_t chan = g_zbMacCtx.curChannel;
	uint8_t page = g_zbMacPib.phyPageCur;

	s->panId = pan;
	s->reason = ZB_SYNC_LOSS_REASON_PAN_ID_CONFLICT;
	s->logicalChannel = chan;
	s->channelPage = page;
	mlmePost(MAC_MLME_SYNC_LOSS_IND, rx->buf);
#else
	zb_buf_free(rx->buf);
#endif
}

/* ---- disassociation -------------------------------------------------------- */

void mac_disassocReq(zb_buf_t *buf)
{
	zb_mlme_disassociate_req_t *r = (zb_mlme_disassociate_req_t *)buf;
	uint16_t pan = r->devPanId;
	addr_t dev = r->devAddr;
	uint8_t reason = r->disassociateReason;
	uint8_t indirect = r->txIndirect;
	uint8_t ok = (pan == g_zbMacPib.panId);
	uint16_t fcf;
	uint8_t p[2];
	uint8_t st;

	if (dev.addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST && dev.addrMode != ZB_ADDR_64BIT_DEV) {
		ok = 0;
	}
#ifndef ZB_COORDINATOR_ROLE
	/* End device and router: only the parent may be told. */
	if (ok) {
		if (dev.addrMode == ZB_ADDR_64BIT_DEV) {
			ok = memcmp(dev.addr.extAddr, g_zbMacPib.coordExtAddress,
				    sizeof(addrExt_t)) == 0;
		} else {
			ok = (dev.addr.shortAddr == g_zbMacPib.coordShortAddress);
		}
	}
#endif
	if (!ok) {
		reqReply(MAC_TXK_DISASSOC, buf, MAC_STA_INVALID_PARAMETER);
		return;
	}

	fcf = dev.addrMode == ZB_ADDR_64BIT_DEV ? 0xCC63 : 0xC863;
	p[0] = MAC_CMD_DISASSOCIATION_NOTIFICATION;
	p[1] = reason;

#if defined(ZB_COORDINATOR_ROLE)
	if (indirect) {
		mac_txFrame_t f;
		uint8_t frame[MAC_MAX_HDR_LEN + 2];
		uint8_t addr[sizeof(addrExt_t)];
		uint8_t len;

		len = mac_hdrWrite(frame, fcf, ZB_MAC_DSN(), g_zbMacPib.panId, 0, &dev);
		ZB_INC_MAC_DSN();
		frame[len] = p[0];
		frame[len + 1] = p[1];
		f.frame = frame;
		f.len = len + 2;
		f.kind = MAC_TXK_DISASSOC;
		f.buf = buf;
		f.trans = NULL;
		if (dev.addrMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
			zbi_put16(addr, dev.addr.shortAddr);
		} else {
			memcpy(addr, dev.addr.extAddr, sizeof(addrExt_t));
		}
		st = mac_indirectAdd(&f, dev.addrMode, addr);
		if (st != MAC_SUCCESS) {
			reqReply(MAC_TXK_DISASSOC, buf, st);
		}
		return;
	}
#else
	(void)indirect; /* ignored outside the coordinator */
#endif
	st = mac_cmdSend(fcf, g_zbMacPib.panId, 0, &dev, p, 2, MAC_TXK_DISASSOC, buf);
	if (st != MAC_SUCCESS) {
		reqReply(MAC_TXK_DISASSOC, buf, st);
	}
}

void mac_rxDisassoc(mac_rxFrame_t *rx)
{
	zb_mlme_disassociate_ind_t *ind = (zb_mlme_disassociate_ind_t *)rx->buf;

	if (rx->payloadLen < 2 || rx->hdr.srcMode != ZB_ADDR_64BIT_DEV) {
		zb_buf_free(rx->buf);
		return;
	}
	{
		uint8_t reason = rx->payload[1];

		memset(ind, 0, sizeof(*ind));
		memcpy(ind->devAddress, rx->hdr.src.extAddr, sizeof(addrExt_t));
		ind->disassociateReason = reason;
	}
	mlmePost(MAC_MLME_DISASSOCIATE_IND, rx->buf);
}

/* ---- completions ----------------------------------------------------------- */

/* What the request in buf asked for has ended: turns it into the confirm or
 * the MLME-COMM-STATUS.indication. The request is read before it is written. */
static void reqReply(uint8_t kind, zb_buf_t *buf, uint8_t status)
{
	addr_t dev;

	if (kind == MAC_TXK_DISASSOC) {
		zb_mlme_disassociate_req_t *r = (zb_mlme_disassociate_req_t *)buf;
		zb_mlme_disassociate_conf_t *c = (zb_mlme_disassociate_conf_t *)buf;
		uint16_t pan = r->devPanId;

		dev = r->devAddr;
		c->devPanId = pan;
		c->devAddr = dev;
		c->status = status;
		mlmePost(MAC_MLME_DISASSOCIATE_CNF, buf);
	}
#if MLME_PARENT
	else if (kind == MAC_TXK_ASSOC_RSP) {
		addrExtSet(&dev, ((zb_mlme_associate_resp_t *)buf)->devAddress);
		commStatus(buf, status, 1, g_zbMacPib.extAddress, &dev);
	} else {
		mac_mlme_orphan_resp_t *r = (mac_mlme_orphan_resp_t *)buf;
		addrExt_t orphan; /* the indication is written over the request */

		memcpy(orphan, r->orphanAddr, sizeof(addrExt_t));
		addrShortSet(&dev, r->shortAddr);
		commStatus(buf, status, 0, orphan, &dev);
	}
#endif
}

static int txOk(uint8_t status)
{
	return status == MAC_SUCCESS || status == MAC_STA_FRAME_PENDING;
}

void mac_mlmeTxDone(const mac_txFrame_t *f, uint8_t status)
{
	switch (f->kind) {
	case MAC_TXK_BEACON_REQ:
	case MAC_TXK_ORPHAN_REQ:
		scanRequestDone();
		break;

	case MAC_TXK_ASSOC_REQ:
		if (g_assoc.state != AS_REQ) {
			break;
		}
		if (g_assoc.respGot) {
			assocFinish(g_assoc.respStatus, g_assoc.respShort, g_assoc.respParent);
		} else if (txOk(status)) {
			g_assoc.state = AS_REQ_WAIT;
			timerStart(&g_assocTimer, respWaitMs());
		} else {
			assocFail(status);
		}
		break;

	case MAC_TXK_ASSOC_POLL:
		g_assoc.pollInFlight = 0;
		if (g_assoc.state != AS_POLL) {
			/* The response came first: nothing more to do. */
			break;
		}
		if (txOk(status)) {
			g_assoc.state = AS_POLL_WAIT;
			timerStart(&g_assocTimer, respWaitMs());
			mac_rxStateUpdate();
		} else {
			assocFail(status);
		}
		break;

	case MAC_TXK_REALIGN:
		if (g_startBuf == NULL) {
			break;
		}
		g_startBuf = NULL;
		if (status == MAC_SUCCESS) {
			startApply((const zb_mac_mlme_start_req_t *)f->buf);
		}
		startReply(f->buf, status);
		break;

	case MAC_TXK_DISASSOC:
#if MLME_PARENT
	case MAC_TXK_ASSOC_RSP:
	case MAC_TXK_ORPHAN_RSP:
#endif
		if (f->buf != NULL) {
			reqReply(f->kind, f->buf, status);
		}
		break;

	default:
		/* Kinds of other modules never reach here. */
		break;
	}
}

/* ---- main context ---------------------------------------------------------- */

void mac_mlmeInit(void)
{
	ev_unon_timer(&g_scanTimer);
	ev_unon_timer(&g_assocTimer);
	g_scanTimer.cb = flagTimerCb;
	g_scanTimer.data = &g_scan.dwellDone;
	g_assocTimer.cb = flagTimerCb;
	g_assocTimer.data = &g_assoc.timerFired;
	memset(&g_assoc, 0, sizeof(g_assoc));
	memset(&g_scan, 0, sizeof(g_scan));
	g_startBuf = NULL;
	g_postCount = 0;
}

void mac_mlmePoll(void)
{
	mlmePostRetry();
	if (g_scan.dwellDone) {
		g_scan.dwellDone = 0;
		if (g_scan.active) {
			scanDwellEnd();
		}
	}
	if (g_assoc.timerFired) {
		g_assoc.timerFired = 0;
		assocTimeout();
	}
}
