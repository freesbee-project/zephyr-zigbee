/* SPDX-License-Identifier: Apache-2.0 */
/* Broadcast and group frames (nwk-routing.md 7): the transaction records, the
 * own broadcast, the relay after a random delay, the repeats until the
 * neighbours have been heard, and the copies for sleepy children.
 *
 * Storage: the router roles keep the records in g_brcTransTab, whose storage
 * the application defines; only NWK_BRC_TRANSTBL_SIZE of them are used. The
 * end device keeps its records in brcTab: it needs them only to suppress
 * duplicates, and it never relays.
 *
 * A router record keeps a copy of its frame in a buffer, with the state of the
 * work, only while the frame
 * has work left: a relay waiting for its jitter, repeats, or copies for
 * sleepy children. Each transmission is made from a new buffer, so the kept
 * buffer is released independently of what is sent. One timer serves all
 * records and runs only while some record has work.
 *
 * Fields of the SDK record that ZDO and applications read are set here. */
#include "zbi.h"
#include "zb_buffer.h"
#include "tl_zb_mac.h"
#include "ev_timer.h"
#include "ev_buffer.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "aps_stackUse.h"
#include "nwk_addr_map.h"

/* Granularity of the timer that serves the router records. The relay jitter
 * (at most NWK_BRC_JITTER ms) and the passive acknowledgement timeout are
 * both much larger. */
#define BRC_TICK_MS             10u
/* Used when the NIB holds 0 (nwk-tables.md 1). */
#define BRC_DEFAULT_DELIVERY_MS 5000u
#define BRC_DEFAULT_PASSIVE_MS  500u
/* nonmemberRadius value that means unlimited (nwk-routing.md 7.5). */
#define BRC_NONMEMBER_UNLIMITED 7u

/* Records of the end device. NWK_BRC_TRANSTBL_NUM is declared for the router
 * roles only; this is its default (nwk.h). */
#define BRC_ED_TABLE_NUM 12u

#if ZB_ROUTER_ROLE
typedef nwk_brcTransRecordEntry_t brcRec_t;
#define BRC_TAB       g_brcTransTab
#define BRC_STORE_NUM NWK_BRC_TRANSTBL_NUM
#else
/* The fields of the SDK record that the end device uses. */
typedef struct {
	uint16_t srcAddr;
	uint8_t seqNum;
	uint8_t expirationTime; /* s left */
	uint8_t used;
} brcRec_t;

static brcRec_t brcTab[BRC_ED_TABLE_NUM];
#define BRC_TAB       brcTab
#define BRC_STORE_NUM BRC_ED_TABLE_NUM
#endif

/* Records in use: the application's table size, never more than the storage
 * of this build. */
static uint8_t brcNum(void)
{
#if ZB_ROUTER_ROLE
	return NWK_BRC_TRANSTBL_SIZE < BRC_STORE_NUM ? NWK_BRC_TRANSTBL_SIZE : BRC_STORE_NUM;
#else
	return BRC_STORE_NUM;
#endif
}

/* Seconds a record lives: at least the delivery time, 1 s resolution. */
static uint8_t brcLife(void)
{
	uint32_t ms = g_zbNIB.nwkBroadcastDeliveryTime;
	uint32_t s;

	if (ms == 0) {
		ms = BRC_DEFAULT_DELIVERY_MS;
	}
	s = (ms + 999u) / 1000u;
	if (s == 0) {
		s = 1;
	}
	return s > 255u ? 255u : (uint8_t)s;
}

static int brcFind(uint16_t src, uint8_t seq)
{
	uint8_t i, n = brcNum();

	for (i = 0; i < n; i++) {
		const brcRec_t *r = &BRC_TAB[i];

		if (r->used && r->srcAddr == src && r->seqNum == seq) {
			return i;
		}
	}
	return -1;
}

static int brcFreeSlot(void)
{
	uint8_t i, n = brcNum();

	for (i = 0; i < n; i++) {
		if (!BRC_TAB[i].used) {
			return i;
		}
	}
	return -1;
}

#if ZB_ROUTER_ROLE

/* The work of a router record, at the start of the buffer it keeps: its state
 * lives as long as there is work, so a record itself holds one pointer. The
 * payload in plain follows. The neighbours that relayed the frame are in the
 * SDK record: an event buffer at passiveAckAddr, held as long as the record,
 * with activeNum addresses. */
typedef struct {
	uint32_t repeatMs; /* time to the next repeat */
	uint16_t relayMs;  /* jitter left: a zb_random value, so 16 bits */
	uint8_t len;
	bool secure;       /* transmissions are secured */
	bool relayPending; /* received frame waiting for its relay */
	bool childPending; /* copies for sleepy children still to be made */
	uint8_t repeatsLeft;
	uint8_t childIdx;   /* next neighbour table index for those copies */
	nwk_hdr_t hdr; /* of the copies */
} _attribute_aligned_(4) brcJob_t;

#define BRC_HEARD_SIZE (ZB_NEIGHBOR_TABLE_NUM * sizeof(uint16_t))

/* NULL when a record has no work. */
static zb_buf_t *brcBuf[NWK_BRC_TRANSTBL_NUM];

typedef char brcKeepFits[sizeof(brcJob_t) + NWK_ALLOC_LEN <= sizeof(((zb_buf_t *)0)->buf) ? 1 : -1];

static brcJob_t *brcJob(uint8_t i)
{
	return (brcJob_t *)brcBuf[i]->buf;
}

static uint8_t *brcPayload(brcJob_t *p)
{
	return (uint8_t *)(p + 1);
}
static ev_timer_event_t *brcTimer;

static void brcDropKeep(uint8_t i)
{
	if (brcBuf[i] != NULL) {
		zb_buf_free(brcBuf[i]);
		brcBuf[i] = NULL;
	}
}

/* A record has work while a relay, a repeat or a child copy is still due. */
static bool brcWork(uint8_t i)
{
	const brcJob_t *p;

	if (brcBuf[i] == NULL) {
		return FALSE;
	}
	p = brcJob(i);
	return p->relayPending || p->repeatsLeft != 0 || p->childPending;
}

/* Passive acknowledgement applies to the NWK broadcast destinations of
 * nwk-routing.md 7.3 and not to groups. */
static bool brcPaEnabled(uint8_t i)
{
	const nwk_hdr_t *h = &brcJob(i)->hdr;
	uint16_t dst = h->dstAddr;

	if (!NWK_BRC_PASSIVE_ACK_ENABLE || h->frameControl.multicastFlg) {
		return FALSE;
	}
	return dst == NWK_BROADCAST_ALL_DEVICES || dst == NWK_BROADCAST_RX_ON_WHEN_IDLE ||
	       dst == NWK_BROADCAST_ROUTER_COORDINATOR;
}

static uint32_t brcPassiveMs(void)
{
	uint32_t ms;

	if (g_zbNIB.passiveAckTimeout == 0) {
		return BRC_DEFAULT_PASSIVE_MS;
	}
	ms = g_zbNIB.passiveAckTimeout / 1000u;
	return ms < BRC_TICK_MS ? BRC_TICK_MS : ms;
}

static uint32_t brcJitter(void)
{
	return (uint32_t)zb_random() % (NWK_BRC_JITTER + 1u);
}

static int brcTick(void *data);

static void brcArm(void)
{
	if (brcTimer == NULL) {
		zbi_timerStart(&brcTimer, brcTick, BRC_TICK_MS);
	}
}

static void brcHeardAdd(uint8_t i, uint16_t shortAddr)
{
	brcRec_t *r = &BRC_TAB[i];
	uint8_t k;

	for (k = 0; k < r->activeNum; k++) {
		if (r->passiveAckAddr[k] == shortAddr) {
			return;
		}
	}
	if (r->activeNum < ZB_NEIGHBOR_TABLE_NUM) {
		r->passiveAckAddr[r->activeNum++] = shortAddr;
	}
}

/* A neighbour that is not an end device relayed a frame of this record. */
static void brcNoteRelay(uint8_t i, uint16_t macSrc)
{
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(macSrc);

	if (e != NULL && e->deviceType != NWK_DEVICE_TYPE_ED) {
		brcHeardAdd(i, macSrc);
	}
}

/* Every router and coordinator neighbour with a measured link has relayed the
 * frame. Stale neighbours are not waited for; with none known, FALSE, so that
 * every repeat is made. */
static bool brcAllHeard(uint8_t i)
{
	const brcRec_t *r = &BRC_TAB[i];
	uint8_t idx, cnt = zb_NeighborTableNumGet();
	uint8_t k, known = 0;

	if (!brcPaEnabled(i)) {
		return FALSE;
	}
	for (idx = 0; idx < cnt; idx++) {
		zb_normal_neighbor_entry_t *e = zb_NeighborEntryGetFromIdx(idx);
		uint16_t shortAddr;
		bool found = FALSE;

		if (e == NULL || e->deviceType == NWK_DEVICE_TYPE_ED || e->lqi == 0) {
			continue;
		}
		known++;
		shortAddr = nwk_nbShort(e);
		for (k = 0; k < r->activeNum && !found; k++) {
			found = r->passiveAckAddr[k] == shortAddr;
		}
		if (!found) {
			return FALSE;
		}
	}
	return known > 0;
}

static bool brcSleepyChild(const zb_normal_neighbor_entry_t *e)
{
	return e->relationship == NEIGHBOR_IS_CHILD && e->deviceType == NWK_DEVICE_TYPE_ED &&
	       !e->rxOnWhileIdle;
}

/* Keep a copy of a frame whose transmissions follow. FALSE without a buffer,
 * and then nothing follows. */
static bool brcKeep(uint8_t i, const nwk_hdr_t *h, const uint8_t *payload, uint8_t len, bool secure)
{
	brcJob_t *p;
	zb_buf_t *buf;

	if (len > NWK_ALLOC_LEN) {
		return FALSE;
	}
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return FALSE;
	}
	brcDropKeep(i);
	brcBuf[i] = buf;
	p = brcJob(i);
	memset(p, 0, sizeof *p);
	p->len = len;
	p->secure = secure;
	p->hdr = *h;
	memcpy(brcPayload(p), payload, len);
	return TRUE;
}

/* Transmit a new copy of the kept frame to macDst. Only the MAC destination
 * differs from the original; the NWK header is the same. FALSE without a
 * buffer. */
static bool brcSendCopy(uint8_t i, uint16_t macDst)
{
	brcJob_t *p;
	zb_buf_t *buf;
	nwk_frame_t f;
	uint8_t *q;

	if (brcBuf[i] == NULL) {
		return FALSE;
	}
	p = brcJob(i);
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return FALSE;
	}
	ZB_BUF_INITIAL_ALLOC(buf, NWK_ALLOC_LEN, q, uint8_t *);
	memcpy(q, brcPayload(p), p->len);

	memset(&f, 0, sizeof f);
	f.buf = buf;
	f.hdr = p->hdr;
	f.payload = q;
	f.len = p->len;
	f.handle = NWK_INTERNAL_DATA_RECEIVED_HANDLE; /* not own: the confirm frees it */
	f.flags = p->secure ? NWK_TXF_SECURE : 0;
	nwk_frameTransmit(&f, macDst);
	return TRUE;
}

/* Advance the work of one record by one tick. */
static void brcTickOne(uint8_t i)
{
	brcJob_t *p;
	brcRec_t *r = &BRC_TAB[i];

	if (brcBuf[i] == NULL) {
		return;
	}
	p = brcJob(i);

	if (p->relayPending) {
		if (p->relayMs > BRC_TICK_MS) {
			p->relayMs -= BRC_TICK_MS;
		} else {
			p->relayPending = FALSE;
			if (brcSendCopy(i, MAC_SHORT_ADDR_BROADCAST)) {
				p->repeatsLeft = g_zbNIB.maxBroadcastRetries;
				p->repeatMs = brcPassiveMs();
			}
		}
	}

	if (p->repeatsLeft != 0) {
		if (p->repeatMs > BRC_TICK_MS) {
			p->repeatMs -= BRC_TICK_MS;
		} else if (brcAllHeard(i)) {
			p->repeatsLeft = 0;
		} else {
			p->repeatsLeft--;
			if (!brcSendCopy(i, MAC_SHORT_ADDR_BROADCAST)) {
				p->repeatsLeft = 0;
			}
			p->repeatMs = brcPassiveMs();
		}
	}

	if (p->childPending) {
		uint8_t cnt = zb_NeighborTableNumGet();
		bool sent = FALSE;

		/* One copy per tick spreads them over the window (nwk-routing.md 7.4). */
		while (!sent && p->childIdx < cnt) {
			zb_normal_neighbor_entry_t *e =
				zb_NeighborEntryGetFromIdx(p->childIdx);

			p->childIdx++;
			if (e != NULL && brcSleepyChild(e) && e != r->edEntry) {
				sent = brcSendCopy(i, nwk_nbShort(e));
			}
		}
		if (!sent || p->childIdx >= cnt) {
			p->childPending = FALSE;
		}
	}
}

static int brcTick(void *data)
{
	uint8_t i, n = brcNum();
	bool work = FALSE;

	(void)data;
	for (i = 0; i < n; i++) {
		if (!BRC_TAB[i].used) {
			continue;
		}
		brcTickOne(i);
		if (!brcWork(i)) {
			brcDropKeep(i);
		} else {
			work = TRUE;
		}
	}
	return zbi_timerNext(&brcTimer, work ? (int)BRC_TICK_MS : -1);
}

/* A received frame of a new record: keep it for its relay and for the copies
 * to sleepy children, if either is due. */
static void brcAcceptRelay(uint8_t i, const nwk_rx_t *rx)
{
	brcRec_t *r = &BRC_TAB[i];
	brcJob_t *p;
	zb_normal_neighbor_entry_t *child = nwk_childGet(rx->macSrc);
	bool fromChild = child != NULL && child->deviceType == NWK_DEVICE_TYPE_ED;
	bool group = rx->hdr.frameControl.multicastFlg != 0;
	bool member = group && aps_group_search_by_addr(rx->hdr.dstAddr) != NULL;
	bool relay = rx->hdr.radius > 1;
	bool toSleepy = rx->hdr.dstAddr == NWK_BROADCAST_ALL_DEVICES &&
			zb_NeighborTableChildEDNumGet() > 0;
	nwk_hdr_t h;

	/* A neighbour that sent the frame has it: its acknowledgement. */
	brcNoteRelay(i, rx->macSrc);

	/* Outside the group the non-member radius limits the relay; a member
	 * restores it (nwk-routing.md 7.5, R22 3.6.6.3). */
	if (group && !member && rx->hdr.mcastControl.nonmemberRadius == 0) {
		relay = FALSE;
	}
	if (!relay && !toSleepy) {
		return;
	}

	h = rx->hdr;
	h.frameControl.endDevInitiator = 0;
	h.frameControl.srcRoute = 0;
	h.frameControl.discRoute = 0;
	h.srcRouteSubframe.relayCnt = 0;
	h.srcRouteSubframe.relayIdx = 0;
	h.srcRouteSubframe.relayList = NULL;
	if (relay) {
		h.radius--;
		if (member) {
			h.mcastControl.multicastMode = 1;
			h.mcastControl.nonmemberRadius = h.mcastControl.maxNonmemberRadius;
		} else if (group && h.mcastControl.nonmemberRadius != BRC_NONMEMBER_UNLIMITED) {
			h.mcastControl.nonmemberRadius--;
		}
	}

	if (!brcKeep(i, &h, rx->payload, rx->payloadLen, rx->secured)) {
		return;
	}
	p = brcJob(i);
	if (relay) {
		p->relayPending = TRUE;
		/* No neighbour has the frame yet when a child sent it by unicast. */
		p->relayMs = (uint16_t)((rx->unicast && fromChild) ? 0 : brcJitter());
	}
	if (toSleepy) {
		p->childPending = TRUE;
		p->childIdx = 0;
		if (fromChild) {
			r->edEntry = child;
		}
	}
	brcArm();
}

#endif /* ZB_ROUTER_ROLE */

/* Free a record and everything it keeps. */
static void brcRelease(uint8_t i)
{
#if ZB_ROUTER_ROLE
	brcDropKeep(i);
	if (BRC_TAB[i].passiveAckAddr != NULL) {
		(void)ev_buf_free((uint8_t *)BRC_TAB[i].passiveAckAddr);
	}
#endif
	memset(&BRC_TAB[i], 0, sizeof BRC_TAB[i]);
}

/* Start the record of an own or received frame, in a free slot. A router
 * record needs an event buffer: FALSE without one, and there is no record. */
static bool brcNewRecord(uint8_t i, uint16_t src, uint8_t seq)
{
	brcRec_t *r = &BRC_TAB[i];

	brcRelease(i);
#if ZB_ROUTER_ROLE
	r->passiveAckAddr = (uint16_t *)ev_buf_allocate(BRC_HEARD_SIZE);
	if (r->passiveAckAddr == NULL) {
		return FALSE;
	}
#endif
	r->srcAddr = src;
	r->seqNum = seq;
	r->used = 1;
	r->expirationTime = brcLife();
	return TRUE;
}

/* ---- own broadcast ----------------------------------------------------- */

void nwk_brcSend(nwk_frame_t *f)
{
	bool record = f->hdr.radius > 1;
	int i;

#if ZB_ED_ROLE
	record = record && g_zbMacPib.rxOnWhenIdle;
#endif
	/* A broadcast of radius 1 is not recorded (nwk-routing.md 7.1). */
	if (!record) {
		nwk_frameTransmit(f, MAC_SHORT_ADDR_BROADCAST);
		return;
	}
	i = brcFreeSlot();
	if (i < 0 || !brcNewRecord((uint8_t)i, f->hdr.srcAddr, f->hdr.seqNum)) {
		nwk_dataConfirm(f->buf, f->handle, NWK_STATUS_BT_TABLE_FULL);
		return;
	}

#if ZB_ROUTER_ROLE
	{
		bool kids = f->hdr.dstAddr == NWK_BROADCAST_ALL_DEVICES &&
			    zb_NeighborTableChildEDNumGet() > 0;

		/* The copy is taken before the frame is secured in place. Without a
		 * buffer the first transmission stands alone. */
		if ((g_zbNIB.maxBroadcastRetries != 0 || kids) &&
		    brcKeep((uint8_t)i, &f->hdr, f->payload, f->len, (f->flags & NWK_TXF_SECURE) != 0)) {
			brcJob_t *p = brcJob((uint8_t)i);

			p->repeatsLeft = g_zbNIB.maxBroadcastRetries;
			p->repeatMs = brcPassiveMs();
			p->childPending = kids;
			p->childIdx = 0;
		}
	}
#endif
	/* f is consumed here; the confirm for an APS handle goes to APS. */
	nwk_frameTransmit(f, MAC_SHORT_ADDR_BROADCAST);
#if ZB_ROUTER_ROLE
	if (brcWork((uint8_t)i)) {
		brcArm();
	}
#endif
}

/* ---- received broadcast ------------------------------------------------ */

bool nwk_brcKnown(uint16_t src, uint8_t seq)
{
	return brcFind(src, seq) >= 0;
}

bool nwk_brcReceive(const nwk_rx_t *rx)
{
	uint16_t src = rx->hdr.srcAddr;
	uint8_t seq = rx->hdr.seqNum;
	int i;

	/* Route requests and link status have no record and are not relayed
	 * here (nwk-routing.md 4.4, 7.1). */
	if (rx->hdr.frameControl.frameType == FRAME_TYPE_COMMAND && rx->payloadLen != 0 &&
	    (rx->payload[0] == NWK_CMD_ROUTE_REQUEST || rx->payload[0] == NWK_CMD_LINK_STATUS)) {
		return src != NIB_NETWORK_ADDRESS();
	}

	i = brcFind(src, seq);
	if (i >= 0) {
		/* A duplicate. Its MAC sender may have relayed the frame. */
#if ZB_ROUTER_ROLE
		brcNoteRelay((uint8_t)i, rx->macSrc);
#endif
		return FALSE;
	}
	/* A copy of an own frame without a record is not delivered either. */
	if (src == NIB_NETWORK_ADDRESS()) {
		return FALSE;
	}
#if ZB_ED_ROLE
	/* A receiver-off device needs no record (nwk-routing.md 7.1). */
	if (!g_zbMacPib.rxOnWhenIdle) {
		return TRUE;
	}
#endif
	i = brcFreeSlot();
	if (i < 0 || !brcNewRecord((uint8_t)i, src, seq)) {
		return FALSE;
	}
#if ZB_ROUTER_ROLE
	brcAcceptRelay((uint8_t)i, rx);
#endif
	return TRUE;
}

/* ---- one-second tick and reset ----------------------------------------- */

void nwk_brcSecondTick(void)
{
	uint8_t i, n = brcNum();

	for (i = 0; i < n; i++) {
		brcRec_t *r = &BRC_TAB[i];
		bool busy = FALSE;

		if (!r->used) {
			continue;
		}
		if (r->expirationTime > 0) {
			r->expirationTime--;
		}
#if ZB_ROUTER_ROLE
		busy = brcWork(i);
		if (busy) {
			brcArm(); /* the pool may have had no timer */
		}
#endif
		/* A record whose frame is still being repeated stays. */
		if (r->expirationTime == 0 && !busy) {
			brcRelease(i);
		}
	}
}

void nwk_brcClear(void)
{
	uint8_t i, n = brcNum();

#if ZB_ROUTER_ROLE
	zbi_timerStop(&brcTimer);
#endif
	for (i = 0; i < n; i++) {
		brcRelease(i);
	}
}
