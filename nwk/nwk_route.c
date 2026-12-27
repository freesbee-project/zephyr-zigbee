/* SPDX-License-Identifier: Apache-2.0 */
/* Router roles: routing table, route discovery, route commands, source
 * routing, route records, route maintenance and network status
 * (nwk-routing.md 2-6; nwk-frames.md 3.3, 6). Who defines what: nwk_int.h.
 *
 * A discovery entry (rdisc_t) is the request of this device for one route
 * request identifier: its own, or one relayed for others. It keeps the cheapest
 * way back to the originator and the cheapest reply seen, and lasts
 * nwkcRouteDiscoveryTime. Repeats and relays run on stack timers; when a timer
 * cannot be got, the repeats are lost and the expiry of the entry ends the
 * discovery. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "ev_timer.h"
#include "tl_zb_mac.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "aps_stackUse.h"

#if ZB_ROUTER_ROLE

#define RDISC_NUM           6
#define RDISC_LIFE_S        10  /* nwkcRouteDiscoveryTime */
#define RREQ_REPEAT_MS      254 /* nwkcRREQRetryInterval */
#define RREQ_JITTER_BASE_MS 2   /* nwkcMinRREQJitter */
#define RREQ_JITTER_SPAN_MS 127 /* jitter values 2 .. 128 */
#define COST_UNKNOWN        0xff

/* The destination, the identifier, the group flag and the originator of the
 * request are those of rreq and of hdr: kept there only, every place costs RAM. */
/* The fields of the NWK header of a request that are sent again. The others
 * are absent from a request, or follow from these. */
typedef struct {
	uint16_t dstAddr;
	uint16_t srcAddr;
	nwkFrameCtrl_t frameControl;
	nwkMcastCtrl_t mcastControl;
	uint8_t radius;
	uint8_t seqNum;
	extAddr_t srcIeeeAddr;
} rreqHdr_t;

typedef struct {
	ev_timer_event_t *timer;
	uint16_t sender;     /* MAC sender of the cheapest request (foreign) */
	uint8_t forwardCost; /* cheapest path cost back to the originator */
	uint8_t residCost;   /* cheapest reply seen */
	rreqHdr_t hdr;  /* header of the request, as it is sent */
	nwkCmd_routeReq_t rreq;
	uint8_t expiry; /* s left */
	uint8_t toSend; /* transmissions still to make by the timer */
	uint8_t used: 1;
	uint8_t own: 1;
	uint8_t replied: 1;
} _attribute_aligned_(4) rdisc_t;

static rdisc_t rdisc[RDISC_NUM];
static uint8_t rreqSeq; /* identifier of the last own request */
static uint8_t m2oLeft; /* s until the next many-to-one request, 0 idle */
static bool m2oNoCache;

static nwk_routingTabEntry_t *routeGet(uint16_t dst);

/* ---- small helpers ----------------------------------------------------- */

static uint8_t costSum(uint8_t a, uint8_t b)
{
	uint16_t s = (uint16_t)a + b;

	return (s > COST_UNKNOWN) ? COST_UNKNOWN : (uint8_t)s;
}

/* Extended address of a device: our own, or one of the address map. */
static bool ieeeOf(uint16_t addr, uint8_t *ext)
{
	if (addr == NIB_NETWORK_ADDRESS()) {
		memcpy(ext, NIB_IEEE_ADDRESS(), EXT_ADDR_LEN);
		return TRUE;
	}
	return zb_ExtAddrByShortAddr(addr, ext, NULL) == 0 && !ZB_IS_64BIT_ADDR_ZERO(ext);
}

/* The cost of a link is the larger of both directions (symLink). */
static bool costBelowThreshold(const zb_normal_neighbor_entry_t *e)
{
	uint8_t c = nwk_linkCost(e);

	if (e->outgoingCost > c) {
		c = e->outgoingCost;
	}
	return c < NWK_NEIGHBOR_SEND_OUTGOING_THRESHOLD;
}

/* A router or coordinator neighbour that is not a child, heard, and neither
 * of the two given addresses. ZBI_ADDR_NONE when there is none. */
static uint16_t pickRouterNeighbour(uint16_t avoid1, uint16_t avoid2)
{
	zb_normal_neighbor_entry_t *n;

	for (n = nwk_nbNext(NULL); n; n = nwk_nbNext(n)) {
		uint16_t a = nwk_nbShort(n);

		if (n->deviceType == NWK_DEVICE_TYPE_ED || n->relationship == NEIGHBOR_IS_CHILD) {
			continue;
		}
		if (a == avoid1 || a == avoid2 || n->lqi == 0) {
			continue;
		}
		return a;
	}
	return ZBI_ADDR_NONE;
}

/* ---- routing table (nwk-routing.md 2) ---------------------------------- */

static bool routeIsFree(const nwk_routingTabEntry_t *r)
{
	return r->dstAddr == NWK_BROADCAST_RESERVED;
}

static bool routeUsable(const nwk_routingTabEntry_t *r)
{
	return r->status == NWK_ROUTE_STATE_ACTIVE ||
	       r->status == NWK_ROUTE_STATE_VALIDATION_UNDERWAY;
}

static bool routeDiscovering(const nwk_routingTabEntry_t *r)
{
	return r->status == NWK_ROUTE_STATE_DISCOVERY_UNDERWAY;
}

/* Removes the entry from the table. */
static void routeFree(nwk_routingTabEntry_t *r)
{
	memset(r, 0, sizeof(*r));
	r->dstAddr = NWK_BROADCAST_RESERVED;
	r->nextHopAddr = ZBI_ADDR_NONE;
	r->status = NWK_ROUTE_STATE_DISCOVERY_INACTIVE;
}

/* The route is no longer usable; the entry stays for reuse. */
static void routeInactive(nwk_routingTabEntry_t *r)
{
	r->status = NWK_ROUTE_STATE_DISCOVERY_INACTIVE;
	r->transFail = 0;
}

static nwk_routingTabEntry_t *routeGet(uint16_t dst)
{
	uint16_t i;

	if (dst == NWK_BROADCAST_RESERVED) {
		return NULL;
	}
	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		if (!routeIsFree(&g_routingTab[i]) && g_routingTab[i].dstAddr == dst) {
			return &g_routingTab[i];
		}
	}
	return NULL;
}

/* The entry for dst, created when there is none and the table has a place
 * for it (nwk-routing.md 2). Places are taken in this order: free, unusable,
 * destination a neighbour, unused for longest; entries with a running
 * discovery or many-to-one routes last. NULL off a network or without place.
 * joinAccept does not matter, unlike in nwk-routing.md 2: BDB sets it after the
 * exchange of the link key, which already needs a route (QUESTIONS.md). */
static nwk_routingTabEntry_t *routeAlloc(uint16_t dst)
{
	nwk_routingTabEntry_t *r = routeGet(dst);
	nwk_routingTabEntry_t *best = NULL;
	uint8_t bestRank = 0xff;
	uint16_t i;

	if (r) {
		return r;
	}
	if (!g_zbNwkCtx.joined || dst == NWK_BROADCAST_RESERVED) {
		return NULL;
	}
	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		nwk_routingTabEntry_t *e = &g_routingTab[i];
		bool busy = e->manyToOne || routeDiscovering(e);
		uint8_t rank;

		if (routeIsFree(e)) {
			rank = 0;
		} else if (busy) {
			rank = 4;
		} else if (!routeUsable(e)) {
			rank = 1;
		} else if (nwk_neTblGetByShortAddr(e->dstAddr) != NULL) {
			rank = 2;
		} else {
			rank = 3;
		}
		if (best == NULL || rank < bestRank ||
		    (rank == bestRank && e->forgetCnt > best->forgetCnt)) {
			best = e;
			bestRank = rank;
		}
	}
	if (best == NULL) {
		return NULL;
	}
	routeFree(best);
	best->dstAddr = dst;
	return best;
}

/* Creates or refreshes the route to dst through nextHop. */
static nwk_routingTabEntry_t *routeSet(uint16_t dst, uint16_t nextHop, uint8_t cost, nwk_routeState_t st)
{
	nwk_routingTabEntry_t *r = routeAlloc(dst);

	if (r) {
		r->nextHopAddr = nextHop;
		r->status = st;
		r->residCost = cost;
		r->forgetCnt = 0;
		r->transFail = 0;
	}
	return r;
}

/* Removes the routes to addr and through it. */
void nwk_routeForget(uint16_t addr)
{
	uint16_t i;

	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		nwk_routingTabEntry_t *r = &g_routingTab[i];

		if (!routeIsFree(r) && (r->dstAddr == addr || r->nextHopAddr == addr)) {
			routeFree(r);
		}
	}
}

/* ---- route records (coordinator, nwk-routing.md 5.2) ------------------- */

#if ZB_COORDINATOR_ROLE
static nwk_routeRecordTabEntry_t *rrecFind(uint16_t nwkAddr)
{
	uint16_t i;

	for (i = 0; i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
		if (g_routeRecTab[i].used && g_routeRecTab[i].nwkAddr == nwkAddr) {
			return &g_routeRecTab[i];
		}
	}
	return NULL;
}

/* A new record replaces the one of the same device; a full table drops the
 * record with the largest forgetCnt. */
static void rrecStore(uint16_t src, uint8_t cnt, const uint8_t *list)
{
	nwk_routeRecordTabEntry_t *slot = rrecFind(src);
	uint16_t i;
	uint8_t k;

	if (cnt > NWK_MAX_SOURCE_ROUTE) {
		return;
	}
	for (i = 0; slot == NULL && i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
		if (!g_routeRecTab[i].used) {
			slot = &g_routeRecTab[i];
		}
	}
	if (slot == NULL) {
		for (i = 0; i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
			if (slot == NULL || g_routeRecTab[i].forgetCnt > slot->forgetCnt) {
				slot = &g_routeRecTab[i];
			}
		}
	}
	if (slot == NULL) {
		return;
	}
	slot->nwkAddr = src;
	slot->relayCnt = cnt;
	slot->used = 1;
	slot->forgetCnt = 0;
	for (k = 0; k < cnt; k++) {
		slot->path[k] = zbi_get16(list + 2 * k);
	}
}

/* Deletes the records of dst and those through the failed hop. */
static void rrecDeleteUsing(uint16_t hop, uint16_t dst)
{
	uint16_t i;
	uint8_t k;

	for (i = 0; i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
		nwk_routeRecordTabEntry_t *e = &g_routeRecTab[i];
		bool through = FALSE;

		for (k = 0; k < e->relayCnt; k++) {
			if (e->path[k] == hop) {
				through = TRUE;
			}
		}
		if (e->used && (e->nwkAddr == dst || through)) {
			memset(e, 0, sizeof(*e));
		}
	}
}
#endif

/* ---- discovery table (nwk-routing.md 4) -------------------------------- */

static void rdiscStop(rdisc_t *d)
{
	if (d->timer) {
		ev_timer_taskCancel(&d->timer);
		d->timer = NULL;
	}
	d->used = FALSE;
	d->toSend = 0;
}

static rdisc_t *rdiscAlloc(void)
{
	uint8_t i;

	for (i = 0; i < RDISC_NUM; i++) {
		if (!rdisc[i].used) {
			memset(&rdisc[i], 0, sizeof(rdisc[i]));
			rdisc[i].used = TRUE;
			rdisc[i].sender = ZBI_ADDR_NONE;
			rdisc[i].residCost = COST_UNKNOWN;
			return &rdisc[i];
		}
	}
	return NULL;
}

/* The discovery of an own request for dst (key is the destination) or of a
 * relayed one (key is the originator). reqId < 0: any. */
static rdisc_t *rdiscFind(bool own, uint16_t key, int reqId)
{
	uint8_t i;

	for (i = 0; i < RDISC_NUM; i++) {
		rdisc_t *d = &rdisc[i];

		if (d->used && d->own == own && (own ? d->rreq.dstAddr : d->hdr.srcAddr) == key &&
		    (reqId < 0 || d->rreq.routeReqId == reqId)) {
			return d;
		}
	}
	return NULL;
}

static void rdiscSend(const rdisc_t *d)
{
	nwk_frame_t f;
	nwkCmd_t cmd;
	nwk_hdr_t h;

	memset(&h, 0, sizeof h);
	h.dstAddr = d->hdr.dstAddr;
	h.srcAddr = d->hdr.srcAddr;
	h.frameControl = d->hdr.frameControl;
	h.mcastControl = d->hdr.mcastControl;
	h.radius = d->hdr.radius;
	h.seqNum = d->hdr.seqNum;
	memcpy(h.srcIeeeAddr, d->hdr.srcIeeeAddr, sizeof(extAddr_t));
	cmd.cmdId = NWK_CMD_ROUTE_REQUEST;
	cmd.rreq = d->rreq;
	if (nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_ROUTE_REQ_CMD_HANDLE)) {
		nwk_frameTransmit(&f, MAC_SHORT_ADDR_BROADCAST);
	}
}

static int rdiscTimerCb(void *data)
{
	rdisc_t *d = (rdisc_t *)data;

	if (!d->used || d->toSend == 0) {
		d->timer = NULL;
		return -1;
	}
	rdiscSend(d);
	d->toSend--;
	if (d->toSend == 0) {
		d->timer = NULL;
		return -1;
	}
	return RREQ_REPEAT_MS;
}

/* Starts the timer that makes the next transmissions. */
static void rdiscArm(rdisc_t *d, uint32_t firstMs)
{
	if (d->timer) {
		ev_timer_taskCancel(&d->timer);
		d->timer = NULL;
	}
	d->timer = ev_timer_taskPost(rdiscTimerCb, d, firstMs);
	if (d->timer == NULL) {
		d->toSend = 0;
	}
}

/* A group route that no queued frame has tried is validated by a network
 * status of its own (R22 3.6.3.6). */
static void routeValidate(nwk_routingTabEntry_t *r)
{
	nwk_hdr_t h;
	nwk_frame_t f;

	nwk_cmdHdrInit(&h, r->dstAddr, 0, NULL);
	h.frameControl.multicastFlg = 1;
	r->status = NWK_ROUTE_STATE_ACTIVE;
	if (nwk_statusFrame(&f, &h, NWK_COMMAND_STATUS_VALIDATE_ROUTE, r->dstAddr)) {
		nwk_frameTransmit(&f, r->nextHopAddr);
	}
}

/* Expiry of a discovery (nwk-routing.md 4.6). */
static void rdiscExpire(rdisc_t *d)
{
	uint16_t dst = d->rreq.dstAddr;
	bool own = d->own;
	nwk_routingTabEntry_t *r = routeGet(dst);

	rdiscStop(d);
	if (!own) {
		if (r && routeDiscovering(r)) {
			routeFree(r);
		}
		return;
	}
	if (r && routeUsable(r)) {
		nwk_pendRouteFound(dst);
		r = routeGet(dst);
		if (r && r->groupIdFlag && r->status == NWK_ROUTE_STATE_VALIDATION_UNDERWAY) {
			routeValidate(r);
		}
		return;
	}
	if (r && routeDiscovering(r)) {
		routeFree(r);
	}
	nwk_pendRouteFailed(dst);
}

/* ---- route request ----------------------------------------------------- */

static void rreqHdrSave(rreqHdr_t *s, const nwk_hdr_t *h)
{
	s->dstAddr = h->dstAddr;
	s->srcAddr = h->srcAddr;
	s->frameControl = h->frameControl;
	s->mcastControl = h->mcastControl;
	s->radius = h->radius;
	s->seqNum = h->seqNum;
	memcpy(s->srcIeeeAddr, h->srcIeeeAddr, sizeof(extAddr_t));
}

/* Header and command of a route request. The header carries 0xfffc; the
 * destination IEEE address is added when it is known (unicast). */
static void rreqBuild(nwkCmd_t *cmd, nwk_hdr_t *h, uint16_t dst, bool group, uint8_t manyToOne, uint8_t reqId,
		      uint8_t radius)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->cmdId = NWK_CMD_ROUTE_REQUEST;
	cmd->rreq.options.manyToOne = manyToOne;
	cmd->rreq.options.multicast = group ? 1 : 0;
	cmd->rreq.routeReqId = reqId;
	cmd->rreq.dstAddr = dst;
	cmd->rreq.pathCost = 0;
	if (manyToOne == 0 && !group && ieeeOf(dst, cmd->rreq.dstIeeeAddr)) {
		cmd->rreq.options.dstIeeeAddr = 1;
	}
	nwk_cmdHdrInit(h, NWK_BROADCAST_ROUTER_COORDINATOR, radius, NULL);
}

/* Starts a discovery of a device or group. radius 0 means 2 * maxDepth. */
static bool routeDiscoverWith(uint16_t dst, bool group, uint8_t radius)
{
	nwk_routingTabEntry_t *r;
	rdisc_t *d;

	if (rdiscFind(TRUE, dst, -1)) {
		return TRUE;
	}
	r = routeAlloc(dst);
	if (r == NULL) {
		return FALSE;
	}
	d = rdiscAlloc();
	if (d == NULL) {
		return FALSE;
	}
	if (!routeUsable(r)) {
		r->status = NWK_ROUTE_STATE_DISCOVERY_UNDERWAY;
	}
	r->groupIdFlag = group ? 1 : 0;
	d->own = TRUE;
	d->expiry = RDISC_LIFE_S;
	{
		nwkCmd_t cmd;
		nwk_hdr_t h;

		rreqBuild(&cmd, &h, dst, group, 0, ++rreqSeq, radius);
		rreqHdrSave(&d->hdr, &h);
		d->rreq = cmd.rreq;
	}
	rdiscSend(d);
	d->toSend = NWKC_INITIAL_RREQ_RETRIES;
	if (d->toSend) {
		rdiscArm(d, RREQ_REPEAT_MS);
	}
	return TRUE;
}

bool nwk_routeDiscover(uint16_t dst, bool group)
{
	return routeDiscoverWith(dst, group, 0);
}

/* Many-to-one request of this concentrator; repeated by the second tick. */
static void m2oSend(bool noCache, uint8_t radius)
{
	nwkCmd_t cmd;
	nwk_hdr_t h;
	nwk_frame_t f;

	rreqBuild(&cmd, &h, NWK_BROADCAST_ROUTER_COORDINATOR, FALSE, noCache ? 2 : 1, ++rreqSeq,
		  radius);
	if (nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_ROUTE_REQ_CMD_HANDLE)) {
		nwk_frameTransmit(&f, MAC_SHORT_ADDR_BROADCAST);
	}
}

/* Whether this device is the destination of a request: itself, an end device
 * child, or a group it belongs to (nwk-routing.md 4.4). */
static bool reqDestIsMe(uint16_t dst, bool group)
{
	if (group && aps_group_search_by_addr(dst) != NULL) {
		return TRUE;
	}
	return dst == NIB_NETWORK_ADDRESS() || nwk_edChildGet(dst);
}

/* A route reply of this device to the recorded sender of a request. */
static void rrepSend(uint16_t next, uint16_t orig, uint16_t responder, uint8_t reqId, uint8_t pathCost, bool multicast,
		     uint8_t radius)
{
	nwkCmd_t cmd;
	nwk_frame_t f;

	nwk_cmdClear(&cmd, NWK_CMD_ROUTE_REPLY);
	cmd.rrep.originatorAddr = orig;
	cmd.rrep.responderAddr = responder;
	cmd.rrep.routeReqId = reqId;
	cmd.rrep.pathCost = pathCost;
	cmd.rrep.options.multicast = multicast ? 1 : 0;
	if (ieeeOf(orig, cmd.rrep.originatorIeeeAddr)) {
		cmd.rrep.options.originatorIeeeAddr = 1;
	}
	if (!multicast && ieeeOf(responder, cmd.rrep.responderIeeeAddr)) {
		cmd.rrep.options.responderIeeeAddr = 1;
	}

	if (nwk_cmdNew(&f, next, radius, NULL, &cmd, NWK_INTERNAL_ROUTE_REPLY_CMD_HANDLE)) {
		nwk_frameTransmit(&f, next);
	}
}

/* Reply of this device for a request that reached it. */
static void rrepAnswer(const rdisc_t *d, uint16_t responder)
{
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(d->sender);

	if (e != NULL) {
		rrepSend(d->sender, d->hdr.srcAddr, responder, d->rreq.routeReqId, nwk_linkCost(e),
			 d->rreq.options.multicast != 0, 0);
	}
}

/* Starts the relay of a request: first after a random jitter of 2 R ms, then
 * NWKC_RREQ_RETRIES repeats. A better request replaces a waiting one. */
static void rreqRelayStart(rdisc_t *d, const nwk_rx_t *rx, const nwkCmd_t *cmd, uint8_t total)
{
	uint32_t delay = 2u * (RREQ_JITTER_BASE_MS + zb_random() % RREQ_JITTER_SPAN_MS);

	rreqHdrSave(&d->hdr, &rx->hdr);
	d->hdr.radius--;
	d->hdr.frameControl.endDevInitiator = 0;
	d->hdr.frameControl.srcRoute = 0;
	d->hdr.frameControl.dstIEEEAddr = 0;
	d->rreq = cmd->rreq;
	d->rreq.pathCost = total;
	d->toSend = 1 + NWKC_RREQ_RETRIES;
	rdiscArm(d, delay);
}

void nwk_routeReqCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(rx->macSrc);
	bool m2o = cmd->rreq.options.manyToOne != 0;
	bool noCache = cmd->rreq.options.manyToOne == 2;
	bool group = cmd->rreq.options.multicast != 0;
	uint16_t orig = rx->hdr.srcAddr;
	uint16_t dst = cmd->rreq.dstAddr;
	uint8_t cost, total;
	rdisc_t *d;

	if (e == NULL) {
		goto drop;
	}
	/* symLink: the larger of both costs, and the sender must report ours. */
	if (g_zbNIB.symLink || m2o) {
		if (e->outgoingCost == 0) {
			goto drop;
		}
		cost = nwk_linkCost(e) > e->outgoingCost ? nwk_linkCost(e) : e->outgoingCost;
	} else {
		cost = nwk_linkCost(e);
	}
	if (cost > NWK_COST_THRESHOLD_ONEHOP) {
		goto drop;
	}
	total = costSum(cmd->rreq.pathCost, cost);

	d = rdiscFind(FALSE, orig, cmd->rreq.routeReqId);
	if (d != NULL) {
		if (total >= d->forwardCost) {
			goto drop;
		}
		d->sender = rx->macSrc;
		d->forwardCost = total;
	} else {
		d = rdiscAlloc();
		if (d == NULL) {
			goto drop;
		}
		d->hdr.srcAddr = orig;
		d->rreq = cmd->rreq;
		d->sender = rx->macSrc;
		d->forwardCost = total;
		d->expiry = RDISC_LIFE_S;
	}

	/* The way back to the originator (nwk-routing.md 4.4). */
	if (m2o) {
		nwk_routingTabEntry_t *r =
			routeSet(orig, rx->macSrc, total, NWK_ROUTE_STATE_ACTIVE);

		if (r != NULL) {
			r->manyToOne = 1;
			r->noRouteCache = noCache ? 1 : 0;
			r->routeRecordRequired = 1;
		}
	} else if (g_zbNIB.symLink) {
		routeSet(orig, rx->macSrc, total, NWK_ROUTE_STATE_ACTIVE);
	}

	if (!m2o && reqDestIsMe(dst, group)) {
		rrepAnswer(d, dst);
		goto drop;
	}
	if (m2o) {
		/* No reply for many-to-one requests; the route above is their result. */
	} else if (!group) {
		nwk_routingTabEntry_t *r = routeGet(dst);

		if (r == NULL) {
			r = routeAlloc(dst);
			if (r != NULL) {
				r->status = NWK_ROUTE_STATE_DISCOVERY_UNDERWAY;
			}
		}
	}
	if (rx->hdr.radius > 1) {
		rreqRelayStart(d, rx, cmd, total);
	}
	zb_buf_free(rx->buf);
	return;

drop:
	zb_buf_free(rx->buf);
}

/* Reply of a relay or a destination to a route request (nwk-routing.md 4.5). */
void nwk_routeReplyCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(rx->macSrc);
	uint16_t orig = cmd->rrep.originatorAddr;
	uint16_t resp = cmd->rrep.responderAddr;
	bool multicast = cmd->rrep.options.multicast != 0;
	uint8_t total;
	rdisc_t *d;

	if (e == NULL) {
		goto drop;
	}
	/* The sender has added the cost of the link to us: every link is
	 * counted once (R22 3.6.3.5.3). */
	total = cmd->rrep.pathCost;

	if (orig == NIB_NETWORK_ADDRESS()) {
		nwk_routingTabEntry_t *r;

		d = rdiscFind(TRUE, resp, cmd->rrep.routeReqId);
		if (d == NULL || (d->replied && total >= d->residCost)) {
			goto drop;
		}
		r = routeGet(resp);
		if (r == NULL) {
			goto drop;
		}
		r->nextHopAddr = rx->macSrc;
		r->status =
			multicast ? NWK_ROUTE_STATE_VALIDATION_UNDERWAY : NWK_ROUTE_STATE_ACTIVE;
		r->residCost = total;
		r->transFail = 0;
		r->forgetCnt = 0;
		d->replied = TRUE;
		d->residCost = total;
		nwk_pendRouteFound(resp);
		goto drop;
	}

	d = rdiscFind(FALSE, orig, cmd->rrep.routeReqId);
	if (d == NULL || (d->replied && total >= d->residCost)) {
		goto drop;
	}
	d->replied = TRUE;
	d->residCost = total;
	routeSet(resp, rx->macSrc, total,
		 multicast ? NWK_ROUTE_STATE_VALIDATION_UNDERWAY : NWK_ROUTE_STATE_ACTIVE);
	if (g_zbNIB.symLink) {
		routeSet(orig, d->sender, d->forwardCost, NWK_ROUTE_STATE_ACTIVE);
	}
	/* Forward the reply to the recorded sender, the hop cost added. */
	{
		zb_normal_neighbor_entry_t *back = nwk_neTblGetByShortAddr(d->sender);
		uint8_t radius = (rx->hdr.radius > 1) ? (uint8_t)(rx->hdr.radius - 1) : 1;

		if (back != NULL) {
			rrepSend(d->sender, orig, resp, cmd->rrep.routeReqId,
				 costSum(total, nwk_linkCost(back)), multicast, radius);
		}
	}

drop:
	zb_buf_free(rx->buf);
}

/* ---- route record command (nwk-routing.md 5.1) ------------------------- */

void nwk_routeRecordCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
#if ZB_COORDINATOR_ROLE
	if (g_zbNIB.isConcentrator) {
		rrecStore(rx->hdr.srcAddr, cmd->rrec.relayCnt, cmd->rrec.relayList);
	}
#endif
	zb_buf_free(rx->buf);
}

/* A route record of this device or of an end device child, sent before a data
 * frame towards a many-to-one route. The record of a child names the child as
 * source and holds this device as its only relay. */
static void rrecSend(uint16_t nwkSrc, bool ownSrc, uint16_t conc, uint16_t next, uint8_t cnt, uint8_t *list)
{
	nwk_hdr_t h;
	nwkCmd_t cmd;
	nwk_frame_t f;

	nwk_cmdHdrInit(&h, conc, 0, NULL);
	if (!ownSrc) {
		h.srcAddr = nwkSrc;
		h.frameControl.srcIEEEAddr = 0;
	}
	nwk_cmdClear(&cmd, NWK_CMD_ROUTE_RECORD);
	cmd.rrec.relayCnt = cnt;
	cmd.rrec.relayList = list;
	if (nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_ROUTE_RECORD_CMD_HANDLE)) {
		nwk_frameTransmit(&f, next);
	}
}

/* Appends this device to a relayed route record. FALSE: the record has no
 * room for another relay, or is malformed. */
static bool rrecAppend(nwk_frame_t *f)
{
	uint8_t cnt;
	uint16_t need;
	nwk_hdr_t h;
	bool secure = (f->flags & NWK_TXF_SECURE) != 0;

	if (f->len < 2) {
		return FALSE;
	}
	cnt = f->payload[1];
	if (cnt >= NWK_MAX_SOURCE_ROUTE || cnt >= g_zbNIB.maxSourceRoute) {
		return FALSE;
	}
	if (f->len != 2 + 2 * cnt) {
		return FALSE;
	}
	h = f->hdr;
	h.frameControl.security = secure ? 1 : 0;
	need = (uint16_t)getNwkHdrSize(&h) + f->len + 2 + (secure ? SS_MIC_LEN : 0);
	if (need > NWK_MAX_FRAME) {
		return FALSE;
	}
	if (f->payload + f->len + 2 > f->buf->buf + ZB_BUF_SIZE) {
		return FALSE;
	}
	zbi_put16(f->payload + 2 + 2 * cnt, NIB_NETWORK_ADDRESS());
	f->payload[1] = (uint8_t)(cnt + 1);
	f->len = (uint8_t)(f->len + 2);
	return TRUE;
}

/* ---- network status (nwk-frames.md 3.3, nwk-routing.md 6) -------------- */

static bool isCommand(const nwk_frame_t *f, uint8_t cmdId)
{
	return f->hdr.frameControl.frameType == FRAME_TYPE_COMMAND && f->len >= 2 &&
	       f->payload[0] == cmdId;
}

/* Status command to a neighbour chosen by the caller, not by routing. */
static void statusVia(uint16_t conc, uint16_t next, uint8_t code, uint16_t addr)
{
	nwk_hdr_t h;
	nwk_frame_t f;

	nwk_cmdHdrInit(&h, conc, 0, NULL);
	if (nwk_statusFrame(&f, &h, code, addr)) {
		nwk_frameTransmit(&f, next);
	}
}

void nwk_statusSend(uint16_t dst, uint8_t status, uint16_t addr)
{
	nwk_hdr_t h;
	nwk_frame_t f;

	if (!ZBI_IS_UNICAST(dst) || dst == NIB_NETWORK_ADDRESS()) {
		return;
	}
	nwk_cmdHdrInit(&h, dst, 0, NULL);
	if (nwk_statusFrame(&f, &h, status, addr)) {
		nwk_unicastSend(&f, FALSE, 0);
	}
}

void zb_NwkSendNwkStatusCmd(void *arg, nwk_hdr_t *pNwkHdr, nwkCmd_t *pNwkStatus, uint8_t handle)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nwk_hdr_t h = *pNwkHdr;
	nwkCmd_t cmd = *pNwkStatus;
	nwk_frame_t f;
	uint8_t *p = NULL;

	if (cmd.cmdId != NWK_CMD_NETWORK_STATUS) {
		zb_buf_free(buf);
		return;
	}
	ZB_BUF_INITIAL_ALLOC(buf, NWK_ALLOC_LEN, p, uint8_t *);
	if (p == NULL) {
		zb_buf_free(buf);
		return;
	}
	memset(&f, 0, sizeof(f));
	f.len = nwk_cmdBuild(p, &cmd);
	f.buf = buf;
	f.hdr = h;
	f.payload = p;
	f.handle = handle;
	f.flags = nwk_securityInUse() ? NWK_TXF_SECURE : 0;
	if (ZBI_IS_UNICAST(h.dstAddr)) {
		nwk_unicastSend(&f, FALSE, 0);
	} else {
		nwk_brcSend(&f);
	}
}

/* Network status of the transit of a many-to-one failure (nwk-routing.md 6):
 * a direct neighbour concentrator, else the route, else another router. */
static uint16_t transitManyToOne(nwk_frame_t *f, uint16_t macSrc)
{
	uint16_t conc = f->hdr.dstAddr;
	nwk_routingTabEntry_t *r = routeGet(conc);
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(conc);

	if (r != NULL && r->nextHopAddr == macSrc) {
		routeFree(r);
		r = NULL;
	}
	if (e != NULL && e->outgoingCost != 0 && costBelowThreshold(e)) {
		return conc;
	}
	if (r != NULL && routeUsable(r)) {
		return r->nextHopAddr;
	}
	return pickRouterNeighbour(macSrc, ZBI_ADDR_NONE);
}

void nwk_routeLinkFailed(uint16_t addr)
{
	nwk_routingTabEntry_t *r = routeGet(addr);

	if (r != NULL && routeUsable(r)) {
		routeInactive(r);
	}
}

/* A network status addressed to this device or broadcast: the indication to
 * ZDO. The NWK destination decides, not the address in the command: a link
 * failure for us ends our route to that address (R22 3.6.3.7). */
void nwk_statusCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	uint8_t code = cmd->nwkStatus.statusCode;
	uint16_t addr = cmd->nwkStatus.dstAddr;

	if ((code == NWK_COMMAND_STATUS_NONE_TREE_LINK_FAILURE ||
	     code == NWK_COMMAND_STATUS_TREE_LINK_FAILURE) &&
	    !ZB_NWK_IS_ADDRESS_BROADCAST(rx->hdr.dstAddr)) {
		nwk_routeLinkFailed(addr);
	}
	zb_NwkNlmeNwkStatusInd(rx->buf, addr, (nwk_statusCode_t)code);
}

/* ---- route maintenance (nwk-routing.md 6) ------------------------------ */

bool nwk_routeActive(uint16_t dst)
{
	const nwk_routingTabEntry_t *r = routeGet(dst);

	return r != NULL && r->status == NWK_ROUTE_STATE_ACTIVE;
}

static uint32_t ackedCnt;
static uint32_t unackedCnt;

void nwk_linkCounters(uint32_t *acked, uint32_t *unacked)
{
	*acked = ackedCnt;
	*unacked = unackedCnt;
}

void nwk_routeTxResult(uint16_t nwkSrc, uint16_t nwkDst, uint16_t nextHop, uint8_t status, bool sourceRouted)
{
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(nextHop);
	nwk_routingTabEntry_t *r = sourceRouted ? NULL : routeGet(nwkDst);
	bool own = nwkSrc == NIB_NETWORK_ADDRESS();
	uint8_t oldN, oldR;
	bool failed;

	if (r != NULL && r->nextHopAddr != nextHop) {
		r = NULL;
	}
	if (e != NULL && e->deviceType != NWK_DEVICE_TYPE_ED) {
		if (status == MAC_SUCCESS) {
			ackedCnt++;
		} else if (status == MAC_STA_NO_ACK) {
			unackedCnt++;
		}
	}
	if (status == MAC_SUCCESS) {
		if (e != NULL) {
			e->transFailure = 0;
			e->age = 0;
		}
		if (r != NULL) {
			r->transFail = 0;
		}
		return;
	}
	if (status != MAC_STA_NO_ACK) {
		return;
	}
	oldN = (e != NULL) ? e->transFailure : 0;
	oldR = (r != NULL) ? r->transFail : 0;
	if (e != NULL && e->transFailure != 0xff) {
		e->transFailure++;
	}
	if (r != NULL && r->transFail < 15) {
		r->transFail++;
	}
	failed = oldN >= NWKC_TRANSFAILURE_CNT_THRESHOLD || oldR >= NWKC_TRANSFAILURE_CNT_THRESHOLD;
	if (!failed) {
		return;
	}
	if (e != NULL) {
		if (e->deviceType != NWK_DEVICE_TYPE_ED) {
			e->outgoingCost = 0;
		}
		e->transFailure = 0;
	}
	if (r != NULL) {
		r->transFail = 0;
	}

	if (sourceRouted) {
#if ZB_COORDINATOR_ROLE
		rrecDeleteUsing(nextHop, nwkDst);
#endif
		if (!own) {
			nwk_statusSend(nwkSrc, NWK_COMMAND_STATUS_SOURCE_ROUTE_FAILURE, nwkDst);
		}
		return;
	}
	if (r == NULL) {
		return;
	}
	if (r->manyToOne) {
		nwk_routingTabEntry_t *back = routeGet(nwkSrc);
		uint16_t avoid = (back != NULL) ? back->nextHopAddr : ZBI_ADDR_NONE;
		uint16_t via;

		routeInactive(r);
		if (!own) {
			via = pickRouterNeighbour(nextHop, avoid);
			if (via != ZBI_ADDR_NONE) {
				statusVia(nwkDst, via, NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
					  nwkSrc);
			}
		}
		return;
	}
	routeInactive(r);
	if (!own) {
		nwk_statusSend(nwkSrc, NWK_COMMAND_STATUS_NONE_TREE_LINK_FAILURE, nwkDst);
	}
}

bool nwk_routeUsesNeighbor(uint16_t shortAddr)
{
	uint16_t i;

	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		const nwk_routingTabEntry_t *r = &g_routingTab[i];

		if (!routeIsFree(r) && routeUsable(r) &&
		    (r->nextHopAddr == shortAddr || r->dstAddr == shortAddr)) {
			return TRUE;
		}
	}
	return FALSE;
}

void nwk_routeRecordArrived(uint16_t src)
{
	nwk_routingTabEntry_t *r = routeGet(src);

	if (r != NULL && !r->noRouteCache) {
		r->routeRecordRequired = 0;
	}
}

void nwk_routeRecordForget(uint16_t shortAddr)
{
#if ZB_COORDINATOR_ROLE
	rrecDeleteUsing(ZBI_ADDR_NONE, shortAddr);
#else
	(void)shortAddr;
#endif
}

/* ---- next hop (nwk-routing.md 3) --------------------------------------- */

static bool isRouteRecordFrame(const nwk_frame_t *f)
{
	return isCommand(f, NWK_CMD_ROUTE_RECORD);
}

uint16_t nwk_routeNextHop(nwk_frame_t *f, bool relayed, uint16_t macSrc)
{
	uint16_t dst = f->hdr.dstAddr;
	uint16_t next = ZBI_ADDR_NONE;
	bool group = f->hdr.frameControl.multicastFlg != 0;
	nwk_routingTabEntry_t *r;
	zb_normal_neighbor_entry_t *e;

	if (relayed) {
		ZBI_DIAG(relayedUcast);
		if (isRouteRecordFrame(f) && !rrecAppend(f)) {
			return ZBI_ADDR_NONE;
		}
		if (isCommand(f, NWK_CMD_NETWORK_STATUS) &&
		    f->payload[1] == NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE) {
			return transitManyToOne(f, macSrc);
		}
	}
#if ZB_COORDINATOR_ROLE
	if (!group && f->hdr.radius > 1) {
		nwk_routeRecordTabEntry_t *rec = rrecFind(dst);

		if (rec != NULL && rec->relayCnt != 0) {
			/* The relay nearest to the destination first; the sender is
			 * this device, so the index is the last entry. */
			f->hdr.frameControl.srcRoute = 1;
			f->hdr.srcRouteSubframe.relayCnt = rec->relayCnt;
			f->hdr.srcRouteSubframe.relayIdx = rec->relayCnt - 1;
			f->hdr.srcRouteSubframe.relayList = (uint8_t *)rec->path;
			return rec->path[rec->relayCnt - 1];
		}
	}
#endif
	/* A group ID is no device address; its route has the group flag, which
	 * a unicast ignores (R22 3.6.6.2.2). */
	e = group ? NULL : nwk_neTblGetByShortAddr(dst);
	if (e != NULL && e->outgoingCost != 0 && costBelowThreshold(e)) {
		next = dst;
	}
	r = routeGet(dst);
	if (next == ZBI_ADDR_NONE && r != NULL && routeUsable(r) &&
	    (r->groupIdFlag != 0) == group) {
		if (relayed && r->nextHopAddr == macSrc) {
			/* The route leads back to the sender: delete it. */
			routeFree(r);
			r = NULL;
		} else {
			next = r->nextHopAddr;
			if (r->status == NWK_ROUTE_STATE_VALIDATION_UNDERWAY) {
				r->status = NWK_ROUTE_STATE_ACTIVE;
			}
			r->forgetCnt = 0;
		}
	}
	if (next == ZBI_ADDR_NONE) {
		return next;
	}

	/* A data frame towards a many-to-one route is preceded by a route record
	 * (nwk-routing.md 5.1). */
	r = routeGet(dst);
	if (r != NULL && r->manyToOne && !r->groupIdFlag &&
	    f->hdr.frameControl.frameType == FRAME_TYPE_DATA) {
		if (!relayed) {
			if (r->routeRecordRequired) {
				rrecSend(NIB_NETWORK_ADDRESS(), TRUE, dst, next, 0, NULL);
			}
		} else if (nwk_edChildGet(f->hdr.srcAddr)) {
			uint8_t own[2];

			zbi_put16(own, NIB_NETWORK_ADDRESS());
			rrecSend(f->hdr.srcAddr, FALSE, dst, next, 1, own);
		}
	}
	return next;
}

/* ---- timers and tables ------------------------------------------------- */

void nwk_routeInit(void)
{
	uint16_t i;

	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		routeFree(&g_routingTab[i]);
	}
	for (i = 0; i < RDISC_NUM; i++) {
		rdiscStop(&rdisc[i]);
	}
	m2oLeft = 0;
#if ZB_COORDINATOR_ROLE
	for (i = 0; i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
		memset(&g_routeRecTab[i], 0, sizeof(g_routeRecTab[i]));
	}
#endif
}

void nwk_routeSecondTick(void)
{
	uint16_t i;
	uint8_t k;

	for (i = 0; i < ROUTING_TABLE_SIZE; i++) {
		nwk_routingTabEntry_t *r = &g_routingTab[i];

		if (!routeIsFree(r) && r->status == NWK_ROUTE_STATE_ACTIVE && !r->manyToOne &&
		    r->forgetCnt != 0xff) {
			r->forgetCnt++;
		}
	}
#if ZB_COORDINATOR_ROLE
	for (i = 0; i < NWK_ROUTE_RECORD_TABLE_SIZE; i++) {
		if (g_routeRecTab[i].used && g_routeRecTab[i].forgetCnt != 0xff) {
			g_routeRecTab[i].forgetCnt++;
		}
	}
#endif
	for (k = 0; k < RDISC_NUM; k++) {
		rdisc_t *d = &rdisc[k];

		if (d->used && d->expiry > 0 && --d->expiry == 0) {
			rdiscExpire(d);
		}
	}
	if (g_zbNIB.isConcentrator && m2oLeft != 0) {
		if (--m2oLeft == 0) {
			m2oSend(m2oNoCache, g_zbNIB.concentratorRadius);
			m2oLeft = g_zbNIB.concentratorDiscoveryTime;
		}
	}
}

/* ---- NLME-ROUTE-DISCOVERY (nwk-routing.md 4.2) ------------------------- */

void zb_NwkNlmeRouteDiscRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_routeDisc_req_t req __attribute__((aligned(4)));
	nlme_routeDisc_cnf_t cnf;

	nwk_load(&req, buf->buf, sizeof(req));
	cnf.status = NWK_STATUS_SUCCESS;
	cnf.nwkStatusCode = 0;

	if (!g_zbNwkCtx.joined) {
		cnf.status = NWK_STATUS_INVALID_REQUEST;
		cnf.nwkStatusCode = NWK_COMMAND_STATUS_NO_ROUTING_CAPACITY;
	} else if (req.dstAddrMode == ZB_ADDR_NO_ADDR) {
		if (!g_zbNIB.isConcentrator) {
			cnf.status = NWK_STATUS_INVALID_REQUEST;
			cnf.nwkStatusCode = NWK_COMMAND_STATUS_NO_ROUTING_CAPACITY;
		} else {
			m2oNoCache = req.noRouteCache;
			m2oSend(req.noRouteCache, g_zbNIB.concentratorRadius);
			m2oLeft = g_zbNIB.concentratorDiscoveryTime;
		}
	} else if (req.dstAddrMode != ZB_ADDR_16BIT_MULTICAST && !ZBI_IS_UNICAST(req.dstAddr)) {
		cnf.status = NWK_STATUS_INVALID_REQUEST;
		cnf.nwkStatusCode = NWK_COMMAND_STATUS_MANY_TO_ONE_ROUTE_FAILURE;
	} else {
		bool group = req.dstAddrMode == ZB_ADDR_16BIT_MULTICAST;
		bool mine = group ? (aps_group_search_by_addr(req.dstAddr) != NULL)
				  : (req.dstAddr == NIB_NETWORK_ADDRESS());

		if (!mine && !routeDiscoverWith(req.dstAddr, group, req.radius)) {
			cnf.status = NWK_STATUS_ROUTE_ERROR;
			cnf.nwkStatusCode = NWK_COMMAND_STATUS_NO_ROUTING_CAPACITY;
		}
	}
	memcpy(buf->buf, &cnf, sizeof(cnf));
	ZB_SCHEDULE_TASK(zdo_nlmeRouteDiscCnf, buf);
}

#endif /* ZB_ROUTER_ROLE */
