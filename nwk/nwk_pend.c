/* SPDX-License-Identifier: Apache-2.0 */
/* Router roles: unicast frames that wait for a route (nwk-frames.md 7,
 * nwk-routing.md 4.6). Who defines what: nwk_int.h.
 *
 * A waiting frame stays in its buffer: the payload is moved to the end, the
 * nwk_frame_t is kept at the start, and the headers are written only when the
 * frame is sent. Each frame leaves the queue exactly once: sent when its route
 * is found, confirmed or dropped when the discovery fails, when it has waited
 * PEND_LIFE_S seconds, or when the queue is cleared. */
#include "zbi.h"
#include "nwk_int.h"

#if ZB_ROUTER_ROLE

#define PEND_NUM    4
#define PEND_LIFE_S 60 /* no frame waits longer */

typedef struct {
	zb_buf_t *buf; /* NULL when the place is free */
	uint32_t seq;       /* arrival order */
	uint16_t dst;       /* NWK destination */
	uint16_t macSrc;    /* MAC sender of a relayed frame */
	uint8_t age;        /* s waited */
	bool relayed;  /* not an own frame */
} _attribute_aligned_(4) pend_t;

/* The payload of a waiting frame is at the end of its buffer, where the room in
 * front of it holds at least a MAC request and an own header (nwk_int.h). */
typedef char pendRoom[sizeof(nwk_frame_t) <= sizeof(zb_mscp_data_req_t) + NWK_OWN_HDR_MAX ? 1 : -1];

static pend_t pend[PEND_NUM];
static uint32_t pendSeq;

/* Frees the place and gives back its frame. */
static void pendTake(pend_t *p, nwk_frame_t *f)
{
	/* The frame is at the start of the data area. */
	memcpy(f, p->buf->buf, sizeof *f);
	p->buf = NULL;
}

/* Ends the wait of one frame with status. A relayed frame is reported to its
 * source when no route was found; an own frame gets its confirm. */
static void pendComplete(pend_t *p, uint8_t status, bool report)
{
	nwk_frame_t f;
	bool relayed = p->relayed;
	uint16_t dst = p->dst;

	pendTake(p, &f);
	if (relayed && report) {
		nwk_statusSend(f.hdr.srcAddr, NWK_COMMAND_STATUS_NO_ROUTE_AVAILABLE, dst);
	}
	nwk_txDone(f.buf, f.handle, status, dst, ZBI_ADDR_NONE, !relayed);
}

bool nwk_pendAdd(nwk_frame_t *f, bool relayed, uint16_t macSrc)
{
	uint8_t i;

	for (i = 0; i < PEND_NUM; i++) {
		pend_t *p = &pend[i];

		if (p->buf == NULL) {
			uint8_t *end = zb_bufInitalloc(f->buf, f->len);

			/* No frame that was received or built is this long. */
			if (end < f->buf->buf + sizeof *f) {
				return FALSE;
			}
			memmove(end, f->payload, f->len);
			f->payload = end;
			memcpy(f->buf->buf, f, sizeof *f);
			p->buf = f->buf;
			p->dst = f->hdr.dstAddr;
			p->seq = ++pendSeq;
			p->age = 0;
			p->relayed = relayed;
			p->macSrc = macSrc;
			return TRUE;
		}
	}
	return FALSE;
}

/* The route to dst exists: send the frames that waited for it, in order of
 * arrival. Frames queued again meanwhile (no usable next hop yet) are not
 * taken again here. */
void nwk_pendRouteFound(uint16_t dst)
{
	uint32_t limit = pendSeq;

	for (;;) {
		pend_t *best = NULL;
		nwk_frame_t f;
		bool relayed;
		uint16_t macSrc;
		uint8_t i;

		for (i = 0; i < PEND_NUM; i++) {
			pend_t *p = &pend[i];

			if (p->buf != NULL && p->seq <= limit && p->dst == dst &&
			    (best == NULL || p->seq < best->seq)) {
				best = p;
			}
		}
		if (best == NULL) {
			return;
		}
		relayed = best->relayed;
		macSrc = best->macSrc;
		pendTake(best, &f);
		nwk_unicastSend(&f, relayed, macSrc);
	}
}

/* The discovery for dst failed: every frame waiting for it fails. */
void nwk_pendRouteFailed(uint16_t dst)
{
	uint8_t i;

	for (i = 0; i < PEND_NUM; i++) {
		pend_t *p = &pend[i];

		if (p->buf != NULL && p->dst == dst) {
			pendComplete(p, NWK_STATUS_ROUTE_DISCOVERY_FAILED, TRUE);
		}
	}
}

/* Leave or reset: the frames are not sent; own frames are confirmed. */
void nwk_pendClear(void)
{
	uint8_t i;

	for (i = 0; i < PEND_NUM; i++) {
		if (pend[i].buf != NULL) {
			pendComplete(&pend[i], MAC_STA_BAD_STATE, FALSE);
		}
	}
}

void nwk_pendSecondTick(void)
{
	uint8_t i;

	for (i = 0; i < PEND_NUM; i++) {
		pend_t *p = &pend[i];

		if (p->buf != NULL && ++p->age >= PEND_LIFE_S) {
			pendComplete(p, NWK_STATUS_ROUTE_DISCOVERY_FAILED, TRUE);
		}
	}
}

#endif /* ZB_ROUTER_ROLE */
