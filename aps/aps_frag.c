/* SPDX-License-Identifier: Apache-2.0 */
/* APS fragmentation, both directions (aps.md 8, 2.2.8.4.5): the one outgoing
 * transaction with its windows and acknowledgements, and the one reassembly.
 * Timers are module-owned ev timers, since the one-second tick is too coarse
 * for the interframe delay. Who defines what: see aps_int.h. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "ev.h"
#include "ev_buffer.h"
#include "ev_timer.h"
#include "nwk.h"
#include "zb_af.h"
#include "aps_int.h"

/* Block payload position in a packet buffer (as aps_tx.c). */
#define FRAG_PAY_OFS            104
#define FRAG_BLOCK_MAX          80
/* Header of a block: a unicast data frame with the extended header. */
#define FRAG_HDR_LEN            10
#define FRAG_MAX_BLOCKS         255
#define FRAG_WINDOW_MAX         8
#define FRAG_INTERFRAME_DEFAULT 100
/* Octets of an event buffer before the ASDU: the indication and a 16-bit length. */
#define FRAG_EV_HDR             (sizeof(aps_data_ind_t) + 2)
/* Largest ASDU of a transaction or reassembly: one event buffer, and at most
 * 504 octets (aps.md 8.2). */
#define FRAG_ASDU_MAX_SPEC      504
#define FRAG_ASDU_MAX                                                                              \
	((MAX_BUFFER_SIZE - FRAG_EV_HDR) > FRAG_ASDU_MAX_SPEC ? FRAG_ASDU_MAX_SPEC                 \
							      : (MAX_BUFFER_SIZE - FRAG_EV_HDR))

/* Internal result of blockSend: no packet buffer or handle, retry later. */
#define FRAG_NOBUF 0xfe

/* ---- sending ------------------------------------------------------------- */

/* In both records the fields are ordered so that each lies at its natural
 * offset also when structures are packed. */
typedef struct {
	u8 *data; /* copy of the ASDU, an event buffer */
	u16 len;
	u16 dstShort;
	u16 profile;
	bool used;
	bool secure;
	bool nwkSecure;
	bool waiting; /* for the acknowledgement */
	u8 blockSize;
	u8 total; /* blocks */
	u8 winSize;
	u8 winStart;  /* first block of the window in flight */
	u8 sendMask;  /* window positions still to send */
	u8 ackedMask; /* window positions acknowledged */
	u8 retries;
	u8 nwkStatus; /* of the last block NWK could not send, 0 if none */
	u8 radius;
	u8 handles[FRAG_WINDOW_MAX]; /* NWK handle of each window position */
	addrExt_t dstExt;
	apsdeDataConf_t cnf; /* sent when the transaction ends */
} _attribute_aligned_(4) fragTx_t;

static fragTx_t tx;
static ev_timer_event_t *txEvt; /* interframe delay or acknowledgement wait */

/* Blocks of the window at winStart. */
static u32 winLen(u32 winStart, u32 winSize, u32 total)
{
	u32 rest = total - winStart;

	return rest < winSize ? rest : winSize;
}

static u8 maskOf(u8 n)
{
	return (u8)((1u << n) - 1u);
}

/* Octet count of the positions of the window in flight is winLen; this is its
 * mask. */
static u8 txWindow(void);

static u8 apsWindow(void)
{
	u8 w = aps_ib.aps_max_window_size;

	if (w == 0) {
		w = 1;
	}
	return w > FRAG_WINDOW_MAX ? FRAG_WINDOW_MAX : w;
}

static u32 interframeMs(void)
{
	u8 d = aps_ib.aps_interframe_delay;

	return d == 0 ? FRAG_INTERFRAME_DEFAULT : d;
}

static u8 txWindow(void)
{
	return maskOf(winLen(tx.winStart, tx.winSize, tx.total));
}

/* The confirm is read from the record, which is free by then: nothing writes
 * it before aps_confirm has taken what it needs. */
static void txFinish(u8 status)
{
	zbi_timerStop(&txEvt);
	ev_buf_free(tx.data);
	tx.used = FALSE;
	aps_confirm(&tx.cnf, status);
}

/* Sends window position pos as one block (2.2.8.4.5). */
static u8 blockSend(u8 pos, bool ackReq)
{
	u8 idx = (u8)(tx.winStart + pos);
	u16 off = (u16)idx * tx.blockSize;
	u16 len = (u16)(tx.len - off);
	u8 aux = tx.secure ? SS_APS_AUX_LEN(SS_KEYID_DATA, FALSE) : 0;
	u8 handle, total;
	zb_buf_t *nb;
	u8 *apdu;

	if (len > tx.blockSize) {
		len = tx.blockSize;
	}
	handle = aps_handleAlloc();
	if (handle == 0xff) {
		return FRAG_NOBUF;
	}
	nb = zb_buf_allocate();
	if (nb == NULL) {
		return FRAG_NOBUF;
	}

	/* The header, field by field (aps.md 11.2). */
	apdu = nb->buf + FRAG_PAY_OFS - aux - FRAG_HDR_LEN;
	apdu[0] = APS_FC_DATA | (APS_DELIVERY_UNICAST << 2) | APS_FC_EXT |
		  (ackReq ? APS_FC_ACKREQ : 0) | (aux ? APS_FC_SECURITY : 0);
	apdu[1] = tx.cnf.dstEndpoint;
	zbi_put16(apdu + 2, tx.cnf.clusterId);
	zbi_put16(apdu + 4, tx.profile);
	apdu[6] = tx.cnf.srcEndpoint;
	apdu[7] = tx.cnf.apsCnt;
	apdu[8] = (idx == 0) ? 1 : 2;
	apdu[9] = (idx == 0) ? tx.total : idx;
	memcpy(nb->buf + FRAG_PAY_OFS, tx.data + off, (size_t)len);

	total = (u8)(FRAG_HDR_LEN + aux + len);
	if (aux != 0) {
		if (!ss_apsSecure(apdu, FRAG_HDR_LEN, (u8)len, tx.dstExt, SS_KEYID_DATA, FALSE)) {
			zb_buf_free(nb);
			return APS_STATUS_SECURITY_FAIL;
		}
		total += SS_MIC_LEN;
	}
	aps_nwkSend(nb, apdu, total, tx.dstShort, ZB_ADDR_16BIT_DEV_OR_BROADCAST, tx.radius,
		    tx.nwkSecure, TRUE, FALSE, handle);
	tx.handles[pos] = handle;
	return APS_STATUS_SUCCESS;
}

static int stepCb(void *arg);

/* Starts the sender's timer. Not called from its callback: a timer does not
 * re-arm itself there, the callback returns the next period. */
static void scheduleStep(void)
{
	tx.waiting = FALSE;
	if (!zbi_timerStart(&txEvt, stepCb, (u32)interframeMs())) {
		txFinish(APS_STATUS_INTERNAL_BUF_FULL);
	}
}

/* One block per interframe delay, then the acknowledgement wait; when that runs
 * out, what is missing is sent again. Returns the next period, -1 to stop. */
static int sendStep(void)
{
	u8 pos, st;
	bool last;

	if (!tx.used) {
		return -1;
	}
	if (tx.waiting) {
		if (tx.retries == 0) {
			txFinish(tx.nwkStatus != 0 ? tx.nwkStatus : APS_STATUS_NO_ACK);
			return -1;
		}
		tx.retries--;
		tx.waiting = FALSE;
		tx.sendMask = (u8)(txWindow() & ~tx.ackedMask);
		return (int)interframeMs();
	}
	if (tx.sendMask == 0) {
		tx.waiting = TRUE;
		return (int)(APS_ACK_EXPIRY * 1000u);
	}
	for (pos = 0; !(tx.sendMask & (1u << pos)); pos++) {
		/* the lowest set bit */
	}
	last = (tx.sendMask & (u8) ~(1u << pos)) == 0;

	st = blockSend(pos, last);
	if (st == FRAG_NOBUF) {
		return (int)interframeMs();
	}
	if (st != APS_STATUS_SUCCESS) {
		txFinish(st);
		return -1;
	}
	tx.sendMask = (u8)(tx.sendMask & ~(1u << pos));
	return (int)interframeMs();
}

static int stepRun(void)
{
	return sendStep();
}

static int stepCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&txEvt, stepRun());
}

bool aps_fragAck(u16 src, const aps_hdr_t *h)
{
	u8 mask, ack;

	/* A data acknowledgement with the extended header, of this transaction
	 * and its current window. */
	if (!tx.used || (h->fc & (3 | APS_FC_ACKFMT | APS_FC_EXT)) != (APS_FC_ACK | APS_FC_EXT) ||
	    (u8)(h->extFc - 1) > 1 || src != tx.dstShort || h->counter != tx.cnf.apsCnt ||
	    h->cluster != tx.cnf.clusterId || h->profile != tx.profile ||
	    h->dstEp != tx.cnf.srcEndpoint || h->srcEp != tx.cnf.dstEndpoint ||
	    h->block != tx.winStart) {
		return FALSE;
	}
	zbi_timerStop(&txEvt);
	tx.nwkStatus = 0;

	mask = txWindow();
	ack = h->ackBits & mask;
	if (ack == mask) {
		tx.winStart = (u8)(tx.winStart + winLen(tx.winStart, tx.winSize, tx.total));
		if (tx.winStart >= tx.total) {
			txFinish(APS_STATUS_SUCCESS);
			return TRUE;
		}
		mask = txWindow();
		ack = 0;
	}
	tx.ackedMask = ack;
	tx.sendMask = (u8)(mask & ~ack);
	tx.retries = APS_MAX_FRAME_RETRIES;
	scheduleStep();
	return TRUE;
}

bool aps_fragNwkConfirm(u8 handle, u8 status)
{
	u8 i, n;

	if (!tx.used) {
		return FALSE;
	}
	n = winLen(tx.winStart, tx.winSize, tx.total);
	for (i = 0; i < n; i++) {
		if (tx.handles[i] == handle) {
			/* A block that was not sent is a block without an
			 * acknowledgement: it is sent again after the wait
			 * (R22 2.2.8.4.5). */
			if (status != NWK_STATUS_SUCCESS && status != MAC_STA_FRAME_PENDING) {
				tx.nwkStatus = status;
			}
			return TRUE;
		}
	}
	return FALSE;
}

u8 *aps_evInd(aps_data_ind_t *ind, const u8 *asdu, u16 len)
{
	u8 *d = ev_buf_allocate((u16)(sizeof *ind + 2u + len));

	if (d == NULL) {
		return NULL;
	}
	ind->asduLength = len;
	ind->asdu = d + sizeof *ind + 2;
	memcpy(d, ind, sizeof *ind);
	zbi_put16(d + sizeof *ind, len);
	if (asdu != NULL) {
		memcpy(ind->asdu, asdu, len);
	}
	return d;
}

/* A request to the device itself: indicated whole, without blocks. */
static u8 selfDeliver(const aps_data_req_t *req, const u8 *asdu, u16 length)
{
	aps_data_ind_t ind;
	u8 *d;

	aps_selfInd(&ind, req, req->aps_addr.dst_endpoint, req->apsCnt, length);
	d = aps_evInd(&ind, asdu, length);
	if (d == NULL) {
		return 10;
	}
	aps_reqConfirm(req, APS_STATUS_SUCCESS);
	(void)tl_zbTaskPost(af_aps_data_fragment_entry, d); /* consumes d in any case */
	return 0;
}

/* The destination of the transaction being set up: its short address and,
 * when the request or the security needs it, its IEEE address. Returns the
 * status of a destination that cannot be used. */
static u8 txDestination(const aps_data_req_t *req, bool secure)
{
	u16 idx = 0;

	if (req->dst_addr_mode == APS_LONG_DSTADDR_WITHEP) {
		memcpy(tx.dstExt, req->aps_addr.dst_ext_addr, sizeof(addrExt_t));
		if (tl_zbShortAddrByExtAddr(&tx.dstShort, tx.dstExt, &idx) != 0 ||
		    !ZBI_IS_UNICAST(tx.dstShort)) {
			return APS_STATUS_NO_SHORT_ADDRESS;
		}
		return APS_STATUS_SUCCESS;
	}
	if (req->dst_addr_mode != APS_SHORT_DSTADDR_WITHEP) {
		return APS_STATUS_NOT_SUPPORTED;
	}
	tx.dstShort = req->aps_addr.dst_short_addr;
	if (!ZBI_IS_UNICAST(tx.dstShort)) {
		return APS_STATUS_NOT_SUPPORTED;
	}
	if (secure && tl_zbExtAddrByShortAddr(tx.dstShort, tx.dstExt, &idx) != 0) {
		return APS_STATUS_SECURITY_FAIL;
	}
	return APS_STATUS_SUCCESS;
}

u8 apsDataFragmentRequest(aps_data_req_t *dataReq, u8 *asdu, u16 length)
{
	u32 bs, total;
	bool secure;
	u8 st;

	if (tx.used) {
		return 4;
	}
	bs = aps_ib.aps_fragment_payload_size;
	if (bs == 0) {
		bs = APS_FRAGMEMT_PAYLOAD_SIZE;
	}
	if (bs > FRAG_BLOCK_MAX) {
		bs = FRAG_BLOCK_MAX;
	}
	if (length == 0 || asdu == NULL) {
		return 10;
	}
	total = (length + bs - 1) / bs;
	if (total > FRAG_MAX_BLOCKS || length > FRAG_ASDU_MAX) {
		return 10;
	}
	if (aps_dstIsSelf(dataReq->dst_addr_mode, &dataReq->aps_addr)) {
		return selfDeliver(dataReq, asdu, length);
	}
	/* The record is set up in place; it counts once `used` is set. */
	memset(&tx, 0, sizeof tx);
	tx.data = ev_buf_allocate(length);
	if (tx.data == NULL) {
		return 10;
	}
	memcpy(tx.data, asdu, length);

	secure = (dataReq->tx_options & APS_TX_OPT_SECURITY_ENABLED) != 0;
	st = txDestination(dataReq, secure);
	if (st != APS_STATUS_SUCCESS) {
		ev_buf_free(tx.data);
		aps_reqConfirm(dataReq, st);
		return 0;
	}

	aps_cnfFill(&tx.cnf, dataReq);
	tx.profile = dataReq->profile_id;
	tx.used = TRUE;
	tx.secure = secure;
	tx.nwkSecure = dataReq->enableNWKsecurity;
	tx.len = length;
	tx.blockSize = (u8)bs;
	tx.total = (u8)total;
	tx.winSize = apsWindow();
	tx.sendMask = txWindow();
	tx.retries = APS_MAX_FRAME_RETRIES;
	tx.radius = dataReq->radius;

	if (!zbi_timerStart(&txEvt, stepCb, 1)) {
		txFinish(APS_STATUS_INTERNAL_BUF_FULL);
	}
	return 0;
}

/* ---- receiving ------------------------------------------------------------- */

typedef struct {
	u8 *ev; /* event buffer: indication, length, ASDU */
	u16 src;
	u16 blockSize; /* octets of every block but the last */
	u16 totalLen;  /* ASDU length, known with the last block */
	bool active;   /* a reassembly, or a completed one still remembered */
	bool completed;
	u8 cnt;
	u8 total;
	u8 winStart; /* first block of the window being received */
	u8 winSize;
	bool winAcked; /* the window was acknowledged once */
	u8 got;        /* blocks of the window, bit 0: winStart */
} _attribute_aligned_(4) fragRx_t;

static fragRx_t rx;
static ev_timer_event_t *rxEvt;

static int rxTimeoutRun(void)
{
	if (rx.ev != NULL) {
		ev_buf_free(rx.ev);
	}
	memset(&rx, 0, sizeof rx);
	return -1;
}

static int rxTimeoutCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&rxEvt, rxTimeoutRun());
}

static bool rxArm(void)
{
	u32 ms = (u32)APS_MAX_FRAME_RETRIES * (u32)APS_ACK_EXPIRY * 1000u;

	return zbi_timerStart(&rxEvt, rxTimeoutCb, ms);
}

static void rxDeliver(void)
{
	u8 *d = rx.ev;
	aps_data_ind_t *hdr = (aps_data_ind_t *)d;

	zbi_put16(d + sizeof(aps_data_ind_t), rx.totalLen);
	hdr->asduLength = rx.totalLen;
	rx.ev = NULL;
	rx.completed = TRUE;
	tl_zbTaskPost(af_aps_data_fragment_entry, d);
	rxArm();
}

/* Acknowledges a block of the reassembly with a window bitfield. */
static void rxAck(const aps_data_ind_t *ind, const aps_hdr_t *h, bool secured, bool nwkSecured,
		  u8 block, u8 bits)
{
	aps_ackSend(ind, h, secured, nwkSecured, block, bits);
	rxArm();
}

/* Starts a reassembly with its first block. Only a reassembly that starts with
 * block 0 is supported: the block size is taken from it. FALSE: not started. */
static bool rxStart(const aps_data_ind_t *ind, const aps_hdr_t *h)
{
	u16 len = ind->asduLength;
	u32 size = (u32)h->block * len;
	aps_data_ind_t hdr;

	if (h->extFc != 1 || h->block == 0 || size > FRAG_ASDU_MAX) {
		return FALSE;
	}
	hdr = *ind;
	rx.ev = aps_evInd(&hdr, NULL, (u16)size);
	if (rx.ev == NULL) {
		return FALSE;
	}
	rx.active = TRUE;
	rx.completed = FALSE;
	rx.src = ind->src_short_addr;
	rx.cnt = h->counter;
	rx.total = h->block;
	rx.blockSize = len;
	rx.totalLen = 0;
	rx.winStart = 0;
	rx.winSize = apsWindow();
	rx.winAcked = FALSE;
	rx.got = 0;
	/* The sender may vanish before anything is acknowledged. Without the
	 * timer the reassembly would be held for ever: it is not started. The
	 * later restarts of a running timer cannot fail. */
	if (!rxArm()) {
		(void)rxTimeoutRun();
		return FALSE;
	}
	return TRUE;
}

void aps_fragReceive(zb_buf_t *buf, const aps_data_ind_t *ind, const aps_hdr_t *h, bool secured,
		     bool nwkSecured)
{
	bool first = h->extFc == 1;
	u16 len = ind->asduLength;
	bool other;
	u8 k, n;

	if (APS_FC_TYPE(h->fc) != APS_FC_DATA || APS_FC_DELIVERY(h->fc) != APS_DELIVERY_UNICAST ||
	    h->dstEp == 0xff || (u8)(h->extFc - 1) > 1 || len == 0) {
		goto drop;
	}
	/* A delivered transaction is only remembered: the first block of another
	 * one takes its place. */
	other = ind->src_short_addr != rx.src || h->counter != rx.cnt;
	if (rx.active && rx.completed && other && first && h->block != 0) {
		rx.active = FALSE;
	}
	if (rx.active ? other : !rxStart(ind, h)) {
		goto drop;
	}

	/* A completed reassembly has its window behind the last block, so every
	 * repetition is acknowledged as a block of a completed window. */
	k = first ? 0 : h->block;
	if ((first && !rx.completed && h->block != rx.total) || k >= rx.total) {
		goto drop;
	}
	if (k < rx.winStart) {
		/* Acknowledged again (aps.md 8.2). */
		rxAck(ind, h, secured, nwkSecured, (u8)((k / rx.winSize) * rx.winSize), 0xff);
		goto drop;
	}
	if (k >= rx.winStart + rx.winSize || (k != rx.total - 1 && len != rx.blockSize) ||
	    len > rx.blockSize) {
		goto drop;
	}
	if (!(rx.got & (1u << (k - rx.winStart)))) {
		memcpy(rx.ev + FRAG_EV_HDR + (u32)k * rx.blockSize, ind->asdu, len);
		rx.got |= (u8)(1u << (k - rx.winStart));
		if (k == rx.total - 1) {
			rx.totalLen = (u16)((u32)k * rx.blockSize + len);
		}
	}

	n = winLen(rx.winStart, rx.winSize, rx.total);
	if (k == rx.winStart + n - 1 || rx.winAcked) {
		/* 1 for received blocks and for positions beyond the window or
		 * the last block (aps.md 8.2). */
		u8 bits = (u8)(rx.got | ~maskOf(n));

		rxAck(ind, h, secured, nwkSecured, rx.winStart, bits);
		rx.winAcked = TRUE;
		if (bits == 0xff) {
			rx.winStart = (u8)(rx.winStart + n);
			rx.winAcked = FALSE;
			rx.got = 0;
			if (rx.winStart >= rx.total) {
				rxDeliver();
			}
		}
	}
drop:
	zb_buf_free(buf);
}

/* ---- initialisation ------------------------------------------------------- */

void aps_fragInit(void)
{
	zbi_timerStop(&txEvt);
	zbi_timerStop(&rxEvt);
	memset(&tx, 0, sizeof tx);
	memset(&rx, 0, sizeof rx);
}
