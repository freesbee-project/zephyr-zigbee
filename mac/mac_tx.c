/* SPDX-License-Identifier: Apache-2.0 */
/* Transmit queue, CSMA-CA, acknowledgement wait and completion (mac.md 2.2,
 * 5, 7.2, 13; common.md 2).
 *
 * One frame is in progress at a time. Its state is g_txState (mac_txState_t);
 * the interrupts change it with interrupts masked, main context reads it after
 * the event that moves it has been seen. The queue entries are the SDK's
 * g_txQueue; their fields are used as follows:
 *   buf        frame (header and payload, no check sequence)
 *   psduLen    frame length
 *   seqNum     sequence number (frame[2])
 *   fAck       acknowledgement requested
 *   cnfStatus  mac_txKind_e of the frame
 *   txData     owning buffer (zb_buf_t *)
 *   pendingList indirect transaction (mac_trans_t *), NULL for a direct frame */
#include "mac_int.h"
#include "drv_hw.h"
#include "drv_timer.h"
#include "ev.h"
#include "zb_buffer.h"

/* Times in microseconds. The back-off unit is 20 symbols (mac.md 1). */
#define MAC_TX_UNIT_BACKOFF_US 320
#define MAC_TX_ZERO_BACKOFF_US 200
/* No transmit interrupt (mac.md 5.3). A build whose radio is slower, such as one
 * behind a socket, may raise it. */
#ifndef MAC_TX_IRQ_GUARD_US
#define MAC_TX_IRQ_GUARD_US 10000
#endif
#define MAC_TX_ACK_WAIT_US   2000 /* after the transmit interrupt (mac.md 5.3) */
/* After an aborted frame, the next one waits this long: the radio may still
 * raise the transmit interrupt of the aborted frame, which lasts at most
 * 296 symbols (4.7 ms) from its start. */
#define MAC_TX_LATE_GUARD_US 6000

/* Why an attempt failed. */
enum {
	MAC_TXF_NONE,
	MAC_TXF_CCA,
	MAC_TXF_NOACK
};

/* One object, so that one base address serves every member. Words first. */
static struct {
	/* Shared with the interrupts. */
	volatile uint32_t txStart; /* transmit started */
	volatile uint32_t txDone;  /* transmit interrupt, for the acknowledgement */
	volatile uint32_t rnd;
	uint32_t abortTick; /* main context */
	volatile uint8_t state;
	volatile uint8_t fail;
	volatile uint8_t status; /* result for DONE */
	volatile int8_t rssi;   /* result for DONE */
	volatile uint8_t seq;    /* of the frame in progress */
	volatile uint8_t ackReq;
	volatile uint8_t nb; /* channel assessments made in this attempt */
	volatile uint8_t be; /* current back-off exponent */
	/* Main context only. */
	uint8_t retry;  /* failed attempts of the frame so far */
	uint8_t assess; /* channel assessments per attempt */
	volatile uint8_t txHead;
	volatile uint8_t txTail;
	bool abortGuard;
} _attribute_aligned_(4) s_tx;

static void mac_txAttemptStart(void);

/* The entry of a free-running queue index. */
static mac_genFrame_t *txEntry(uint8_t i)
{
	return &g_txQueue[i & (MAC_TX_QUEUE_SIZE - 1)];
}

/* Pseudo-random numbers in interrupt context: drv_u32Rand is not RAM code. */
static _attribute_ram_code_ uint32_t mac_rnd(void)
{
	s_tx.rnd ^= clock_time();
	s_tx.rnd = s_tx.rnd * 1103515245u + 12345u;
	return s_tx.rnd >> 8;
}

/* A random number of back-off periods, as a delay in microseconds. */
static _attribute_ram_code_ int mac_backoffUs(void)
{
	uint32_t slots = mac_rnd() & ((1u << s_tx.be) - 1u);

	return slots ? (int)(slots * MAC_TX_UNIT_BACKOFF_US) : MAC_TX_ZERO_BACKOFF_US;
}

/* One channel assessment. Returns the delay in microseconds before the next
 * one, or -1 when the attempt is over: the frame is on the air (state UNDERWAY)
 * or the attempt failed (state RETRY, fail MAC_TXF_CCA). Runs in the timer
 * interrupt and from main context. */
static _attribute_ram_code_ int mac_csmaStep(void)
{
	uint32_t r;
	int d;

	if (rf_performCCA() == PHY_CCA_IDLE) {
		r = drv_disable_irq();
		s_tx.txStart = clock_time();
		s_tx.state = MAC_TX_UNDERWAY;
		rf_busyFlag |= TX_BUSY;
		drv_restore_irq(r);
		rf802154_tx();
		return -1;
	}

	s_tx.nb++;
	if (s_tx.nb >= s_tx.assess) {
		r = drv_disable_irq();
		s_tx.fail = MAC_TXF_CCA;
		s_tx.state = MAC_TX_RETRY;
		drv_restore_irq(r);
		return -1;
	}

	d = mac_backoffUs();
	if (s_tx.be < g_zbMacPib.maxBe) {
		s_tx.be++;
	}
	return d;
}

/* Timer callback. The return value is the next delay; the driver re-arms the
 * timer with it, and a negative value stops it. */
static _attribute_ram_code_ int mac_csmaTimerCb(void *p)
{
	(void)p;
	return mac_csmaStep();
}

/* Main context: start the timer for the delay returned by mac_csmaStep. */
static void mac_csmaArm(int d)
{
	uint32_t r;

	if (d < 0) {
		return;
	}
	if (drv_hwTmr_set(TIMER_IDX_3, (uint32_t)d, mac_csmaTimerCb, NULL) != HW_TIMER_SUCC) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_MAC_TX_TIMER);
		r = drv_disable_irq();
		s_tx.fail = MAC_TXF_CCA;
		s_tx.state = MAC_TX_RETRY;
		drv_restore_irq(r);
	}
}

/* Main context: a new attempt of the frame at the head of the queue, with a
 * fresh count of assessments and the minimum exponent. */
static void mac_txAttemptStart(void)
{
	uint32_t r = drv_disable_irq();

	s_tx.nb = 0;
	s_tx.be = g_zbMacPib.minBe;
	s_tx.fail = MAC_TXF_NONE;
	s_tx.state = MAC_TX_CSMA;
	drv_restore_irq(r);

	/* Channel assessment needs the receiver; mac_rxStateUpdate switches it
	 * off again when the frame is complete. */
	rf_setTrxState(RF_STATE_RX);
	if (s_tx.retry == 0) {
		mac_csmaArm(mac_csmaStep());
		return;
	}
	/* A retransmission starts after a random backoff: two hidden nodes whose
	 * frames collided would otherwise collide again (802.15.4 7.5.6.4.3). */
	mac_csmaArm(mac_backoffUs());
}

/* Main context: hand the MAC's frame at the head of the queue to the
 * application as complete. The entry is removed first, so that the handler
 * may queue frames. */
static void mac_txComplete(uint8_t status, int8_t rssi)
{
	mac_genFrame_t *e = txEntry(s_tx.txHead);
	mac_txFrame_t f;
	uint32_t r;

	f.frame = e->buf;
	f.len = e->psduLen;
	f.kind = e->cnfStatus;
	f.buf = (zb_buf_t *)e->txData;
	f.trans = (mac_trans_t *)e->pendingList;

	r = drv_disable_irq();
	s_tx.txHead++;
	s_tx.state = MAC_TX_IDLE;
	drv_restore_irq(r);

	mac_txDone(&f, status, rssi);
	/* After the handler: it may have opened a receive window or started a scan. */
	mac_rxStateUpdate();

	/* A frame built in the reserved buffer releases it once the handler has
	 * returned; a handler may already have released it (idempotent). */
	if (f.frame == g_zbMacCtx.txRawDataBuf) {
		mac_cmdFrameRelease();
	}
}

/* Main context: an attempt has failed. Retry while the frame's budget lasts,
 * otherwise complete it with the failure. */
static void mac_txAttemptFailed(void)
{
	uint8_t fail = s_tx.fail;

	if (s_tx.retry < g_zbMacPib.frameRetryNum) {
		s_tx.retry++;
		if (fail == MAC_TXF_NOACK) {
			ZBI_DIAG(macTxUcastRetry);
		}
		mac_txAttemptStart();
		return;
	}

	if (fail == MAC_TXF_NOACK) {
		ZBI_DIAG(macTxUcastFail);
		fail = MAC_STA_NO_ACK;
	} else {
		ZBI_DIAG(macTxCcaFail);
		fail = MAC_STA_CHANNEL_ACCESS_FAILURE;
	}
	mac_txComplete(fail, -110);
}

/* ---- functions of the SDK interface -------------------------------------- */

void mac_txInit(void)
{
	uint32_t r = drv_disable_irq();

	s_tx.state = MAC_TX_IDLE;
	s_tx.txHead = 0;
	s_tx.txTail = 0;
	s_tx.abortGuard = FALSE;
	rf_busyFlag = 0;
	drv_restore_irq(r);

	drv_hwTmr_cancel(TIMER_IDX_3);
	s_tx.rnd = drv_u32Rand() | 1u;
}

/* mac.md 2.2: transmitter idle, queue empty, radio initialised. */
void mac_trxInit(void)
{
	mac_txInit();
	rf_init();
}

bool mac_txBusy(void)
{
	return s_tx.state != MAC_TX_IDLE || s_tx.txHead != s_tx.txTail;
}

bool mac_txInFlight(void)
{
	return s_tx.state != MAC_TX_IDLE;
}

uint8_t mac_getTrxState(void)
{
	return (uint8_t)s_tx.state;
}

uint8_t zb_MacStateBusy(void)
{
	return mac_txBusy() || g_zbMacCtx.indirectData || mac_mlmeScanning() || mac_mlmeAssocRxOn();
}

/* Receiver on or off. Nothing changes while a frame is in progress: its
 * completion decides again. */
void mac_rxStateUpdate(void)
{
	bool on = g_zbMacPib.rxOnWhenIdle || g_zbMacCtx.indirectData || mac_mlmeScanning() ||
		  mac_mlmeAssocRxOn();
	uint32_t r = drv_disable_irq();

	if (s_tx.state == MAC_TX_IDLE) {
		rf_setTrxState(on ? RF_STATE_RX : RF_STATE_OFF);
	}
	drv_restore_irq(r);
}

/* A scan owns the channel (802.15.4 7.5.2.1): only the frames of the MAC's own
 * buffer go out, the request of the scan among them; the rest waits. Moves the
 * first such frame to the head. FALSE: there is none. */
static bool mac_txPickOwn(void)
{
	uint32_t r = drv_disable_irq();
	bool found = FALSE;
	uint8_t i;

	for (i = s_tx.txHead; i != s_tx.txTail; i++) {
		if (txEntry(i)->buf == g_zbMacCtx.txRawDataBuf) {
			mac_genFrame_t own = *txEntry(i);

			for (; i != s_tx.txHead; i--) {
				*txEntry(i) = *txEntry((uint8_t)(i - 1));
			}
			*txEntry(i) = own;
			found = TRUE;
			break;
		}
	}
	drv_restore_irq(r);
	return found;
}

/* Starts the frame at the head of the queue, unless one is in progress, the
 * queue is empty, a post-poll window is open or a late transmit interrupt may
 * still come. arg is ignored. */
void mac_trigger_tx(void *arg)
{
	mac_genFrame_t *e;

	(void)arg;
	if (s_tx.state != MAC_TX_IDLE || s_tx.txHead == s_tx.txTail || g_zbMacCtx.indirectData) {
		return;
	}
	if (s_tx.abortGuard) {
		if (!clock_time_exceed(s_tx.abortTick, MAC_TX_LATE_GUARD_US)) {
			return;
		}
		s_tx.abortGuard = FALSE;
	}
	if (mac_mlmeScanning() && !mac_txPickOwn()) {
		return;
	}

	e = txEntry(s_tx.txHead);
	s_tx.ackReq = e->fAck;
	s_tx.seq = e->seqNum;
	s_tx.retry = 0;
	s_tx.assess = g_zbMacPib.maxCsmaBackoffs ? g_zbMacPib.maxCsmaBackoffs : 1;
	rf802154_tx_ready(e->buf, e->psduLen);
	mac_txAttemptStart();
}

/* Main context, once per pass of the task procedure: due timeouts, completion
 * of a frame whose result is known, and the start of the next frame. */
void mac_txPoll(void)
{
	uint32_t r = drv_disable_irq();

	if (s_tx.state == MAC_TX_UNDERWAY && clock_time_exceed(s_tx.txStart, MAC_TX_IRQ_GUARD_US)) {
		s_tx.state = MAC_TX_TIME_OUT;
		rf_busyFlag &= ~TX_BUSY;
	} else if (s_tx.state == MAC_TX_WAIT_ACK &&
		   clock_time_exceed(s_tx.txDone, MAC_TX_ACK_WAIT_US)) {
		s_tx.fail = MAC_TXF_NOACK;
		s_tx.state = MAC_TX_RETRY;
	}
	drv_restore_irq(r);

	switch (s_tx.state) {
	case MAC_TX_TIME_OUT:
		ZBI_DIAG(macTxIrqTimeoutCnt);
		rf_setTrxState(RF_STATE_RX);
		s_tx.abortTick = clock_time();
		s_tx.abortGuard = TRUE;
		mac_txComplete(MAC_TX_ABORTED, -110);
		break;
	case MAC_TX_DONE:
		mac_txComplete(s_tx.status, s_tx.rssi);
		break;
	case MAC_TX_RETRY:
		mac_txAttemptFailed();
		break;
	default:
		break;
	}

	if (s_tx.state == MAC_TX_IDLE) {
		mac_trigger_tx(NULL);
	}
}

/* Queue a frame. Transmission starts in a later pass of mac_txPoll. */
uint8_t mac_txEnqueue(const mac_txFrame_t *f)
{
	mac_genFrame_t *e;
	uint8_t st = MAC_SUCCESS;
	uint32_t r;

	if (f->len > MAC_MAX_FRAME) {
		return MAC_STA_FRAME_TOO_LONG;
	}
	if (f->len < MAC_MIN_HDR_LEN) {
		return MAC_STA_INVALID_PARAMETER;
	}

	r = drv_disable_irq();
	/* One entry stays free for the MAC's own buffer, so that a scan can send
	 * its request while other frames wait for it to end. */
	if ((uint8_t)(s_tx.txTail - s_tx.txHead) >=
	    (f->frame == g_zbMacCtx.txRawDataBuf ? MAC_TX_QUEUE_SIZE : MAC_TX_QUEUE_SIZE - 1)) {
		st = MAC_STA_NO_RESOURCES;
	} else {
		e = txEntry(s_tx.txTail);
		e->buf = f->frame;
		e->psduLen = f->len;
		e->seqNum = f->frame[2];
		e->fAck = (f->frame[0] & (MAC_FCF_ACKREQ & 0xff)) ? 1 : 0;
		e->fFramePending = 0;
		e->cnfStatus = f->kind;
		e->txData = (uint8_t *)f->buf;
		e->pendingList = f->trans;
		s_tx.txTail++;
	}
	drv_restore_irq(r);

	return st;
}

/* Interrupt context: the acknowledgement of the frame in progress. Ignored
 * after its deadline, which the timeout in mac_txPoll decides. */
_attribute_ram_code_ void mac_txAckReceived(uint8_t seq, bool pending, int8_t rssi)
{
	uint32_t r = drv_disable_irq();

	if (mac_txAckAwaited() && seq == s_tx.seq) {
		s_tx.status = pending ? MAC_STA_FRAME_PENDING : MAC_SUCCESS;
		s_tx.rssi = rssi;
		s_tx.state = MAC_TX_DONE;
	}
	drv_restore_irq(r);
}

/* Interrupt context: the filter delivers an acknowledgement only while this is
 * true. */
_attribute_ram_code_ bool mac_txAckAwaited(void)
{
	return s_tx.state == MAC_TX_WAIT_ACK && !clock_time_exceed(s_tx.txDone, MAC_TX_ACK_WAIT_US);
}

/* Interrupt context: the frame has left the antenna. A transmit interrupt that
 * comes after the guard time, or when no frame is under transmission, is left
 * to the timeout or ignored. */
_attribute_ram_code_ void zb_macDataSendHandler(void)
{
	uint32_t r = drv_disable_irq();

	if (s_tx.state == MAC_TX_UNDERWAY &&
	    !clock_time_exceed(s_tx.txStart, MAC_TX_IRQ_GUARD_US)) {
		s_tx.txDone = clock_time();
		if (s_tx.ackReq) {
			s_tx.state = MAC_TX_WAIT_ACK;
		} else {
			s_tx.status = MAC_SUCCESS;
			s_tx.rssi = -110;
			s_tx.state = MAC_TX_DONE;
		}
	}
	drv_restore_irq(r);
}

/* ---- command frames in the reserved buffer ------------------------------- */

uint8_t *mac_cmdFrameGet(void)
{
	zb_buf_t *b = (zb_buf_t *)g_zbMacCtx.txRawDataBuf;
	uint8_t *frame = NULL;
	uint32_t r = drv_disable_irq();

	if (b && !b->hdr.active) {
		b->hdr.active = 1;
		frame = b->buf;
	}
	drv_restore_irq(r);
	return frame;
}

void mac_cmdFrameRelease(void)
{
	zb_buf_t *b = (zb_buf_t *)g_zbMacCtx.txRawDataBuf;
	uint32_t r = drv_disable_irq();

	if (b) {
		b->hdr.active = 0;
	}
	drv_restore_irq(r);
}

uint8_t mac_cmdSend(uint16_t fcf, uint16_t dstPan, uint16_t srcPan, const addr_t *dst, const uint8_t *payload, uint8_t len,
	       uint8_t kind, zb_buf_t *buf)
{
	uint8_t *frame = mac_cmdFrameGet();
	mac_txFrame_t f;
	uint8_t hl;
	uint8_t st;

	if (!frame) {
		return MAC_STA_TX_ACTIVE;
	}

	hl = mac_hdrWrite(frame, fcf,
			  (kind == MAC_TXK_BEACON) ? g_zbMacPib.beaconSeqNum : g_zbMacPib.seqNum,
			  dstPan, srcPan, dst);
	if ((uint16_t)hl + len > MAC_MAX_FRAME) {
		mac_cmdFrameRelease();
		return MAC_STA_FRAME_TOO_LONG;
	}
	memcpy(frame + hl, payload, len);

	f.frame = frame;
	f.len = hl + len;
	f.kind = kind;
	f.buf = buf;
	f.trans = NULL;
	st = mac_txEnqueue(&f);
	if (st != MAC_SUCCESS) {
		mac_cmdFrameRelease();
		return st;
	}

	if (kind == MAC_TXK_BEACON) {
		g_zbMacPib.beaconSeqNum++;
	} else {
		g_zbMacPib.seqNum++;
	}
	return MAC_SUCCESS;
}
