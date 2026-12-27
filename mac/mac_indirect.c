/* SPDX-License-Identifier: Apache-2.0 */
/* Indirect transactions of a parent (mac.md 8): the queue, answering data
 * requests, expiry. Router and coordinator only; the end device discards data
 * requests. Frames are copies in ev_buf memory; the confirm travels in the
 * buffer of the primitive that created the transaction. */
#include "zbi.h"
#include "zbi_tick.h"
#include "mac_int.h"
#include "ev.h"
#include "ev_buffer.h"
#include "drv_hw.h"

#if ZB_ROUTER_ROLE

#define TRANS_RSSI_NONE     (-110) /* mac.md 5.3: no acknowledgement */
#define FCF_LOW_PENDING     0x10   /* frame pending bit, low octet of FCF */
#define PERSISTENCE_UNIT_US 15360u /* one unit back-off period in mac.md 8.2 */

/* A transaction lives in its own ev_buf block together with the frame copy. */
enum {
	TRANS_WAITING,   /* for the next poll */
	TRANS_ANNOUNCED, /* a poll was seen in the interrupt; not sent yet */
	TRANS_SENDING    /* in the transmit queue */
};

struct mac_trans_s {
	mac_trans_t *next;
	mac_txFrame_t f; /* the copy of the frame lies directly behind */
	uint16_t remaining;   /* whole seconds until expiry */
	uint8_t addrMode;
	uint8_t state;   /* TRANS_* */
	uint8_t expired; /* lifetime over; decided when the frame is idle */
	uint8_t addr[sizeof(addrExt_t)];
} _attribute_aligned_(4);

/* Oldest first. Written in main context, read in the radio interrupt; main
 * context changes it only with interrupts masked. */
static mac_trans_t *transHead;

#define TRANS_ADDR_LEN(mode) ((uint8_t)((mode) == ZB_ADDR_64BIT_DEV ? sizeof(addrExt_t) : 2))

/* TRUE when t is for exactly this address. */
static _attribute_ram_code_ bool transIs(const mac_trans_t *t, uint8_t mode, const uint8_t *addr)
{
	uint8_t i;

	if (t->addrMode != mode) {
		return 0;
	}
	for (i = TRANS_ADDR_LEN(mode); i-- != 0;) {
		if (t->addr[i] != addr[i]) {
			return 0;
		}
	}
	return 1;
}

/* Removes t from the list. The caller masks interrupts. */
static void transUnlink(mac_trans_t *t)
{
	mac_trans_t **pp = &transHead;

	while (*pp && *pp != t) {
		pp = &(*pp)->next;
	}
	if (*pp) {
		*pp = t->next;
	}
}

/* Lifetime in whole seconds (mac.md 8.2). */
static uint16_t transLifeSeconds(void)
{
	uint32_t s = (uint32_t)g_zbMacPib.transactionPersistenceTime * PERSISTENCE_UNIT_US / 1000000ul;

	return (uint16_t)(s + ZB_MAC_EXT_EXPEIRY_CNT);
}

/* Interrupt context, from the receive path (mac.md 8.3). */
_attribute_ram_code_ uint8_t zb_MacPendingDataCheck(uint8_t addrMode, uint8_t *address, uint8_t send)
{
	mac_trans_t *t;
	mac_trans_t *oldest = NULL;
	bool any = 0;
	bool busy = 0;
	uint32_t r;

	if (address == NULL ||
	    (addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST && addrMode != ZB_ADDR_64BIT_DEV)) {
		return MAC_STA_OUT_OF_CAP;
	}

	r = drv_disable_irq();
	for (t = transHead; t; t = t->next) {
		if (!transIs(t, addrMode, address)) {
			continue;
		}
		any = 1;
		if (t->state == TRANS_SENDING) {
			busy = 1;
		} else if (t->state == TRANS_WAITING && oldest == NULL) {
			oldest = t;
		}
	}
	if (!busy && any && send && oldest) {
		oldest->state = TRANS_ANNOUNCED;
	}
	drv_restore_irq(r);

	return (any && !busy) ? MAC_SUCCESS : MAC_STA_OUT_OF_CAP;
}

/* Takes a copy of the frame; the frame stays with the caller. Nothing is
 * queued on failure and no confirm follows; the caller confirms. */
uint8_t mac_indirectAdd(const mac_txFrame_t *f, uint8_t addrMode, const uint8_t *addr)
{
	mac_trans_t *t;
	mac_trans_t **tail;
	uint16_t count = 0;
	uint32_t r;

	if (addr == NULL ||
	    (addrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST && addrMode != ZB_ADDR_64BIT_DEV) ||
	    f->len > MAC_MAX_FRAME) {
		return MAC_STA_INVALID_PARAMETER;
	}

	/* Only main context changes the links: no mask is needed to walk them. */
	for (tail = &transHead; *tail; tail = &(*tail)->next) {
		count++;
	}
	if (count >= ZB_MAC_PENDING_TRANS_QUEUE_SIZE) {
		return MAC_STA_TRANSACTION_OVERFLOW;
	}

	t = (mac_trans_t *)ev_buf_allocate((uint16_t)(sizeof(mac_trans_t) + f->len));
	if (t == NULL) {
		return MAC_STA_TRANSACTION_OVERFLOW;
	}
	t->f = *f;
	t->f.frame = (uint8_t *)(t + 1);
	t->f.trans = t;
	memcpy(t->f.frame, f->frame, f->len);
	t->addrMode = addrMode;
	memset(t->addr, 0, sizeof t->addr);
	memcpy(t->addr, addr, TRANS_ADDR_LEN(addrMode));
	t->state = TRANS_WAITING;
	t->expired = 0;
	t->remaining = transLifeSeconds();
	t->next = NULL;

	r = drv_disable_irq();
	*tail = t;
	drv_restore_irq(r);
	return MAC_SUCCESS;
}

/* Completion of a frame sent from a transaction. TRUE when it must now be
 * confirmed: delivered, or failed after its lifetime ended. The copy is freed
 * then, so f->frame is no longer valid after a TRUE result. */
bool mac_indirectTxDone(const mac_txFrame_t *f, uint8_t status)
{
	mac_trans_t *t = f->trans;
	bool done;
	uint32_t r;

	if (t == NULL) {
		return 0;
	}

	r = drv_disable_irq();
	done = status == MAC_SUCCESS || status == MAC_STA_FRAME_PENDING || t->expired;
	if (done) {
		transUnlink(t);
	} else {
		t->state = TRANS_WAITING;
	}
	drv_restore_irq(r);

	if (done) {
		ev_buf_free((uint8_t *)t);
	}
	return done;
}

/* Confirms a transaction that ended without being sent. The frame is still
 * the copy; for data it is the request buffer. */
static void transConfirm(mac_trans_t *t, uint8_t status)
{
	if (t->f.kind == MAC_TXK_DATA) {
		mac_dataConfirm(t->f.buf, status, TRANS_RSSI_NONE);
		return;
	}
	mac_mlmeTxDone(&t->f, status);
}

/* The first transaction that has expired and is not being sent, unlinked. */
static mac_trans_t *takeExpired(void)
{
	mac_trans_t *t;
	uint32_t r = drv_disable_irq();

	for (t = transHead; t; t = t->next) {
		if (t->expired && t->state != TRANS_SENDING) {
			break;
		}
	}
	if (t) {
		transUnlink(t);
	}
	drv_restore_irq(r);
	return t;
}

/* One-second clock, main context (mac.md 8.2). A transaction expires on the
 * first tick after its lifetime; one being sent is marked and decided later. */
void mac_secondTick(void)
{
	mac_trans_t *t;
	uint32_t r = drv_disable_irq();

	for (t = transHead; t; t = t->next) {
		if (t->remaining == 0) {
			t->expired = 1;
		} else {
			t->remaining--;
		}
	}
	drv_restore_irq(r);

	while ((t = takeExpired()) != NULL) {
		transConfirm(t, MAC_STA_TRANSACTION_EXPIRED);
		ev_buf_free((uint8_t *)t);
	}
}

/* Sends the oldest announced transaction for a child that polled (mac.md
 * 8.2). Nothing is sent while a frame for the same child is in the queue. */
static void sendAnnounced(uint8_t mode, const uint8_t *addr)
{
	mac_trans_t *t = NULL;
	mac_trans_t *x;
	uint16_t count = 0;
	bool busy = 0;
	uint32_t r = drv_disable_irq();

	for (x = transHead; x; x = x->next) {
		if (!transIs(x, mode, addr)) {
			continue;
		}
		count++;
		if (x->state == TRANS_SENDING) {
			busy = 1;
		} else if (x->state == TRANS_ANNOUNCED && t == NULL) {
			t = x;
		}
	}
	if (busy || t == NULL) {
		drv_restore_irq(r);
		return;
	}
	t->state = TRANS_SENDING;
	drv_restore_irq(r);

	/* The pending bit says the child has more data (mac.md 8.2). The copy
	 * keeps its sequence number. */
	if (count > 1) {
		t->f.frame[0] |= FCF_LOW_PENDING;
	} else {
		t->f.frame[0] &= (uint8_t)~FCF_LOW_PENDING;
	}

	if (mac_txEnqueue(&t->f) != MAC_SUCCESS) {
		t->state = TRANS_WAITING; /* one byte: no mask needed */
	}
}

/* Data request command, main context (mac.md 8.2, 8.4). A request from a child
 * without source address is discarded. */
void mac_rxDataReq(mac_rxFrame_t *rx)
{
	mac_mlme_poll_ind_t ind;
	zb_addr_t child = rx->hdr.src;
	uint8_t mode = rx->hdr.srcMode;

	if (mode != ZB_ADDR_16BIT_DEV_OR_BROADCAST && mode != ZB_ADDR_64BIT_DEV) {
		zb_buf_free(rx->buf);
		return;
	}

	sendAnnounced(mode, (const uint8_t *)&child);

	ind.addrMode = mode;
	ind.devAddr = child;
	memcpy(rx->buf->buf, &ind, sizeof ind);
	/* Overflow leaves the buffer with us; the indication is dropped. */
	if (zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MLME_POLL_IND, rx->buf) != ZB_RET_OK) {
		zb_buf_free(rx->buf);
	}
}

void mac_indirectInit(void)
{
	transHead = NULL;
}

#else /* end device */

void mac_rxDataReq(mac_rxFrame_t *rx)
{
	zb_buf_free(rx->buf);
}

#endif /* ZB_ROUTER_ROLE */
