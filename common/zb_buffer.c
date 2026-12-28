/* SPDX-License-Identifier: Apache-2.0 */
/* Packet buffer pool: allocation, release, receive area (common.md 3). */
#include "zbi.h"
#include "drv_hw.h"
#include "ev.h"
#include "ev_buffer.h"

/* Start of the pool. The array is declared with the compile-time count, so
 * only the address of its first element is used. */
static uint8_t *poolStart(void)
{
	return (uint8_t *)&g_mPool.pool[0];
}

static zb_buf_t *poolAt(uint8_t i)
{
	return (zb_buf_t *)(poolStart() + (uint32_t)i * sizeof(zb_buf_t));
}

/* Inside the pool, counted with the run-time size. NULL is outside. */
static _attribute_ram_code_ bool inPool(const void *p)
{
	const uint8_t *q = (const uint8_t *)p;

	/* NULL is below the pool too. */
	return q >= poolStart() && q < poolStart() + (uint32_t)ZB_BUF_POOL_SIZE * sizeof(zb_buf_t);
}

/* Initialisation, cold start only. */
void zb_BufferInit(void)
{
	uint8_t i;

	memset(poolStart(), 0, (uint32_t)ZB_BUF_POOL_SIZE * sizeof(zb_buf_t));
	g_mPool.usedNum = 0;

	/* Build the free list in pool order, last buffer first. */
	g_mPool.head = NULL;
	for (i = ZB_BUF_POOL_SIZE; i > 0; i--) {
		zb_buf_t *p = poolAt(i - 1);

		p->next = g_mPool.head;
		g_mPool.head = p;
	}
}

_attribute_ram_code_ zb_buf_t *zb_buf_allocate(void)
{
	zb_buf_t *p;
	uint8_t bad = 0;
	uint32_t r = drv_disable_irq();

	p = g_mPool.head;
	if (p == NULL) {
		g_sysDiags.packetBufferAllocateFailures++;
	} else if (!inPool(p) || p->hdr.used) {
		bad = 1;
		p = NULL;
	} else {
		g_mPool.head = p->next;
		g_mPool.usedNum++;
		p->allocCnt++;
	}
	drv_restore_irq(r);

	if (bad) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION);
	}
	if (p != NULL) {
		/* The data, the header and next. */
		memset(p, 0, __builtin_offsetof(zb_buf_t, allocCnt));
		p->hdr.used = 1;
	}
	return p;
}

_attribute_ram_code_ uint8_t *zb_getRxBuf(void)
{
	zb_buf_t *p = zb_buf_allocate();

	if (p == NULL) {
		return NULL;
	}
	return (uint8_t *)p + RX_ZBBUF_OFFSET;
}

_attribute_ram_code_ uint8_t zb_buf_free(zb_buf_t *buf)
{
	uint8_t exc = 0;
	uint32_t r;

	/* A wrong pointer is reported and ignored. An interior pointer counts as wrong. */
	if (!inPool(buf) || (uint32_t)((uint8_t *)buf - poolStart()) % sizeof(zb_buf_t) != 0) {
		exc = SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION_FREE_OVERFLON;
		goto report;
	}

	/* The MAC's reserved command buffer is kept by the MAC. */
	if ((uint8_t *)buf == g_zbMacCtx.txRawDataBuf) {
		goto report; /* exc is 0 */
	}

	r = drv_disable_irq();
#ifdef CONFIG_ZIGBEE_BUF_DEBUG
	if (buf->hdr.used == 0) {
		zb_buf_debug_fail("second release of a packet", buf, __builtin_return_address(0));
	}
#endif
	if (buf->hdr.used == 0 || buf->hdr.macTxFifo) {
		exc = SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION_FREE_MULTI;
	} else if (g_mPool.usedNum == 0) {
		exc = SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION;
	} else {
		buf->hdr.used = 0;
		buf->hdr.handle = 0xff;
		buf->next = g_mPool.head;
		g_mPool.head = buf;
		g_mPool.usedNum--;
		buf->freeCnt++;
	}
	drv_restore_irq(r);

report:
	if (exc != 0) {
		ZB_EXCEPTION_POST(exc);
	}
	return BUFFER_SUCC;
}

_attribute_ram_code_ void zb_buf_clear(zb_buf_t *p)
{
	uint8_t used = p->hdr.used;

	memset(&p->hdr, 0, sizeof(p->hdr));
	p->hdr.used = used;
}

_attribute_ram_code_ bool is_zb_buf(void *p)
{
	return inPool(p);
}

void *zb_bufInitalloc(zb_buf_t *p, uint8_t size)
{
	/* Payload end at most 8 octets before the end of the data area, rounded
	 * down to a multiple of 4 from its start. */
	int room = (int)ZB_BUF_SIZE - 8 - (int)size;
	int off;

	if (room < 0) {
		room = 0;
	}
	off = room & ~3;
	return p->buf + off;
}

uint8_t *zb_phyRxBufTozbBuf(uint8_t *p)
{
	return p - RX_ZBBUF_OFFSET;
}

uint8_t *zb_BufToPhyRxBuf(uint8_t *p)
{
	return p + RX_ZBBUF_OFFSET;
}

uint8_t zb_buf_free_count(void)
{
	return (uint8_t)(ZB_BUF_POOL_SIZE - g_mPool.usedNum);
}
