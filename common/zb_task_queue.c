/* SPDX-License-Identifier: Apache-2.0 */
/* Task queues and the main-context procedure (common.md 4). */
#include "zbi.h"
#include "drv_hw.h"
#include "ev.h"
#include "ev_buffer.h"

/* The layer queues TL_Q_MAC2NWK .. TL_Q_NWK2HIGH. Index i is layerQueue[i - 1].
 * They hold the data pointers alone: their consumers, all in the library, take
 * no function from them. */
static struct {
	void *data[TL_ZBTASKQ_STACKUSE_SIZE];
	u8 wptr;
	u8 rptr;
} _attribute_aligned_(4) layerQueue[TL_Q_TYPE_MAX - 1];

/* Entries in a queue; the indices run modulo 256. */
static _attribute_ram_code_ u8 countOf(u8 wptr, u8 rptr)
{
	return (u8)(wptr - rptr);
}

/* TRUE when p points into a packet buffer that is not in use. */
static _attribute_ram_code_ bool staleBuffer(void *p)
{
	u8 *base = (u8 *)&g_mPool.pool[0];
	u32 off;
	zb_buf_t *b;

	if (!is_zb_buf(p)) {
		return FALSE;
	}
	off = (u32)((u8 *)p - base);
	b = (zb_buf_t *)((u8 *)p - off % sizeof(zb_buf_t));
	return b->hdr.used == 0;
}

void zb_sched_init(void)
{
	/* Only the indices: the entries are not read while the count is zero. */
	taskQ_user.wptr = 0;
	taskQ_user.rptr = 0;
	memset(layerQueue, 0, sizeof(layerQueue));
}

_attribute_ram_code_ u8 tl_zbTaskQPush(u8 idx, tl_zb_task_t *task)
{
	u8 ret = ZB_RET_OK;
	u8 stale = 0;
	u32 r;

	if (idx >= TL_Q_TYPE_MAX) {
		return ZB_RET_OVERFLOW;
	}

	r = drv_disable_irq();
	if (idx == TL_Q_EV_TASK) {
		u8 w = taskQ_user.wptr;

		if (countOf(w, taskQ_user.rptr) >= ZB_TASKQ_USERUSE_SIZE) {
			ret = ZB_RET_OVERFLOW;
		} else {
			taskQ_user.evt[w % ZB_TASKQ_USERUSE_SIZE] = *task;
			taskQ_user.wptr = w + 1;
			stale = staleBuffer(task->data);
		}
	} else {
		u8 w = layerQueue[idx - 1].wptr;

		if (countOf(w, layerQueue[idx - 1].rptr) >= TL_ZBTASKQ_STACKUSE_SIZE) {
			ret = ZB_RET_OVERFLOW;
		} else {
			layerQueue[idx - 1].data[w % TL_ZBTASKQ_STACKUSE_SIZE] = task->data;
			layerQueue[idx - 1].wptr = w + 1;
			stale = staleBuffer(task->data);
		}
	}
	drv_restore_irq(r);

	/* Queued all the same; the report only tells the caller it is wrong. */
	if (stale) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION);
	}
	return ret;
}

/* In flash: only the main loop takes from the queues (QUESTIONS.md). */
tl_zb_task_t *tl_zbTaskQPop(u8 idx, tl_zb_task_t *taskInfo)
{
	tl_zb_task_t *ret = NULL;
	u8 stale = 0;
	u32 r;

	taskInfo->tlCb = NULL;
	taskInfo->data = NULL;
	if (idx >= TL_Q_TYPE_MAX) {
		return NULL;
	}

	r = drv_disable_irq();
	if (idx == TL_Q_EV_TASK) {
		u8 rd = taskQ_user.rptr;

		if (countOf(taskQ_user.wptr, rd) != 0) {
			ret = &taskQ_user.evt[rd % ZB_TASKQ_USERUSE_SIZE];
			*taskInfo = *ret;
			taskQ_user.rptr = rd + 1;
		}
	} else {
		u8 rd = layerQueue[idx - 1].rptr;

		if (countOf(layerQueue[idx - 1].wptr, rd) != 0) {
			taskInfo->data = layerQueue[idx - 1].data[rd % TL_ZBTASKQ_STACKUSE_SIZE];
			layerQueue[idx - 1].rptr = rd + 1;
			ret = taskInfo;
		}
	}
	if (ret != NULL) {
		stale = staleBuffer(taskInfo->data);
	}
	drv_restore_irq(r);

	if (stale) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_EXCEPTION);
	}
	return ret;
}

_attribute_ram_code_ u8 tl_zbTaskPost(tl_zb_callback_t func, void *arg)
{
	tl_zb_task_t t;
	u8 code = SYS_EXCEPTTION_COMMON_TASK_POST;

	t.tlCb = func;
	t.data = arg;
	if (tl_zbTaskQPush(TL_Q_EV_TASK, &t) == ZB_RET_OK) {
		return ZB_RET_OK;
	}

	/* The argument is consumed on overflow. */
	if (is_zb_buf(arg)) {
		zb_buf_free((zb_buf_t *)arg);
		code = SYS_EXCEPTTION_ZB_TASK_POST;
	} else if (arg != NULL && is_ev_buf(arg)) {
		ev_buf_free((u8 *)arg);
		code = SYS_EXCEPTTION_EV_TASK_POST;
	}
	ZB_EXCEPTION_POST(code);
	return ZB_RET_OVERFLOW;
}

_attribute_ram_code_ u8 tl_zbPrimitivePost(u8 layerQ, u8 primitive, void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	tl_zb_task_t t;

	if (buf == NULL) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_OVERFLOWN);
		return ZB_RET_OVERFLOW;
	}
	if (layerQ == TL_Q_EV_TASK || layerQ >= TL_Q_TYPE_MAX) {
		return ZB_RET_OVERFLOW;
	}

	buf->hdr.id = primitive;
	t.tlCb = NULL;
	t.data = buf;
	if (tl_zbTaskQPush(layerQ, &t) == ZB_RET_OK) {
		return ZB_RET_OK;
	}

	/* Losing these two under load is normal: they are released. */
	if (layerQ == TL_Q_MAC2NWK &&
	    (primitive == MAC_MLME_BEACON_NOTIFY_IND || primitive == MAC_MCPS_DATA_IND)) {
		zb_buf_free(buf);
	} else {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_TASK_POST);
	}
	return ZB_RET_OVERFLOW;
}

_attribute_ram_code_ u8 tl_zbUserTaskQNum(void)
{
	return countOf(taskQ_user.wptr, taskQ_user.rptr);
}

u8 zb_isTaskDone(void)
{
	u8 i;

	if (taskQ_user.wptr != taskQ_user.rptr) {
		return 0;
	}
	for (i = 0; i < TL_Q_TYPE_MAX - 1; i++) {
		if (layerQueue[i].wptr != layerQueue[i].rptr) {
			return 0;
		}
	}
	return 1;
}

void tl_zbTaskProcedure(void)
{
	tl_zb_task_t t;

	tl_zbMacTaskProc();
	tl_zbNwkTaskProc();

	/* One user task per pass. An entry without a function is skipped. */
	if (tl_zbTaskQPop(TL_Q_EV_TASK, &t) != NULL && t.tlCb != NULL) {
		t.tlCb(t.data);
	}

	zdo_ssInfoUpdate();
}
