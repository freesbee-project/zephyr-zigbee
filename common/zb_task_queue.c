/* SPDX-License-Identifier: Apache-2.0 */
/* Task queues and the main-context procedure (common.md 4). */
#include "zbi.h"
#include "drv_hw.h"
#include "ev.h"
#include "ev_buffer.h"

/* The layer queues ZB_Q_MAC2NWK .. ZB_Q_NWK2HIGH. Index i is layerQueue[i - 1].
 * They hold the data pointers alone: their consumers, all in the library, take
 * no function from them. */
static struct {
	void *data[ZB_ZBTASKQ_STACKUSE_SIZE];
	uint8_t wptr;
	uint8_t rptr;
} _attribute_aligned_(4) layerQueue[ZB_Q_TYPE_MAX - 1];

/* Entries in a queue; the indices run modulo 256. */
static _attribute_ram_code_ uint8_t countOf(uint8_t wptr, uint8_t rptr)
{
	return (uint8_t)(wptr - rptr);
}

/* TRUE when p points into a packet buffer that is not in use. */
static _attribute_ram_code_ bool staleBuffer(void *p)
{
	uint8_t *base = (uint8_t *)&g_mPool.pool[0];
	uint32_t off;
	zb_buf_t *b;

	if (!is_zb_buf(p)) {
		return FALSE;
	}
	off = (uint32_t)((uint8_t *)p - base);
	b = (zb_buf_t *)((uint8_t *)p - off % sizeof(zb_buf_t));
	return b->hdr.used == 0;
}

void zb_sched_init(void)
{
	/* Only the indices: the entries are not read while the count is zero. */
	taskQ_user.wptr = 0;
	taskQ_user.rptr = 0;
	memset(layerQueue, 0, sizeof(layerQueue));
}

_attribute_ram_code_ uint8_t zb_TaskQPush(uint8_t idx, zb_task_t *task)
{
	uint8_t ret = ZB_RET_OK;
	uint8_t stale = 0;
	uint32_t r;

	if (idx >= ZB_Q_TYPE_MAX) {
		return ZB_RET_OVERFLOW;
	}

	r = drv_disable_irq();
	if (idx == ZB_Q_EV_TASK) {
		uint8_t w = taskQ_user.wptr;

		if (countOf(w, taskQ_user.rptr) >= ZB_TASKQ_USERUSE_SIZE) {
			ret = ZB_RET_OVERFLOW;
		} else {
			taskQ_user.evt[w % ZB_TASKQ_USERUSE_SIZE] = *task;
			taskQ_user.wptr = w + 1;
			stale = staleBuffer(task->data);
		}
	} else {
		uint8_t w = layerQueue[idx - 1].wptr;

		if (countOf(w, layerQueue[idx - 1].rptr) >= ZB_ZBTASKQ_STACKUSE_SIZE) {
			ret = ZB_RET_OVERFLOW;
		} else {
			layerQueue[idx - 1].data[w % ZB_ZBTASKQ_STACKUSE_SIZE] = task->data;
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
zb_task_t *zb_TaskQPop(uint8_t idx, zb_task_t *taskInfo)
{
	zb_task_t *ret = NULL;
	uint8_t stale = 0;
	uint32_t r;

	taskInfo->tlCb = NULL;
	taskInfo->data = NULL;
	if (idx >= ZB_Q_TYPE_MAX) {
		return NULL;
	}

	r = drv_disable_irq();
	if (idx == ZB_Q_EV_TASK) {
		uint8_t rd = taskQ_user.rptr;

		if (countOf(taskQ_user.wptr, rd) != 0) {
			ret = &taskQ_user.evt[rd % ZB_TASKQ_USERUSE_SIZE];
			*taskInfo = *ret;
			taskQ_user.rptr = rd + 1;
		}
	} else {
		uint8_t rd = layerQueue[idx - 1].rptr;

		if (countOf(layerQueue[idx - 1].wptr, rd) != 0) {
			taskInfo->data = layerQueue[idx - 1].data[rd % ZB_ZBTASKQ_STACKUSE_SIZE];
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

_attribute_ram_code_ uint8_t zb_TaskPost(zb_callback_t func, void *arg)
{
	zb_task_t t;
	uint8_t code = SYS_EXCEPTTION_COMMON_TASK_POST;

	t.tlCb = func;
	t.data = arg;
	if (zb_TaskQPush(ZB_Q_EV_TASK, &t) == ZB_RET_OK) {
		return ZB_RET_OK;
	}

	/* The argument is consumed on overflow. */
	if (is_zb_buf(arg)) {
		zb_buf_free((zb_buf_t *)arg);
		code = SYS_EXCEPTTION_ZB_TASK_POST;
	} else if (arg != NULL && is_ev_buf(arg)) {
		ev_buf_free((uint8_t *)arg);
		code = SYS_EXCEPTTION_EV_TASK_POST;
	}
	ZB_EXCEPTION_POST(code);
	return ZB_RET_OVERFLOW;
}

_attribute_ram_code_ uint8_t zb_PrimitivePost(uint8_t layerQ, uint8_t primitive, void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_task_t t;

	if (buf == NULL) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_OVERFLOWN);
		return ZB_RET_OVERFLOW;
	}
	if (layerQ == ZB_Q_EV_TASK || layerQ >= ZB_Q_TYPE_MAX) {
		return ZB_RET_OVERFLOW;
	}

	buf->hdr.id = primitive;
	t.tlCb = NULL;
	t.data = buf;
	if (zb_TaskQPush(layerQ, &t) == ZB_RET_OK) {
		return ZB_RET_OK;
	}

	/* Losing these two under load is normal: they are released. */
	if (layerQ == ZB_Q_MAC2NWK &&
	    (primitive == MAC_MLME_BEACON_NOTIFY_IND || primitive == MAC_MCPS_DATA_IND)) {
		zb_buf_free(buf);
	} else {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_TASK_POST);
	}
	return ZB_RET_OVERFLOW;
}

_attribute_ram_code_ uint8_t zb_UserTaskQNum(void)
{
	return countOf(taskQ_user.wptr, taskQ_user.rptr);
}

uint8_t zb_isTaskDone(void)
{
	uint8_t i;

	if (taskQ_user.wptr != taskQ_user.rptr) {
		return 0;
	}
	for (i = 0; i < ZB_Q_TYPE_MAX - 1; i++) {
		if (layerQueue[i].wptr != layerQueue[i].rptr) {
			return 0;
		}
	}
	return 1;
}

void zb_TaskProcedure(void)
{
	zb_task_t t;

	zb_MacTaskProc();
	zb_NwkTaskProc();

	/* One user task per pass. An entry without a function is skipped. */
	if (zb_TaskQPop(ZB_Q_EV_TASK, &t) != NULL && t.tlCb != NULL) {
		t.tlCb(t.data);
	}

	zdo_ssInfoUpdate();
}
