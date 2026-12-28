/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Callback queues of the Zigbee thread: transmit completions run before
 * receive parsing, which runs before general callbacks; each lane refuses a
 * post once it is full; one drain runs a bounded number of callbacks. And who
 * owns a buffer that a full queue refuses.
 */

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include "tl_platform.h"
#include "zb_common.h"
#include "zb_platform_internal.h"

#define POST_DEPTH   64
#define RX_DEPTH     64
#define TX_DEPTH     4
#define DRAIN_BUDGET 32

K_SEM_DEFINE(zb_ev_sem, 0, 1);

static int ss_info_updates;
static int order[3 * POST_DEPTH];
static int ran;

void zdo_ssInfoUpdate(void)
{
	ss_info_updates++;
}

/* The two buffer pools, reduced to one buffer each and a count of releases. */
static zb_buf_t packet;
static uint8_t event[8];
static int packet_frees;
static int event_frees;

bool is_zb_buf(void *p)
{
	return p == &packet;
}

uint8_t is_ev_buf(void *p)
{
	return p == event;
}

uint8_t zb_buf_free(zb_buf_t *buf)
{
	ARG_UNUSED(buf);
	packet_frees++;
	return 0;
}

buf_sts_t ev_buf_free(uint8_t *p)
{
	ARG_UNUSED(p);
	event_frees++;
	return BUFFER_SUCC;
}

static void record(void *arg)
{
	order[ran++] = POINTER_TO_INT(arg);
}

static void drain_all(void)
{
	while (!zb_taskq_is_empty()) {
		zb_taskq_process();
	}
}

static void reset(void *fixture)
{
	ARG_UNUSED(fixture);

	zb_sched_init();
	ran = 0;
	ss_info_updates = 0;
	packet_frees = 0;
	event_frees = 0;
	k_sem_reset(&zb_ev_sem);
}

ZTEST(task_post_queue, test_post_runs_callback_and_wakes_thread)
{
	zassert_equal(zb_TaskPost(record, INT_TO_POINTER(3)), RET_OK);
	zassert_equal(k_sem_count_get(&zb_ev_sem), 1U);
	zb_taskq_process();
	zassert_equal(ran, 1);
	zassert_equal(order[0], 3);
	zassert_true(zb_taskq_is_empty());
	zassert_equal(ss_info_updates, 1);
}

ZTEST(task_post_queue, test_null_callback_is_rejected)
{
	zassert_equal(zb_TaskPost(NULL, NULL), RET_INVALID_PARAMETER);
	zassert_equal(zb_RxTaskPost(NULL, NULL), RET_INVALID_PARAMETER);
	zassert_equal(zb_TxTaskPost(NULL, NULL), RET_INVALID_PARAMETER);
	zassert_true(zb_taskq_is_empty());
}

ZTEST(task_post_queue, test_lanes_refuse_posts_when_full)
{
	for (int i = 0; i < POST_DEPTH; i++) {
		zassert_equal(zb_TaskPost(record, INT_TO_POINTER(i)), RET_OK);
	}
	zassert_equal(zb_TaskPost(record, NULL), RET_BUSY);

	for (int i = 0; i < RX_DEPTH; i++) {
		zassert_equal(zb_RxTaskPost(record, INT_TO_POINTER(i)), RET_OK);
	}
	zassert_equal(zb_RxTaskPost(record, NULL), RET_BUSY);

	for (int i = 0; i < TX_DEPTH; i++) {
		zassert_equal(zb_TxTaskPost(record, INT_TO_POINTER(i)), RET_OK);
	}
	zassert_equal(zb_TxTaskPost(record, NULL), RET_BUSY);
}

ZTEST(task_post_queue, test_full_queue_releases_the_buffer_of_a_task)
{
	for (int i = 0; i < POST_DEPTH; i++) {
		zassert_equal(zb_TaskPost(record, &packet), RET_OK);
	}
	zassert_equal(packet_frees, 0);

	zassert_equal(zb_TaskPost(record, &packet), RET_BUSY);
	zassert_equal(packet_frees, 1);
	zassert_equal(zb_TaskPost(record, event), RET_BUSY);
	zassert_equal(event_frees, 1);
	/* Not a buffer: nothing to release. */
	zassert_equal(zb_TaskPost(record, INT_TO_POINTER(7)), RET_BUSY);
	zassert_equal(packet_frees + event_frees, 2);
}

ZTEST(task_post_queue, test_full_primitive_queue_releases_only_lossy_indications)
{
	static const uint8_t kept[] = {MAC_MCPS_DATA_CNF, MAC_MLME_ASSOCIATE_CNF,
				       MAC_MLME_POLL_IND};

	for (int i = 0; i < CONFIG_ZIGBEE_TASKQ_RX_DEPTH; i++) {
		zassert_equal(zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MCPS_DATA_IND, &packet), RET_OK);
	}

	for (size_t i = 0; i < ARRAY_SIZE(kept); i++) {
		zassert_not_equal(zb_PrimitivePost(ZB_Q_MAC2NWK, kept[i], &packet), RET_OK);
	}
	zassert_equal(packet_frees, 0);

	zassert_not_equal(zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MCPS_DATA_IND, &packet), RET_OK);
	zassert_not_equal(zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MLME_BEACON_NOTIFY_IND, &packet),
			  RET_OK);
	zassert_equal(packet_frees, 2);
}

ZTEST(task_post_queue, test_tx_before_rx_before_general)
{
	zassert_equal(zb_TaskPost(record, INT_TO_POINTER(1)), RET_OK);
	zassert_equal(zb_RxTaskPost(record, INT_TO_POINTER(2)), RET_OK);
	zassert_equal(zb_TxTaskPost(record, INT_TO_POINTER(3)), RET_OK);
	zassert_equal(zb_RxTaskPost(record, INT_TO_POINTER(4)), RET_OK);

	drain_all();
	zassert_equal(ran, 4);
	zassert_equal(order[0], 3);
	zassert_equal(order[1], 2);
	zassert_equal(order[2], 4);
	zassert_equal(order[3], 1);
}

ZTEST(task_post_queue, test_drain_is_bounded)
{
	for (int i = 0; i < POST_DEPTH; i++) {
		zassert_equal(zb_TaskPost(record, INT_TO_POINTER(i)), RET_OK);
	}

	zb_taskq_process();
	zassert_equal(ran, DRAIN_BUDGET);
	zassert_false(zb_taskq_is_empty());

	drain_all();
	zassert_equal(ran, POST_DEPTH);
	for (int i = 0; i < POST_DEPTH; i++) {
		zassert_equal(order[i], i);
	}
}

ZTEST(task_post_queue, test_lane_wraps_around)
{
	for (int round = 0; round < 3; round++) {
		for (int i = 0; i < TX_DEPTH; i++) {
			zassert_equal(zb_TxTaskPost(record, INT_TO_POINTER(i)), RET_OK);
		}
		drain_all();
	}

	zassert_equal(ran, 3 * TX_DEPTH);
	zassert_equal(order[ran - 1], TX_DEPTH - 1);
}

ZTEST_SUITE(task_post_queue, NULL, NULL, reset, NULL, NULL);
