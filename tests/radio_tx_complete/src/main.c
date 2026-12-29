/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The radio driver has sent a frame and seen its ACK. The MAC is told both at
 * once, and drops an ACK that comes long after the frame: no other thread may
 * run between the two.
 */

#include <zephyr/ztest.h>

#include "drv_radio_zephyr.c"

/* The priority of the Zigbee thread by default: it can be preempted. */
#define ZB_THREAD_PRIO 5

volatile uint8_t rf_busyFlag;

static volatile bool other_ran;
static bool other_ran_before_ack;
static int acks;
static uint8_t tx_state;

static K_SEM_DEFINE(other_sem, 0, 1);

static void other_fn(void *a, void *b, void *c)
{
	while (true) {
		(void)k_sem_take(&other_sem, K_FOREVER);
		other_ran = true;
	}
}

K_THREAD_DEFINE(other_thread, 1024, other_fn, NULL, NULL, NULL, K_PRIO_PREEMPT(1), 0, 0);

static void wake_other(struct k_timer *timer)
{
	k_sem_give(&other_sem);
}

static K_TIMER_DEFINE(wake_timer, wake_other, NULL);

uint32_t drv_disable_irq(void)
{
	return irq_lock();
}

uint32_t drv_restore_irq(uint32_t key)
{
	irq_unlock(key);
	return key;
}

/* The frame is marked sent. An interrupt wakes a thread of a higher priority. */
void zb_macDataSendHandler(void)
{
	tx_state = MAC_TX_WAIT_ACK;
	k_timer_start(&wake_timer, K_TICKS(1), K_NO_WAIT);
	k_busy_wait(3 * k_ticks_to_us_ceil32(1));
}

uint8_t mac_getTrxState(void)
{
	return tx_state;
}

void mac_txAckReceived(uint8_t seq, bool pending, int8_t rssi)
{
	other_ran_before_ack = other_ran;
	acks++;
}

static void complete(void *arg)
{
	k_thread_priority_set(k_current_get(), ZB_THREAD_PRIO);
	other_ran = false;
	other_ran_before_ack = false;
	acks = 0;
	zb_radio_tx_complete_deferred(arg);
}

ZTEST(radio_tx_complete, test_ack_is_reported_before_another_thread_runs)
{
	complete(NULL);

	zassert_equal(acks, 1);
	zassert_false(other_ran_before_ack, "preempted between the frame and its ACK");
	zassert_true(other_ran, "the other thread was never woken");
}

ZTEST(radio_tx_complete, test_no_ack_reports_none)
{
	complete(ZB_RADIO_TX_DONE_NO_ACK);

	zassert_equal(acks, 0);
	zassert_true(other_ran);
}

ZTEST_SUITE(radio_tx_complete, NULL, NULL, NULL, NULL, NULL);
