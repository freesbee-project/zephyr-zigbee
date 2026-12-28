/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Prints how many stack buffers are taken: the four event groups and the packets. */
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

uint8_t zb_ev_buf_used(uint8_t group);
uint8_t zb_buf_free_count(void);

static void report(struct k_timer *timer)
{
	ARG_UNUSED(timer);
	printk("ZBUF %u %u %u %u %u\n", zb_ev_buf_used(0), zb_ev_buf_used(1), zb_ev_buf_used(2),
	       zb_ev_buf_used(3), zb_buf_free_count());
}

static K_TIMER_DEFINE(report_timer, report, NULL);

static int report_start(void)
{
	k_timer_start(&report_timer, K_MSEC(500), K_MSEC(500));
	return 0;
}

SYS_INIT(report_start, APPLICATION, 99);
