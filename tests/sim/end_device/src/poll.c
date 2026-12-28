/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Keeps the device polling its parent, so that what waits for it arrives. */
#include <zephyr/kernel.h>

uint8_t zb_TaskPost(void (*func)(void *), void *arg);
uint8_t zb_setPollRate(uint32_t newRate);

#define POLL_MS 250

static void poll_set(void *arg)
{
	ARG_UNUSED(arg);
	(void)zb_setPollRate(POLL_MS);
}

/* The join sets rates of its own: ask again. */
static void again(struct k_timer *timer)
{
	ARG_UNUSED(timer);
	(void)zb_TaskPost(poll_set, NULL);
}

static K_TIMER_DEFINE(poll_timer, again, NULL);

static int poll_start(void)
{
	k_timer_start(&poll_timer, K_MSEC(1500), K_SECONDS(3));
	return 0;
}

SYS_INIT(poll_start, APPLICATION, 99);
