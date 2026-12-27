/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* What the stack takes from proj/drivers/drv_timer.h of the SDK: the hardware
 * timer of the CSMA back-off. The callback returns the next delay in
 * microseconds, 0 to repeat the last one, or a negative number to stop. */
#pragma once

#include "drv_hw.h"

#define TIMER_IDX_3 3

typedef enum {
	HW_TIMER_SUCC,
} hw_timer_sts_t;

void drv_hwTmr_cancel(uint8_t tmrIdx);
