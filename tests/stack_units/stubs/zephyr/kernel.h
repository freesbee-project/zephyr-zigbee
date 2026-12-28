/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* What os/ev_timer.h and drv_radio.h take from Zephyr, for host tests. */
#pragma once

#include <stdint.h>

#include <zephyr/sys/util.h>
#include <zephyr/toolchain.h>

struct k_work_delayable {
	int unused;
};

void k_busy_wait(uint32_t usec_to_wait);
