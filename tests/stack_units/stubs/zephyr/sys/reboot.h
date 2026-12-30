/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* platform/zephyr/drv_hw.h includes this; host tests reboot nothing. */
#pragma once

#define SYS_REBOOT_COLD 1

void sys_reboot(int type);
