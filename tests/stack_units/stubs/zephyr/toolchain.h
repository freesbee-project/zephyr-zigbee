/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* What platform/zephyr/compiler_zephyr.h takes from Zephyr, for host tests. */
#pragma once

#define __packed     __attribute__((__packed__))
#define __aligned(x) __attribute__((__aligned__(x)))
