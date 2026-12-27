/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* The stack takes rand() from the SDK; here it is the generator of the port. */
#pragma once

#include "drv_hw.h"

/* An object-like macro: a later declaration of rand() by the libc then
 * declares the same function. */
int zb_rand(void);
#define rand zb_rand
