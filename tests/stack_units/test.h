/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Host tests only: a check that reports and counts. */
#ifndef HOST_TEST_H
#define HOST_TEST_H

static int t_failed;

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			__builtin_printf("%s:%d: %s\n", __FILE__, __LINE__, #cond);                \
			t_failed++;                                                                \
		}                                                                                  \
	} while (0)

#endif /* HOST_TEST_H */
