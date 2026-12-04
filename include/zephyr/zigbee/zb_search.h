/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

/*
 * The search window: a device that is out of a network looks for one only
 * while the window is open, so that a battery device sleeps and does not
 * join the first network that permits it.
 *
 * Without CONFIG_ZIGBEE_SEARCH_WINDOW the window is always open: the
 * functions do nothing and zb_search_active() returns true, which is the
 * behaviour of a device that searches until it joins.
 */

#include <stdbool.h>
#include <stdint.h>

#include <zephyr/kernel.h>

#if defined(CONFIG_ZIGBEE_SEARCH_WINDOW)

/** Length of the window that the device opens by itself, 0: until it joins. */
#define ZB_SEARCH_WINDOW_MS CONFIG_ZIGBEE_SEARCH_WINDOW_MS

/**
 * @brief Open the window and start a search at once.
 *
 * Meant for a service action such as a long press of a button.
 *
 * @param ms Time to keep the window open; 0 keeps it open until the device
 *           joins or zb_search_stop() is called.
 */
void zb_search_start(uint32_t ms);

/**
 * @brief Open the window without starting a search.
 *
 * For code that starts the search itself, such as a rejoin policy after a
 * leave. Calls zb_search_hook_opened() when the window was closed.
 *
 * @param ms As for zb_search_start().
 */
void zb_search_open(uint32_t ms);

/** @brief Close the window, called when the device joins. */
void zb_search_stop(void);

/**
 * @brief Forget the timer of the window after the stack dropped its timers, as on a runtime reset.
 *
 * The window stays open; whoever resets the runtime opens it again if it should close by time.
 */
void zb_search_runtime_reset(void);

/** @return true while the window is open. */
bool zb_search_active(void);

/**
 * @brief Open the window after a start where the device has no network.
 *
 * Opens it for CONFIG_ZIGBEE_SEARCH_WINDOW_MS when CONFIG_ZIGBEE_SEARCH_AT_POWER_ON is set and the
 * power was applied (zb_search_hook_cold_boot()), for good when
 * CONFIG_ZIGBEE_SEARCH_AT_BOOT is set. A wake from sleep never opens it, and
 * a start after a leave ordered by the coordinator does not open it a second
 * time.
 *
 * @param joined The device is in a network.
 */
void zb_search_at_start(bool joined);

/**
 * @brief Called when the window opens, for example to blink a LED. Weak, does nothing.
 */
void zb_search_hook_opened(void);

/**
 * @brief Called after a window was opened by zb_search_start().
 *
 * The policy that owns the commissioning starts its search here. Weak, does nothing.
 */
void zb_search_hook_started(void);

/**
 * @brief Tell a power-on from a wake from sleep. Weak, returns true.
 *
 * @return true if the power was applied, false if the device woke from sleep.
 */
bool zb_search_hook_cold_boot(void);

#else

#define ZB_SEARCH_WINDOW_MS 0U

static inline void zb_search_start(uint32_t ms) { ARG_UNUSED(ms); }
static inline void zb_search_open(uint32_t ms) { ARG_UNUSED(ms); }
static inline void zb_search_stop(void) {}
static inline void zb_search_runtime_reset(void) {}
static inline bool zb_search_active(void) { return true; }
static inline void zb_search_at_start(bool joined) { ARG_UNUSED(joined); }

#endif /* CONFIG_ZIGBEE_SEARCH_WINDOW */
