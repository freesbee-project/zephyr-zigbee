/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The search window, see <zephyr/zigbee/zb_search.h>. The state is touched from the Zigbee thread
 * only: the functions are called from its tasks and callbacks.
 */

#include <zephyr/kernel.h>
#include <zephyr/zigbee/zb_search.h>

typedef int (*zb_search_timer_cb_t)(void *data);

struct ev_timer_event_t;

extern struct ev_timer_event_t *ev_timer_taskPost(zb_search_timer_cb_t func, void *arg, uint32_t t_ms);
extern uint8_t ev_timer_taskCancel(struct ev_timer_event_t **evt);

static bool search_open;
static bool at_start_checked;
static struct ev_timer_event_t *search_timer;

void __weak zb_search_hook_opened(void)
{
}

void __weak zb_search_hook_started(void)
{
}

bool __weak zb_search_hook_cold_boot(void)
{
	return true;
}

static int search_window_end(void *data)
{
	ARG_UNUSED(data);

	search_timer = NULL;
	search_open = false;
	/* An attempt in progress ends by itself; nothing starts after it. */
	return -1;
}

static void search_timer_cancel(void)
{
	if (search_timer != NULL) {
		(void)ev_timer_taskCancel(&search_timer);
		search_timer = NULL;
	}
}

void zb_search_open(uint32_t ms)
{
	bool was_open = search_open;

	search_timer_cancel();
	search_open = true;
	if (ms != 0U) {
		search_timer = ev_timer_taskPost(search_window_end, NULL, ms);
	}
	if (!was_open) {
		zb_search_hook_opened();
	}
}

void zb_search_start(uint32_t ms)
{
	zb_search_open(ms);
	zb_search_hook_started();
}

void zb_search_stop(void)
{
	search_timer_cancel();
	search_open = false;
}

void zb_search_runtime_reset(void)
{
	search_timer = NULL;
}

bool zb_search_active(void)
{
	return search_open;
}

void zb_search_at_start(bool joined)
{
	if (joined) {
		return;
	}

	if (IS_ENABLED(CONFIG_ZIGBEE_SEARCH_AT_BOOT)) {
		/* No other way to be paired: the window stays open until the device joins. */
		search_open = true;
		return;
	}

	if (IS_ENABLED(CONFIG_ZIGBEE_SEARCH_AT_POWER_ON) && !at_start_checked) {
		/* Once per boot: a leave ordered by the coordinator restarts the runtime. */
		at_start_checked = true;
		if (!search_open && zb_search_hook_cold_boot()) {
			zb_search_open(CONFIG_ZIGBEE_SEARCH_WINDOW_MS);
		}
	}
}
