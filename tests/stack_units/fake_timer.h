/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Host tests only: the software timers of the open SDK (proj/os/ev_timer.c)
 * as the stack sees them. A callback that returns a negative value is removed,
 * even when it started the same timer again; 0 repeats the last period and a
 * positive value becomes the period. */
#ifndef HOST_FAKE_TIMER_H
#define HOST_FAKE_TIMER_H

#define T_TIMERS 16

static ev_timer_event_t *t_timer[T_TIMERS];

static int t_timerSlot(ev_timer_event_t *e)
{
	int i;

	for (i = 0; i < T_TIMERS; i++) {
		if (t_timer[i] == e) {
			return i;
		}
	}
	return -1;
}

bool ev_timer_exist(ev_timer_event_t *e)
{
	return t_timerSlot(e) >= 0;
}

void ev_on_timer(ev_timer_event_t *e, uint32_t ms)
{
	e->period = ms;
	e->timeout = ms;
	if (t_timerSlot(e) < 0) {
		t_timer[t_timerSlot(NULL)] = e;
	}
}

void ev_unon_timer(ev_timer_event_t *e)
{
	int i = t_timerSlot(e);

	if (i >= 0) {
		t_timer[i] = NULL;
	}
}

/* Set to have the pool give no timer. */
static int t_poolFull;

/* A slot of the pool that no running timer has. */
ev_timer_event_t *ev_timer_taskPost(ev_timer_callback_t cb, void *arg, uint32_t ms)
{
	static ev_timer_event_t pool[T_TIMERS];
	int i;

	for (i = 0; i < T_TIMERS && !t_poolFull; i++) {
		if (t_timerSlot(&pool[i]) < 0 && !pool[i].isBusy) {
			pool[i].cb = cb;
			pool[i].data = arg;
			ev_on_timer(&pool[i], ms);
			return &pool[i];
		}
	}
	return NULL;
}

/* Runs the callback of a timer as if it had expired. */
static void t_expire(ev_timer_event_t *e)
{
	int r;

	e->isBusy = 1;
	r = e->cb(e->data);
	e->isBusy = 0;
	if (r < 0) {
		ev_unon_timer(e);
	} else if (r > 0) {
		e->period = (uint32_t)r;
		e->timeout = (uint32_t)r;
	} else {
		e->timeout = e->period;
	}
}

/* The first running timer, or NULL. */
static ev_timer_event_t *t_running(void)
{
	int i;

	for (i = 0; i < T_TIMERS; i++) {
		if (t_timer[i] != NULL) {
			return t_timer[i];
		}
	}
	return NULL;
}

#endif /* HOST_FAKE_TIMER_H */
