/* SPDX-License-Identifier: Apache-2.0 */
/* Timers of rarely used services, taken from the pool of ev_timer.c and held
 * only while they run (common.md 5). The owner keeps one pointer: NULL when
 * the timer does not run.
 *
 * A callback that stops or restarts its own timer must not release the slot it
 * still runs in, or the value it returns would act on whoever took the slot
 * next: such a slot is left to end by itself. */
#include "zbi.h"
#include "ev_timer.h"

static int timerDead(void *arg)
{
	(void)arg;
	return -1;
}

void zbi_timerStop(ev_timer_event_t **t)
{
	ev_timer_event_t *e = *t;

	*t = NULL;
	if (e == NULL) {
		return;
	}
	if (e->isBusy) {
		e->cb = timerDead;
	} else {
		ev_unon_timer(e);
	}
}

bool zbi_timerStart(ev_timer_event_t **t, ev_timer_callback_t cb, uint32_t ms)
{
	zbi_timerStop(t);
	*t = ev_timer_taskPost(cb, NULL, ms);
	return *t != NULL;
}

/* What a callback of *t returns. A negative value ends the timer, so the
 * pointer is dropped, unless it already names a new one. */
int zbi_timerNext(ev_timer_event_t **t, int next)
{
	if (next < 0 && *t != NULL && (*t)->isBusy) {
		*t = NULL;
	}
	return next;
}
