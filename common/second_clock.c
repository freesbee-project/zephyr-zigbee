/* SPDX-License-Identifier: Apache-2.0 */
/* One-second service (common.md 5): up-time counter and the ticks of its clients. */
#include "zbi.h"
#include "zbi_tick.h"
#include "ev.h"
#include "ev_timer.h"

#define SECOND_CLOCK_MS 1000

static ev_timer_event_t secondEvt;
static uint32_t uptimeSec;

/* Main context, from ev_main(). Returning 0 repeats it with the same period. */
static int secondClockCb(void *arg)
{
	if (uptimeSec != 0xffffffffu) {
		uptimeSec++;
	}

	aps_secondTick();
	nwk_secondTick();
	zdo_secondTick();
#if !ZB_COORDINATOR_ROLE
	ss_keySecondTick();
#endif
#if ZB_ROUTER_ROLE
	mac_secondTick();
	gp_secondTick();
#endif
#if ZB_COORDINATOR_ROLE
	ss_secondTick();
#endif
	return 0;
}

void zbi_secondClockStart(void)
{
	if (ev_timer_exist(&secondEvt)) {
		return;
	}
	secondEvt.cb = secondClockCb;
	secondEvt.data = NULL;
	ev_on_timer(&secondEvt, SECOND_CLOCK_MS);
}

void secondClockStop(void)
{
	/* Harmless when the clock is not running. */
	ev_unon_timer(&secondEvt);
}

uint32_t zbi_uptimeSeconds(void)
{
	return uptimeSec;
}
