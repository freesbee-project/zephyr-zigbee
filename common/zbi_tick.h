/* SPDX-License-Identifier: Apache-2.0 */
/* Clients of the one-second service. Each runs once a second in main context.
 * The owning module implements the function; only the clock calls it. */
#ifndef ZBI_TICK_H
#define ZBI_TICK_H

#include "zbi.h"

void aps_secondTick(void); /* all: acknowledgement wait, duplicate ageing;
			    * router/coordinator: parent announce countdown */
void nwk_secondTick(void); /* all (nwk.md 6) */
void zdo_secondTick(void); /* all: timers the pool refused */
#if !ZB_COORDINATOR_ROLE
void ss_keySecondTick(void); /* the timer of the key under negotiation */
#endif
#if ZB_ROUTER_ROLE
void mac_secondTick(void); /* indirect transaction expiry */
void gp_secondTick(void);  /* duplicate retention */
#endif
#if ZB_COORDINATOR_ROLE
void ss_secondTick(void); /* lifetime of keys under negotiation */
#endif

#endif /* ZBI_TICK_H */
