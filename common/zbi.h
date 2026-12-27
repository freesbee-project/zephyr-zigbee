/* SPDX-License-Identifier: Apache-2.0 */
/* Stack internal: basics every module includes first. */
#ifndef ZBI_H
#define ZBI_H

#include "tl_common.h"
#include "zb_common.h"
#include "tl_zb_mac.h"
#include "nwk_ctx.h"
#include "aps_api.h"
#include "security_service.h"
#include "zdo_api.h"

/* The library defines these objects, so it can align them. With -fpack-struct
 * the compiler otherwise reads every member of an SDK type byte by byte. */
extern zb_info_t g_zbInfo _attribute_aligned_(4);
extern nwk_ctx_t g_zbNwkCtx _attribute_aligned_(4);
extern zb_mac_ctx_t g_zbMacCtx _attribute_aligned_(4);
extern aps_pib_attributes_t aps_ib _attribute_aligned_(4);
extern ss_info_base_t ss_ib _attribute_aligned_(4);
extern zdo_attrCfg_t zdo_cfg_attributes _attribute_aligned_(4);

/* ZB_ROUTER_ROLE is set for the router and the coordinator library,
 * ZB_COORDINATOR_ROLE for the coordinator, ZB_ED_ROLE for the end device.
 * The application's stack_cfg.h derives these from COORDINATOR / ROUTER /
 * END_DEVICE, so CMakeLists.txt does not list ZB_ROUTER_ROLE itself. */

#define ZBI_ADDR_NONE       0xffffu /* no short address / no parent */
#define ZBI_ADDR_UNASSIGNED 0xfffeu
#define ZBI_IS_UNICAST(a)   ((uint16_t)(a) < 0xfff8u)

/* Little-endian access to frames; p need not be aligned (zbi_le.c). */
uint16_t zbi_get16(const uint8_t *p);
uint32_t zbi_get32(const uint8_t *p);
uint8_t *zbi_put16(uint8_t *p, uint16_t v); /* both return the octet after the value */
uint8_t *zbi_put32(uint8_t *p, uint32_t v);

/* Increment of a diagnostics counter. The counters are members of a packed
 * object of the application: one call costs less than the access in place.
 * Not for RAM code. */
void zbi_inc16(void *counter);
void zbi_inc32(void *counter);
#define ZBI_DIAG(m)                                                                                \
	(sizeof g_sysDiags.m == sizeof(uint16_t) ? zbi_inc16(&g_sysDiags.m) : zbi_inc32(&g_sysDiags.m))

/* Timers held only while they run (zb_timer.c). */
/* FALSE when the pool has no timer: the callback will not come, and the owner
 * must fail its service or try again from the one-second tick. */
bool zbi_timerStart(ev_timer_event_t **t, ev_timer_callback_t cb, uint32_t ms);
void zbi_timerStop(ev_timer_event_t **t);
int zbi_timerNext(ev_timer_event_t **t, int next);

/* One-second service (common.md 5). */
void zbi_secondClockStart(void); /* idempotent; os_init calls it */
uint32_t zbi_uptimeSeconds(void);     /* saturating */

#if ZB_COORDINATOR_ROLE
/* Incoming counters of unique pairs, kept by the address map (ss.md 4.2). */
bool nwk_pairCtrGet(const uint8_t *ext, uint32_t *counter);
bool nwk_pairCtrSet(const uint8_t *ext, uint32_t counter, bool add);
void nwk_pairCtrForget(const uint8_t *ext);
void nwk_pairCtrReset(void);
#endif

#endif /* ZBI_H */
