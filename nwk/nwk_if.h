/* SPDX-License-Identifier: Apache-2.0 */
/* What NWK offers APS, security and ZDO beyond the SDK headers. Requests
 * travel as primitives through TL_Q_HIGH2NWK; data confirms and indications
 * go up to aps_nwk_data_confirm_cb, aps_nwk_data_indication_cb and
 * aps_interPanDataIndCb as tasks. */
#ifndef NWK_IF_H
#define NWK_IF_H

#include "zbi.h"

/* Inter-PAN data request (nwk-frames.md 4.4). buf holds an nlde_data_req_t
 * and is consumed; the confirm goes to APS as for other data. dstPanId is
 * 0xffff except during touchlink. */
void nwk_interPanDataReq(zb_buf_t *buf, u16 dstPanId);

/* Security authenticated a frame of this neighbour: age 0; an
 * unauthenticated child becomes a child (stored in NV) or a sibling. */
void nwk_neighborAuthenticated(tl_zb_normal_neighbor_entry_t *entry);
/* Security refused or gave up the admission of a child: forget it. */
void nwk_childDrop(const u8 *extAddr);

/* ZDO: forget routes and, on the coordinator, route records. */
#if ZB_ROUTER_ROLE
void nwk_routeForget(u16 shortAddr);
void nwk_routeRecordForget(u16 shortAddr);
#endif
/* ZDO: remove the neighbour entry, its NV records and the address map entry
 * (zdo.md 4.10). An entry used by a binding keeps its address. */
void nwk_deviceForget(const u8 *extAddr);

#endif /* NWK_IF_H */
