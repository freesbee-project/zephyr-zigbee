/* SPDX-License-Identifier: Apache-2.0 */
/* What NWK offers APS, security and ZDO beyond the SDK headers. Requests
 * travel as primitives through ZB_Q_HIGH2NWK; data confirms and indications
 * go up to aps_nwk_data_confirm_cb, aps_nwk_data_indication_cb and
 * aps_interPanDataIndCb as tasks. */
#ifndef NWK_IF_H
#define NWK_IF_H

#include "zbi.h"

/* Inter-PAN data request (nwk-frames.md 4.4). buf holds an nlde_data_req_t
 * and is consumed; the confirm goes to APS as for other data. dstPanId is
 * 0xffff except during touchlink. */
void nwk_interPanDataReq(zb_buf_t *buf, uint16_t dstPanId);

/* Security authenticated a frame of this neighbour: age 0; an
 * unauthenticated child becomes a child (stored in NV) or a sibling. */
void nwk_neighborAuthenticated(zb_normal_neighbor_entry_t *entry);
/* Security refused or gave up the admission of a child: forget it. */
void nwk_childDrop(const uint8_t *extAddr);

/* ZDO: forget routes and, on the coordinator, route records. */
#if ZB_ROUTER_ROLE
void nwk_routeForget(uint16_t shortAddr);
void nwk_routeRecordForget(uint16_t shortAddr);
#endif
/* ZDO: remove the neighbour entry, its NV records and the address map entry
 * (zdo.md 4.10). An entry used by a binding keeps its address. */
void nwk_deviceForget(const uint8_t *extAddr);

#endif /* NWK_IF_H */
