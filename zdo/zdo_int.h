/* SPDX-License-Identifier: Apache-2.0 */
/* Internal to ZDO. Files:
 *   zdo.c        zdo_init, attributes, callback tables
 *   zdo_mgr.c    network manager: formation, discovery, join, rejoin, start
 *   zdo_leave.c  leave, forgetting devices, NWK status, ED polling
 *   zdp_client.c zdo_send_req, callback matching, announcements
 *   zdp_server.c address, descriptor, endpoint and match requests, bind
 *   zdp_mgmt.c   management requests, device and parent announcements
 *
 * Who defines what of zdo_int.h and zdo_if.h (SDK symbols follow their file's
 * subject): zdo.c: zdo_ownAddrChanged. zdo_mgr.c: zdo_mgrAbort,
 * zdo_ssAuthDone, zdo_ssRejoinNeeded, the discovery, join, ED scan, reset,
 * formation, start router and join indication handlers (zdo_nlme*).
 * zdo_leave.c: zdo_pollStop, zdo_parentFailure, zdo_parentOk, zdo_ssLeaveSelf,
 * zdo_ssDeviceLeft, the leave, status and sync handlers. zdp_client.c:
 * zdp_seqNext, zdp_frameSend, zdo_devAnnounce; it passes a received
 * NWK_addr_rsp to aps_nwkAddrRspReceived. zdp_mgmt.c: zdo_parentAnnceStart,
 * zdo_parentAnnounceSend, the permit join, direct join and route discovery
 * confirms. */
#ifndef ZDO_INT_H
#define ZDO_INT_H

#include "zbi.h"
#include "zdo_api.h"
#include "zdp.h"
#include "zdo_if.h"
#include "nwk_if.h"
#include "ss_if.h"
#include "aps_if.h"
#include "aps_api.h"

zdo_status_t zbi_nwkRequest(uint8_t primitive, const void *req, uint16_t len);
void zdo_manyToOneStart(void); /* C, does nothing unless a concentrator */
zdo_status_t localBindUnbind(bool isBinding, const zdo_bind_req_t *pReq);
uint8_t zdp_seqNext(void); /* the one ZDP transaction sequence number */
/* Send a ZDP frame whose payload starts with the sequence number. */
bool zdp_frameSend(uint16_t dst, uint16_t cluster, const uint8_t *payload, uint8_t len);
/* Cancel every network manager procedure and timer (leave, reset). */
void zdo_mgrAbort(void);
void zdo_devAnnounce(void);
void zdo_pollStop(void);
/* The period polling runs at, 0 when it does not run. */
uint32_t zdo_pollPeriod(void);
/* Start again what the pool gave no timer for. */
void zdo_leaveSecondTick(void);
#if ZB_COORDINATOR_ROLE
void zdp_edbSecondTick(void);
#endif
void zdo_pollStart(uint32_t periodMs); /* zdo_leave.c */
/* zdp_mgmt.c: an energy scan of a Mgmt_NWK_Update. TRUE: buf was taken. */
bool zdo_nwkUpdateScanCnf(void *buf);
/* Count of consecutive parent failures; NWK status 0x09. */
void zdo_parentFailure(void);
void zdo_parentOk(void);
void zdo_parentAnnceStart(void);

/* zdp_server.c: the common part of a request that is answered at once. */
typedef uint8_t (*zdp_serveFn)(const aps_data_ind_t *ind, const uint8_t *a, uint8_t *pdu);
void zdp_serve(void *buf, uint8_t minLen, zdp_serveFn fn);

#endif /* ZDO_INT_H */
