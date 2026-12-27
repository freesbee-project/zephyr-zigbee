/* SPDX-License-Identifier: Apache-2.0 */
/* What ZDO offers NWK and security. */
#ifndef ZDO_IF_H
#define ZDO_IF_H

#include "zbi.h"

/* NLME confirms and indications. NWK posts them with ZB_SCHEDULE_TASK; arg is
 * a zb_buf_t with the SDK structure at its start, owned by ZDO from then on. */
void zdo_nlmeDiscoveryCnf(void *buf); /* nlme_nwkDisc_cnf_t */
void zdo_nlmeJoinCnf(void *buf);      /* nlme_join_cnf_t */
void zdo_nlmeEdScanCnf(void *buf);    /* nlme_edScan_cnf_t */
void zdo_nlmeLeaveCnf(void *buf);     /* nlme_leave_cnf_t, hdr.leaveRejoin */
void zdo_nlmeLeaveInd(void *buf);     /* nlme_leave_ind_t */
void zdo_nlmeResetCnf(void *buf);     /* nlme_reset_cnf_t */
void zdo_nlmeStatusInd(void *buf);    /* nlme_nwkStatus_ind_t */
#if ZB_ED_ROLE
void zdo_nlmeSyncCnf(void *buf); /* nlme_sync_cnf_t */
#endif
#if ZB_ROUTER_ROLE
void zdo_nlmeJoinInd(void *buf);        /* nlme_join_ind_t */
void zdo_nlmeFormationCnf(void *buf);   /* one status octet */
void zdo_nlmeStartRouterCnf(void *buf); /* one status octet */
void zdo_nlmePermitJoinCnf(void *buf);  /* one status octet */
void zdo_nlmeDirectJoinCnf(void *buf);  /* nlme_directJoin_cnf_t */
void zdo_nlmeRouteDiscCnf(void *buf);   /* nlme_routeDisc_cnf_t */
#endif

/* NWK changed the own short address (conflict, unsolicited rejoin response):
 * announce the device and save zb_info. Called synchronously. */
void zdo_ownAddrChanged(void);

#if ZB_ROUTER_ROLE
/* The APS parent announce countdown expired (zdo.md 6.14). */
void zdo_parentAnnounceSend(void);
#endif

/* ---- from security ------------------------------------------------------ */
void zdo_ssAuthDone(void);                               /* the network key was accepted */
void zdo_ssRejoinNeeded(void);                           /* TC rejoin instead of a key switch */
void zdo_ssLeaveSelf(void);                              /* Remove-Device for this device */
void zdo_ssDeviceLeft(const uint8_t *extAddr, uint16_t shortAddr); /* TC: child of a router left */

#endif /* ZDO_IF_H */
