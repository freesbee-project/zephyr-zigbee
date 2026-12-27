/* SPDX-License-Identifier: Apache-2.0 */
/* Internal to NWK. Files:
 *   nwk.c           g_zbNwkCtx, init, task dispatch, reset, status indication
 *   nwk_hdr.c       header parse and build
 *   nwk_cmd.c       command payload parse and build
 *   nwk_addr_map.c  address map (nwk-tables.md 3)
 *   nwk_neighbor.c  neighbour and discovery tables (nwk-tables.md 2)
 *   nwk_nv.c        persistent records (nwk-tables.md 4)
 *   nwk_tx.c        NLDE-DATA.request, frame transmission, MCPS confirm
 *   nwk_rx.c        MCPS indication, acceptance, dispatch (nwk-frames.md 6)
 *   nwk_discovery.c beacons, discovery, ED scan, beacon payload
 *   nwk_join.c      joining, child side
 *   nwk_parent.c    joining, parent side; permit joining (router roles)
 *   nwk_formation.c formation, router start (router roles)
 *   nwk_leave.c     leaving (nwk-join.md 8)
 *   nwk_enddev.c    end device timeout, keepalive, sync, polling
 *   nwk_link.c      link status and neighbour ageing (router roles)
 *   nwk_route.c     routing tables, discovery, source routing (router roles)
 *   nwk_brc.c       broadcast records, relay, repeats
 *   nwk_pend.c      frames waiting for a route (router roles)
 *   nwk_conflict.c  address and PAN identifier conflicts */
/* Who defines what (functions of this header, of nwk_if.h and of the SDK
 * headers; nwk.md 8). A function is defined in exactly one file.
 *   nwk.c        g_zbNwkCtx, tl_zbNwkInit, tl_zbNwkTaskProc,
 *                is_device_factory_new, tl_nwkDataIndRegister, reset request,
 *                reset/scan/start/sync-loss confirm handlers,
 *                tl_zbNwkNlmeNwkStatusInd, tl_zbNwkStochasticAddrCal,
 *                nwk_secondTick, nwk_statusCmd (end device only)
 *   nwk_hdr.c    getNwkHdrSize, nwkHdrParse, nwkHdrBuilder
 *   nwk_cmd.c    nwk_cmdParse, nwk_cmdBuild, nwk_cmdHdrInit, nwk_cmdFrame,
 *                nwk_securityInUse, nwk_nextSeq, nwk_maxRadius
 *   nwk_addr_map.c  tl_zbNwkAddrMap*, tl_idxBy*, tl_zbExtAddr*,
 *                tl_zbShortAddrByExtAddr, tl_zbshortAddrByIdx,
 *                zb_address_ieee_by_short, tl_addrMappingForBind
 *   nwk_neighbor.c  tl_zbNeighbor*, tl_zbAdditionNeighbor*, nwk_neTblGetBy*,
 *                tl_nwkNeighborDeleteByAddrmapIdx, tl_neighborFrameCntReset,
 *                tl_allChildNodesRemove, tl_childNodesListGet, nwk_parentGet,
 *                nwk_childGet, nwk_linkCost, nwk_neighborLqi,
 *                nwk_neighborPurge, nwk_neighborAuthenticated, nwk_childDrop,
 *                nwk_deviceForget
 *   nwk_nv.c     nwk_nodeAddrInfo*, nwk_parentNodeInfoStore,
 *                nwk_bindAddrInfo*, nwk_neighborStore, nwk_nvRestore,
 *                nwk_edTimeoutStore
 *   nwk_tx.c     NLDE-DATA request handler, nwk_interPanDataReq,
 *                nwk_frameTransmit, nwk_unicastSend, nwk_txDone,
 *                nwk_dataConfirm, MCPS confirm handler,
 *                tl_edBrcDataSkipParentSet
 *   nwk_rx.c     MCPS indication handler, nwk_dataIndicate, nwk_cmdDispatch
 *   nwk_discovery.c  discovery and ED scan request handlers, beacon notify
 *                handler, nwk_discScanCnf, beacon payload
 *   nwk_join.c   join request handler, associate confirm handler,
 *                nwk_rejoinRspCmd, nwk_joinScanCnf, nwk_rejoinReqDone,
 *                nwk_joinAbort
 *   nwk_parent.c permit joining and direct join request handlers, associate,
 *                comm status, orphan and poll indication handlers,
 *                nwk_rejoinReqCmd, nwk_rejoinRspDone, nwk_permitJoinClose,
 *                nwk_parentSecondTick, nwk_childKeepalive
 *   nwk_formation.c  formation and start router request handlers,
 *                nwk_formationScanCnf, nwk_formationStartCnf
 *   nwk_leave.c  leave request handler, nwk_leaveCmd, nwk_leaveDone
 *   nwk_enddev.c sync request and poll confirm handlers,
 *                nwkEndDevTimeoutReqSend, keepaliveMsgSendStop,
 *                nwk_edTimeoutReqCmd, nwk_edTimeoutRspCmd,
 *                nwk_edTimeoutReqDone, nwk_autoPollStart, nwk_pollNow,
 *                nwk_parentLinkFailed
 *   nwk_link.c   tl_zbNwkLinkStatus*, tl_zbNwkSendLinkStatus,
 *                nwk_linkStatusCmd, nwk_linkAgeOrSend
 *   nwk_route.c  route discovery request handler, route commands, nwk_route*,
 *                nwk_statusCmd (router roles), nwk_statusSend,
 *                tl_zbNwkSendNwkStatusCmd, nwk_routeForget,
 *                nwk_routeRecordForget
 *   nwk_brc.c    nwk_brc*
 *   nwk_pend.c   nwk_pend*
 *   nwk_conflict.c  tl_zbNwkAddrConflict*, tl_zbNwkStatusAddrConflictInd,
 *                nwk_updateCmd, nwk_reportCmd, nwk_updateDone,
 *                nwk_panIdBeacon, nwk_panIdStartCnf, nwk_conflictClear,
 *                nwk_localConflict
 *
 * The MAC scan confirm is larger than a buffer: only its leading fields and
 * the energy list are valid. */
#ifndef NWK_INT_H
#define NWK_INT_H

#include "zbi.h"
#include "nwk_if.h"
#include "mac_if.h"
#include "ss_if.h"
#include "zdo_if.h"
#include "ev_timer.h"

/* Longest NWK frame that fits a MAC frame with short addresses. */
#define NWK_MAX_FRAME 116
#define NWK_TAILROOM  SS_MIC_LEN

/* The MAC request of a frame to send is written at the start of its buffer, in
 * front of the headers. NWK_ALLOC_LEN is the size to give TL_BUF_INITIAL_ALLOC
 * for an internally built payload: the larger the request is in this build, the
 * later the payload starts. 28 is the request of a packed build, in words. */
#define NWK_REQ_WORDS   ((sizeof(zb_mscp_data_req_t) + 3u) & ~3u)
#define NWK_ALLOC_LEN   ((u8)(NWK_MAX_FRAME - (NWK_REQ_WORDS - 28u)))
/* Longest header in front of such a payload: fixed part, both IEEE addresses
 * and the auxiliary header. */
#define NWK_OWN_HDR_MAX 38u
typedef char nwkHeadRoom[(((ZB_BUF_SIZE - 8u - (NWK_MAX_FRAME - (NWK_REQ_WORDS - 28u))) & ~3u) >=
			  sizeof(zb_mscp_data_req_t) + NWK_OWN_HDR_MAX)
				 ? 1
				 : -1];

/* ---- transmission (nwk_tx.c) ------------------------------------------- */

#define NWK_TXF_SECURE       0x01 /* apply NWK security */
#define NWK_TXF_SKIP_ROUTING 0x02 /* MAC destination = NWK destination */
#define NWK_TXF_INDIRECT     0x04 /* wait for a poll, whoever the device is */

/* A frame on its way down. hdr->frameControl describes the header completely
 * except the security bit, which follows NWK_TXF_SECURE. payload points into
 * buf with room in front for MAC header, NWK header and auxiliary header and
 * SS_MIC_LEN behind. */
typedef struct {
	zb_buf_t *buf;
	u8 *payload;
	u8 len;
	u8 handle; /* APS handle (< 0xc0) or nwk_internal_handle_t */
	u8 flags;
	nwk_hdr_t hdr _attribute_aligned_(4);
} _attribute_aligned_(4) nwk_frame_t;

/* Build header, secure and hand the frame to the MAC for next hop macDst
 * (0xffff: broadcast). Indirect for a sleeping own child. Consumes f->buf;
 * every outcome, immediate or later, arrives in nwk_txDone(). The header in
 * f is finished in place: it is of no use afterwards. */
void nwk_frameTransmit(nwk_frame_t *f, u16 macDst);
/* Unicast: choose the next hop (nwk-routing.md 3; ED: the parent), add route
 * record or source route, or queue the frame and start a discovery. relayed:
 * the frame is not our own; macSrc is its previous hop. Consumes f->buf. */
void nwk_unicastSend(nwk_frame_t *f, bool relayed, u16 macSrc);
/* End of a frame. buf is consumed: turned into the NLDE confirm for an APS
 * handle of an own frame, given to the procedure of an internal handle, or
 * freed. nwkDst and macDst describe the frame. */
void nwk_txDone(zb_buf_t *buf, u8 handle, u8 status, u16 nwkDst, u16 macDst, bool own);
/* NLDE-DATA.confirm without a transmission; consumes buf. An internal handle
 * frees it (nwk-frames.md 4.1). */
void nwk_dataConfirm(zb_buf_t *buf, u8 handle, u8 status);

/* ---- own commands (nwk_cmd.c, nwk_tx.c) -------------------------------- */

/* Parse a command payload of len octets (identifier first). FALSE when too
 * short or a count exceeds it. Pointers in out refer into p. */
bool nwk_cmdParse(const u8 *p, u8 len, nwkCmd_t *out);
/* Serialise cmd into p (at least NWK_MAX_FRAME octets); returns length. */
u8 nwk_cmdBuild(u8 *p, const nwkCmd_t *cmd);
/* A header with the common rules of nwk-frames.md 2: type command, version 2,
 * own source and IEEE address, new sequence number; dstIeee may be NULL;
 * radius 0 means 2 * maxDepth. */
void nwk_cmdHdrInit(nwk_hdr_t *h, u16 dst, u8 radius, const u8 *dstIeee);
/* Allocate a frame for cmd with header h: secure follows nwk-frames.md 2
 * unless forced off. FALSE without a buffer. */
bool nwk_cmdFrame(nwk_frame_t *f, const nwk_hdr_t *h, const nwkCmd_t *cmd, u8 handle);
bool nwk_cmdNew(nwk_frame_t *f, u16 dst, u8 radius, const u8 *dstIeee, const nwkCmd_t *cmd,
		u8 handle);
bool nwk_keyUsable(void);
bool nwk_statusFrame(nwk_frame_t *f, nwk_hdr_t *h, u8 code, u16 addr);
void nwk_cmdClear(nwkCmd_t *cmd, u8 cmdId);
bool nwk_securityInUse(void); /* level, secAllFrames and a key */
/* MLME-SCAN / MLME-START requests in buf. FALSE: the MAC did not take it. */
bool nwk_macScan(zb_buf_t *buf, u32 channels, u8 type, u8 duration);
/* keepPib: beacon settings and page from the PIB, for a PAN that already runs. */
bool nwk_macStart(zb_buf_t *buf, u16 panId, u8 channel, bool keepPib);
u8 nwk_nextSeq(void);
u8 nwk_maxRadius(void); /* 2 * maxDepth */

/* ---- reception (nwk_rx.c) ---------------------------------------------- */

typedef struct {
	zb_buf_t *buf;
	u8 *frame;   /* first octet of the NWK header */
	u8 *payload; /* behind header and auxiliary header */
	u32 timestamp;
	u16 macSrc;
	u16 macDst;
	u16 macDstPan;
	u8 payloadLen;
	u8 lqi;
	s8 rssi;
	bool secured;
	bool unicast; /* MAC unicast */
	nwk_hdr_t hdr _attribute_aligned_(4);
} _attribute_aligned_(4) nwk_rx_t;

/* The hook of tl_nwkDataIndRegister, or NULL (nwk.c). */
extern nwkDataIndCb_t nwk_dataIndCb;
/* Deliver a data frame to APS; consumes rx->buf. */
void nwk_dataIndicate(nwk_rx_t *rx);
/* Act on a command addressed to this device; consumes rx->buf. */
void nwk_cmdDispatch(nwk_rx_t *rx);
/* The procedures behind nwk_cmdDispatch. Each consumes rx->buf. */
void nwk_leaveCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);     /* nwk_leave.c */
void nwk_rejoinRspCmd(nwk_rx_t *rx, const nwkCmd_t *cmd); /* nwk_join.c */
void nwk_statusCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);    /* nwk.c (ED), nwk_route.c */
void nwk_updateCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);    /* nwk_conflict.c */
#if ZB_ROUTER_ROLE
void nwk_routeReqCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);    /* nwk_route.c */
void nwk_routeReplyCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);  /* nwk_route.c */
void nwk_routeRecordCmd(nwk_rx_t *rx, const nwkCmd_t *cmd); /* nwk_route.c */
/* A link to addr is reported broken: our route to it is not used again. */
void nwk_routeLinkFailed(u16 addr);                          /* nwk_route.c */
void nwk_rejoinReqCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);    /* nwk_parent.c */
void nwk_linkStatusCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);   /* nwk_link.c */
void nwk_reportCmd(nwk_rx_t *rx, const nwkCmd_t *cmd);       /* nwk_conflict.c */
void nwk_edTimeoutReqCmd(nwk_rx_t *rx, const nwkCmd_t *cmd); /* nwk_enddev.c */
#endif
#if ZB_ED_ROLE
void nwk_edTimeoutRspCmd(nwk_rx_t *rx, const nwkCmd_t *cmd); /* nwk_enddev.c */
#endif

/* ---- broadcast (nwk_brc.c) --------------------------------------------- */

/* Own broadcast or group frame: record, send, repeat. Consumes f->buf. */
void nwk_brcSend(nwk_frame_t *f);
/* A received broadcast. FALSE: drop it (duplicate or no room), rx->buf is
 * then still the caller's. TRUE: deliver it; the relay copy, if any, has
 * been taken. */
bool nwk_brcReceive(const nwk_rx_t *rx);
/* TRUE when a record of this broadcast exists. */
bool nwk_brcKnown(u16 src, u8 seq);
void nwk_brcSecondTick(void);
/* Each starts again a timer that the pool refused. */
#if ZB_ROUTER_ROLE
void nwk_linkSecondTick(void);
#endif
void nwk_joinSecondTick(void);
void nwk_conflictSecondTick(void);
void nwk_brcClear(void);

/* ---- parent and child helpers ------------------------------------------ */

tl_zb_normal_neighbor_entry_t *nwk_parentGet(void); /* or NULL */
/* The entry of an own child (any kind) with this short address. */
tl_zb_normal_neighbor_entry_t *nwk_childGet(u16 shortAddr);
u8 nwk_lqiCost(u8 lqi);
bool nwk_neighborEvictable(void); /* a new neighbour could take a used place */
u16 nwk_nbShort(const tl_zb_normal_neighbor_entry_t *e);
void nwk_nbExt(const tl_zb_normal_neighbor_entry_t *e, u8 *ext);
tl_zb_normal_neighbor_entry_t *nwk_edChildGet(u16 shortAddr);
u8 nwk_linkCost(const tl_zb_normal_neighbor_entry_t *e); /* incoming cost */
/* LQI running average of a neighbour (nwk-tables.md 2.2). */
void nwk_neighborLqi(tl_zb_normal_neighbor_entry_t *e, u8 lqi);
/* Remove a neighbour together with its NV records and routes. */
void nwk_neighborPurge(tl_zb_normal_neighbor_entry_t *e);
/* Store the NV record of this entry (child or parent). */
void nwk_neighborStore(const tl_zb_normal_neighbor_entry_t *e);
void nwk_nvRestore(void); /* nwk-tables.md 4.4 */
/* End device timeout record of a child. */
void nwk_edTimeoutStore(const u8 *extAddr, u32 timeout);

/* ---- procedures: timers, scan results, confirms ------------------------ */

/* MLME confirms reach nwk.c, which calls by g_zbNwkCtx.state. Each takes
 * over the buffer. */
void nwk_discScanCnf(zb_buf_t *buf);      /* nwk_discovery.c */
void nwk_joinScanCnf(zb_buf_t *buf);      /* nwk_join.c: rejoin, orphan */
void nwk_formationScanCnf(zb_buf_t *buf); /* nwk_formation.c */
void nwk_formationStartCnf(zb_buf_t *buf);
void nwk_panIdStartCnf(zb_buf_t *buf); /* nwk_conflict.c */

/* nwk_txDone() for internal handles. Each takes over buf. */
void nwk_rejoinReqDone(zb_buf_t *buf, u8 status);                    /* nwk_join.c */
void nwk_leaveDone(zb_buf_t *buf, u8 handle, u8 status, u16 nwkDst); /* nwk_leave.c */
void nwk_edTimeoutReqDone(zb_buf_t *buf, u8 status);                 /* nwk_enddev.c */
void nwk_updateDone(zb_buf_t *buf, u8 status);                       /* nwk_conflict.c */
#if ZB_ROUTER_ROLE
void nwk_rejoinRspDone(zb_buf_t *buf, u8 status, u16 nwkDst); /* nwk_parent.c */
#endif

/* Abort whatever runs and stop the timers (reset, leave). */
void nwk_joinAbort(void);
#if ZB_ED_ROLE
void nwk_autoPollStart(void);    /* after own data, sleepy device */
void nwk_pollNow(void);          /* frame pending */
void nwk_parentLinkFailed(void); /* status indication 0x09 */
#endif

#if ZB_ROUTER_ROLE
/* ---- routes (nwk_route.c) ---------------------------------------------- */
void nwk_routeInit(void);
void nwk_routeSecondTick(void);
/* Next hop by source record, neighbour or routing table (nwk-routing.md 3,
 * rows 4-6); ZBI_ADDR_NONE when there is none. May add a source route to f or
 * send a route record first. */
u16 nwk_routeNextHop(nwk_frame_t *f, bool relayed, u16 macSrc);
/* Start a discovery for dst unless one runs. FALSE: no table space. */
bool nwk_routeDiscover(u16 dst, bool group);
/* MAC result of a unicast to neighbour nextHop (nwk-frames.md 5.3). */
void nwk_routeTxResult(u16 nwkSrc, u16 nwkDst, u16 nextHop, u8 status, bool sourceRouted);
/* A neighbour went stale: drop routes to or through it. */
#define nwk_routeNeighborStale(a) nwk_routeForget(a)
/* A source routed frame from src arrived (nwk-routing.md 5.4). */
void nwk_routeRecordArrived(u16 src);
bool nwk_routeUsesNeighbor(u16 shortAddr); /* protects from eviction */
void nwk_statusSend(u16 dst, u8 status, u16 addr);

/* ---- queued frames (nwk_pend.c) ---------------------------------------- */
/* Keep a unicast until the route to its destination is found. FALSE: no
 * room; f is unchanged and still the caller's. */
bool nwk_pendAdd(nwk_frame_t *f, bool relayed, u16 macSrc);
void nwk_pendRouteFound(u16 dst);
void nwk_pendRouteFailed(u16 dst);
void nwk_pendClear(void); /* own frames are confirmed */
void nwk_pendSecondTick(void);

/* ---- others ------------------------------------------------------------ */
void nwk_linkAgeOrSend(void);
void nwk_permitJoinClose(void);
void nwk_parentSecondTick(void);        /* child timeouts */
void nwk_childKeepalive(u16 shortAddr); /* data poll of a child */
/* A beacon with our PAN id and another extended PAN id. */
void nwk_panIdBeacon(u16 panId, const u8 *extPanId);
/* A beacon of a PAN with another PAN ID. */
void nwk_panIdHeard(u16 panId);
void nwk_conflictClear(void);
/* A broadcast with our source address that we did not send. Ignored in the
 * first nwkBroadcastDeliveryTime of operation. */
void nwk_localConflict(void);
#endif

/* memcpy that the compiler does not expand, for the request, confirm or
 * indication a handler takes out of its buffer: an expanded copy puts every
 * field together octet by octet, a copy in memory at the alignment of an
 * aligned(4) local is read by words. The symbol prefix is for the host tests. */
#define NWK_STR2(x) #x
#define NWK_STR(x)  NWK_STR2(x)
extern void *nwk_load(void *d, const void *s,
		      __SIZE_TYPE__ n) __asm__(NWK_STR(__USER_LABEL_PREFIX__) "memcpy");

/* The neighbour after e, the first one for NULL. */
tl_zb_normal_neighbor_entry_t *nwk_nbNext(const tl_zb_normal_neighbor_entry_t *e);
void nwk_timerStop(ev_timer_event_t *t);
void nwk_timerStart(ev_timer_event_t *t, ev_timer_callback_t cb, u32 ms);
#endif /* NWK_INT_H */
