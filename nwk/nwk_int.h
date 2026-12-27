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
 *   nwk.c        g_zbNwkCtx, zb_NwkInit, zb_NwkTaskProc,
 *                is_device_factory_new, zb_nwkDataIndRegister, reset request,
 *                reset/scan/start/sync-loss confirm handlers,
 *                zb_NwkNlmeNwkStatusInd, zb_NwkStochasticAddrCal,
 *                nwk_secondTick, nwk_statusCmd (end device only)
 *   nwk_hdr.c    getNwkHdrSize, nwkHdrParse, nwkHdrBuilder
 *   nwk_cmd.c    nwk_cmdParse, nwk_cmdBuild, nwk_cmdHdrInit, nwk_cmdFrame,
 *                nwk_securityInUse, nwk_nextSeq, nwk_maxRadius
 *   nwk_addr_map.c  zb_NwkAddrMap*, zb_idxBy*, zb_ExtAddr*,
 *                zb_ShortAddrByExtAddr, zb_shortAddrByIdx,
 *                zb_address_ieee_by_short, zb_addrMappingForBind
 *   nwk_neighbor.c  zb_Neighbor*, zb_AdditionNeighbor*, nwk_neTblGetBy*,
 *                zb_nwkNeighborDeleteByAddrmapIdx, zb_neighborFrameCntReset,
 *                zb_allChildNodesRemove, zb_childNodesListGet, nwk_parentGet,
 *                nwk_childGet, nwk_linkCost, nwk_neighborLqi,
 *                nwk_neighborPurge, nwk_neighborAuthenticated, nwk_childDrop,
 *                nwk_deviceForget
 *   nwk_nv.c     nwk_nodeAddrInfo*, nwk_parentNodeInfoStore,
 *                nwk_bindAddrInfo*, nwk_neighborStore, nwk_nvRestore,
 *                nwk_edTimeoutStore
 *   nwk_tx.c     NLDE-DATA request handler, nwk_interPanDataReq,
 *                nwk_frameTransmit, nwk_unicastSend, nwk_txDone,
 *                nwk_dataConfirm, MCPS confirm handler,
 *                zb_edBrcDataSkipParentSet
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
 *   nwk_link.c   zb_NwkLinkStatus*, zb_NwkSendLinkStatus,
 *                nwk_linkStatusCmd, nwk_linkAgeOrSend
 *   nwk_route.c  route discovery request handler, route commands, nwk_route*,
 *                nwk_statusCmd (router roles), nwk_statusSend,
 *                zb_NwkSendNwkStatusCmd, nwk_routeForget,
 *                nwk_routeRecordForget
 *   nwk_brc.c    nwk_brc*
 *   nwk_pend.c   nwk_pend*
 *   nwk_conflict.c  zb_NwkAddrConflict*, zb_NwkStatusAddrConflictInd,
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
 * front of the headers. NWK_ALLOC_LEN is the size to give ZB_BUF_INITIAL_ALLOC
 * for an internally built payload: the larger the request is in this build, the
 * later the payload starts. 28 is the request of a packed build, in words. */
#define NWK_REQ_WORDS   ((sizeof(zb_mscp_data_req_t) + 3u) & ~3u)
#define NWK_ALLOC_LEN   ((uint8_t)(NWK_MAX_FRAME - (NWK_REQ_WORDS - 28u)))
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
	uint8_t *payload;
	uint8_t len;
	uint8_t handle; /* APS handle (< 0xc0) or nwk_internal_handle_t */
	uint8_t flags;
	nwk_hdr_t hdr _attribute_aligned_(4);
} _attribute_aligned_(4) nwk_frame_t;

/* Build header, secure and hand the frame to the MAC for next hop macDst
 * (0xffff: broadcast). Indirect for a sleeping own child. Consumes f->buf;
 * every outcome, immediate or later, arrives in nwk_txDone(). The header in
 * f is finished in place: it is of no use afterwards. */
void nwk_frameTransmit(nwk_frame_t *f, uint16_t macDst);
/* Unicast: choose the next hop (nwk-routing.md 3; ED: the parent), add route
 * record or source route, or queue the frame and start a discovery. relayed:
 * the frame is not our own; macSrc is its previous hop. Consumes f->buf. */
void nwk_unicastSend(nwk_frame_t *f, bool relayed, uint16_t macSrc);
/* End of a frame. buf is consumed: turned into the NLDE confirm for an APS
 * handle of an own frame, given to the procedure of an internal handle, or
 * freed. nwkDst and macDst describe the frame. */
void nwk_txDone(zb_buf_t *buf, uint8_t handle, uint8_t status, uint16_t nwkDst, uint16_t macDst, bool own);
/* NLDE-DATA.confirm without a transmission; consumes buf. An internal handle
 * frees it (nwk-frames.md 4.1). */
void nwk_dataConfirm(zb_buf_t *buf, uint8_t handle, uint8_t status);

/* ---- own commands (nwk_cmd.c, nwk_tx.c) -------------------------------- */

/* Parse a command payload of len octets (identifier first). FALSE when too
 * short or a count exceeds it. Pointers in out refer into p. */
bool nwk_cmdParse(const uint8_t *p, uint8_t len, nwkCmd_t *out);
/* Serialise cmd into p (at least NWK_MAX_FRAME octets); returns length. */
uint8_t nwk_cmdBuild(uint8_t *p, const nwkCmd_t *cmd);
/* A header with the common rules of nwk-frames.md 2: type command, version 2,
 * own source and IEEE address, new sequence number; dstIeee may be NULL;
 * radius 0 means 2 * maxDepth. */
void nwk_cmdHdrInit(nwk_hdr_t *h, uint16_t dst, uint8_t radius, const uint8_t *dstIeee);
/* Allocate a frame for cmd with header h: secure follows nwk-frames.md 2
 * unless forced off. FALSE without a buffer. */
bool nwk_cmdFrame(nwk_frame_t *f, const nwk_hdr_t *h, const nwkCmd_t *cmd, uint8_t handle);
bool nwk_cmdNew(nwk_frame_t *f, uint16_t dst, uint8_t radius, const uint8_t *dstIeee, const nwkCmd_t *cmd,
		uint8_t handle);
bool nwk_keyUsable(void);
bool nwk_statusFrame(nwk_frame_t *f, nwk_hdr_t *h, uint8_t code, uint16_t addr);
void nwk_cmdClear(nwkCmd_t *cmd, uint8_t cmdId);
bool nwk_securityInUse(void); /* level, secAllFrames and a key */
/* MLME-SCAN / MLME-START requests in buf. FALSE: the MAC did not take it. */
bool nwk_macScan(zb_buf_t *buf, uint32_t channels, uint8_t type, uint8_t duration);
/* keepPib: beacon settings and page from the PIB, for a PAN that already runs. */
bool nwk_macStart(zb_buf_t *buf, uint16_t panId, uint8_t channel, bool keepPib);
uint8_t nwk_nextSeq(void);
uint8_t nwk_maxRadius(void); /* 2 * maxDepth */

/* ---- reception (nwk_rx.c) ---------------------------------------------- */

typedef struct {
	zb_buf_t *buf;
	uint8_t *frame;   /* first octet of the NWK header */
	uint8_t *payload; /* behind header and auxiliary header */
	uint32_t timestamp;
	uint16_t macSrc;
	uint16_t macDst;
	uint16_t macDstPan;
	uint8_t payloadLen;
	uint8_t lqi;
	int8_t rssi;
	bool secured;
	bool unicast; /* MAC unicast */
	nwk_hdr_t hdr _attribute_aligned_(4);
} _attribute_aligned_(4) nwk_rx_t;

/* The hook of zb_nwkDataIndRegister, or NULL (nwk.c). */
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
void nwk_routeLinkFailed(uint16_t addr);                          /* nwk_route.c */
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
bool nwk_brcKnown(uint16_t src, uint8_t seq);
void nwk_brcSecondTick(void);
/* Each starts again a timer that the pool refused. */
#if ZB_ROUTER_ROLE
void nwk_linkSecondTick(void);
#endif
void nwk_joinSecondTick(void);
void nwk_conflictSecondTick(void);
void nwk_brcClear(void);

/* ---- parent and child helpers ------------------------------------------ */

zb_normal_neighbor_entry_t *nwk_parentGet(void); /* or NULL */
/* The entry of an own child (any kind) with this short address. */
zb_normal_neighbor_entry_t *nwk_childGet(uint16_t shortAddr);
uint8_t nwk_lqiCost(uint8_t lqi);
bool nwk_neighborEvictable(void); /* a new neighbour could take a used place */
uint16_t nwk_nbShort(const zb_normal_neighbor_entry_t *e);
void nwk_nbExt(const zb_normal_neighbor_entry_t *e, uint8_t *ext);
zb_normal_neighbor_entry_t *nwk_edChildGet(uint16_t shortAddr);
uint8_t nwk_linkCost(const zb_normal_neighbor_entry_t *e); /* incoming cost */
/* LQI running average of a neighbour (nwk-tables.md 2.2). */
void nwk_neighborLqi(zb_normal_neighbor_entry_t *e, uint8_t lqi);
/* Remove a neighbour together with its NV records and routes. */
void nwk_neighborPurge(zb_normal_neighbor_entry_t *e);
/* Store the NV record of this entry (child or parent). */
void nwk_neighborStore(const zb_normal_neighbor_entry_t *e);
void nwk_nvRestore(void); /* nwk-tables.md 4.4 */
/* End device timeout record of a child. */
void nwk_edTimeoutStore(const uint8_t *extAddr, uint32_t timeout);

/* ---- procedures: timers, scan results, confirms ------------------------ */

/* MLME confirms reach nwk.c, which calls by g_zbNwkCtx.state. Each takes
 * over the buffer. */
void nwk_discScanCnf(zb_buf_t *buf);      /* nwk_discovery.c */
void nwk_joinScanCnf(zb_buf_t *buf);      /* nwk_join.c: rejoin, orphan */
void nwk_formationScanCnf(zb_buf_t *buf); /* nwk_formation.c */
void nwk_formationStartCnf(zb_buf_t *buf);
void nwk_panIdStartCnf(zb_buf_t *buf); /* nwk_conflict.c */

/* nwk_txDone() for internal handles. Each takes over buf. */
void nwk_rejoinReqDone(zb_buf_t *buf, uint8_t status);                    /* nwk_join.c */
void nwk_leaveDone(zb_buf_t *buf, uint8_t handle, uint8_t status, uint16_t nwkDst); /* nwk_leave.c */
void nwk_edTimeoutReqDone(zb_buf_t *buf, uint8_t status);                 /* nwk_enddev.c */
void nwk_updateDone(zb_buf_t *buf, uint8_t status);                       /* nwk_conflict.c */
#if ZB_ROUTER_ROLE
void nwk_rejoinRspDone(zb_buf_t *buf, uint8_t status, uint16_t nwkDst); /* nwk_parent.c */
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
uint16_t nwk_routeNextHop(nwk_frame_t *f, bool relayed, uint16_t macSrc);
/* Start a discovery for dst unless one runs. FALSE: no table space. */
bool nwk_routeDiscover(uint16_t dst, bool group);
/* MAC result of a unicast to neighbour nextHop (nwk-frames.md 5.3). */
void nwk_routeTxResult(uint16_t nwkSrc, uint16_t nwkDst, uint16_t nextHop, uint8_t status, bool sourceRouted);
/* A neighbour went stale: drop routes to or through it. */
#define nwk_routeNeighborStale(a) nwk_routeForget(a)
/* A source routed frame from src arrived (nwk-routing.md 5.4). */
void nwk_routeRecordArrived(uint16_t src);
bool nwk_routeUsesNeighbor(uint16_t shortAddr); /* protects from eviction */
void nwk_statusSend(uint16_t dst, uint8_t status, uint16_t addr);

/* ---- queued frames (nwk_pend.c) ---------------------------------------- */
/* Keep a unicast until the route to its destination is found. FALSE: no
 * room; f is unchanged and still the caller's. */
bool nwk_pendAdd(nwk_frame_t *f, bool relayed, uint16_t macSrc);
void nwk_pendRouteFound(uint16_t dst);
void nwk_pendRouteFailed(uint16_t dst);
void nwk_pendClear(void); /* own frames are confirmed */
void nwk_pendSecondTick(void);

/* ---- others ------------------------------------------------------------ */
void nwk_linkAgeOrSend(void);
void nwk_permitJoinClose(void);
void nwk_parentSecondTick(void);        /* child timeouts */
void nwk_childKeepalive(uint16_t shortAddr); /* data poll of a child */
/* A beacon with our PAN id and another extended PAN id. */
void nwk_panIdBeacon(uint16_t panId, const uint8_t *extPanId);
/* A beacon of a PAN with another PAN ID. */
void nwk_panIdHeard(uint16_t panId);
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
zb_normal_neighbor_entry_t *nwk_nbNext(const zb_normal_neighbor_entry_t *e);
void nwk_timerStop(ev_timer_event_t *t);
void nwk_timerStart(ev_timer_event_t *t, ev_timer_callback_t cb, uint32_t ms);
#endif /* NWK_INT_H */
