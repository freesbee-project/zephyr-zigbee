/* SPDX-License-Identifier: Apache-2.0 */
/* Internal to the MAC. Files:
 *   mac.c          g_zbMacCtx, init/reset, task procedure, application hooks
 *   mac_frame.c    header parsing and building, receive filter (RAM code)
 *   mac_tx.c       transmit queue, CSMA-CA, acknowledgement, completion
 *   mac_rx.c       receive interrupt hand-over, main-context dispatch
 *   mac_data.c     MCPS-DATA, poll (child), beacons in both directions
 *   mac_mlme.c     scan, start, reset, association, disassociation, orphan
 *   mac_indirect.c transactions of sleeping children (router, coordinator)
 * All section numbers are those of docs/spec/mac.md.
 *
 * Who defines what (SDK symbols and the functions below):
 *   mac.c          g_zbMacCtx, macAppIndCb, mac_appIndCbRegister,
 *                  zb_MacInit (calls mac_trxInit and every mac_*Init),
 *                  zb_MacReset, zb_MacChannelSet, zb_MacTaskProc
 *                  (one ZB_Q_NWK2MAC message to mac_*Req / mac_*Rsp, then
 *                  mac_txPoll, mac_dataPoll, mac_mlmePoll), mac_txDone
 *                  (dispatch by kind)
 *   mac_frame.c    mac_hdrParse, mac_hdrWrite, zb_MacHdrSize,
 *                  zb_macDataFilter
 *   mac_tx.c       mac_txEnqueue, mac_txBusy, mac_txInit, mac_txPoll,
 *                  mac_txAckReceived, mac_txAckAwaited, mac_rxStateUpdate,
 *                  mac_cmdFrameGet, mac_cmdFrameRelease, mac_cmdSend,
 *                  mac_trxInit, mac_trigger_tx, mac_getTrxState,
 *                  zb_MacStateBusy, zb_macDataSendHandler
 *   mac_rx.c       zb_macDataRecvHandler and the main-context dispatch to
 *                  mac_rx*
 *   mac_data.c     zb_MacMcpsDataRequestProc, mac_beaconRequestSend and
 *                  every function of the data and polling section below
 *   mac_mlme.c     every function of the management section below
 *   mac_indirect.c every function of the indirect section below,
 *                  mac_rxDataReq, zb_MacPendingDataCheck, mac_secondTick */
#ifndef MAC_INT_H
#define MAC_INT_H

#include "zbi.h"
#include "mac_if.h"
#include "mac_phy.h"
#include "mac_trx_api.h"

#define MAC_MAX_FRAME 125 /* without check sequence */

/* A parsed header. Addresses are copied out of the frame. */
typedef struct {
	uint16_t fcf;
	uint16_t dstPan;
	uint16_t srcPan; /* dstPan when compressed */
	uint8_t seq;
	uint8_t len; /* header length */
	zb_addr_t dst;
	zb_addr_t src;
	uint8_t dstMode;
	uint8_t srcMode;
} _attribute_aligned_(4) mac_hdr_t;

#define MAC_FCF_TYPE(f)    ((f) & 7)
#define MAC_FCF_SEC        0x0008
#define MAC_FCF_PENDING    0x0010
#define MAC_FCF_ACKREQ     0x0020
#define MAC_FCF_COMPRESS   0x0040
#define MAC_FCF_DSTMODE(f) (((f) >> 10) & 3)
#define MAC_FCF_VERSION(f) (((f) >> 12) & 3)
#define MAC_FCF_SRCMODE(f) (((f) >> 14) & 3)

/* FALSE when the header does not fit in len octets (len without FCS). */
bool mac_hdrParse(mac_hdr_t *h, const uint8_t *frame, uint8_t len);
/* Writes a header of our own: the address modes come from fcf, the source is
 * the own address, dst NULL is the broadcast short address. Returns the length. */
uint8_t mac_hdrWrite(uint8_t *out, uint16_t fcf, uint8_t seq, uint16_t dstPan, uint16_t srcPan, const addr_t *dst);

/* ---- transmission (mac_tx.c) ------------------------------------------- */

/* What the completion of a queued frame has to do. */
typedef enum {
	MAC_TXK_DATA,       /* MCPS-DATA.confirm in buf */
	MAC_TXK_BEACON_REQ, /* scan or stand-alone beacon request */
	MAC_TXK_ORPHAN_REQ,
	MAC_TXK_ASSOC_REQ,  /* buf: the association request */
	MAC_TXK_ASSOC_POLL, /* data request of a joining device */
	MAC_TXK_ASSOC_RSP,  /* indirect only */
	MAC_TXK_ORPHAN_RSP, /* buf: the orphan response */
	MAC_TXK_POLL,       /* buf: the poll request */
	MAC_TXK_REALIGN,    /* broadcast realignment before MLME-START */
	MAC_TXK_DISASSOC,
	MAC_TXK_BEACON
} mac_txKind_e;

typedef struct mac_trans_s mac_trans_t; /* indirect transaction */

typedef struct {
	uint8_t *frame;          /* header and payload, no FCS */
	zb_buf_t *buf;      /* owning buffer, may be NULL */
	mac_trans_t *trans; /* NULL for a direct frame */
	uint8_t len;
	uint8_t kind; /* mac_txKind_e */
} _attribute_aligned_(4) mac_txFrame_t;

/* Queue a frame; sequence number and acknowledgement request are read from
 * the frame. MAC_SUCCESS, MAC_STA_NO_RESOURCES or MAC_STA_FRAME_TOO_LONG;
 * on failure nothing is queued and no completion follows. Transmission
 * starts in a later task, so completion never happens inside the call. */
uint8_t mac_txEnqueue(const mac_txFrame_t *f);
/* Completion, in main context, implemented by mac.c which dispatches by
 * kind. status: mac.md 5.3. rssi: of the acknowledgement or -110. */
void mac_txDone(const mac_txFrame_t *f, uint8_t status, int8_t rssi);
bool mac_txBusy(void);     /* a frame in progress or the queue not empty */
bool mac_txInFlight(void); /* a frame taken from the queue is not complete */
void mac_txInit(void);
void mac_txPoll(void); /* due timeouts; called from zb_MacTaskProc */
/* Interrupt context, from the receive interrupt. */
void mac_txAckReceived(uint8_t seq, bool pending, int8_t rssi);
bool mac_txAckAwaited(void);
/* Receiver on or off according to PIB, scan, waits and windows. */
void mac_rxStateUpdate(void);

/* The reserved frame buffer for MAC commands and beacons
 * (g_zbMacCtx.txRawDataBuf). NULL while occupied. */
uint8_t *mac_cmdFrameGet(void);
void mac_cmdFrameRelease(void);
/* Builds a command or beacon in the command buffer and queues it. */
uint8_t mac_cmdSend(uint16_t fcf, uint16_t dstPan, uint16_t srcPan, const addr_t *dst, const uint8_t *payload, uint8_t len,
	       uint8_t kind, zb_buf_t *buf);

/* ---- receive (mac_rx.c, mac_data.c, mac_mlme.c) ------------------------ */

/* A received frame in main context. The handler owns buf. */
typedef struct {
	zb_buf_t *buf;
	uint8_t *frame; /* first octet of the MAC header */
	uint8_t *payload;
	uint32_t timestamp;
	mac_hdr_t hdr;
	uint8_t payloadLen;
	uint8_t lqi;
	int8_t rssi;
} _attribute_aligned_(4) mac_rxFrame_t;

void mac_rxData(mac_rxFrame_t *rx);        /* mac_data.c */
void mac_rxBeacon(mac_rxFrame_t *rx);      /* mac_data.c */
void mac_rxBeaconReq(mac_rxFrame_t *rx);   /* mac_data.c, router roles */
void mac_rxAssocReq(mac_rxFrame_t *rx);    /* mac_mlme.c, router roles */
void mac_rxAssocRsp(mac_rxFrame_t *rx);    /* mac_mlme.c */
void mac_rxDisassoc(mac_rxFrame_t *rx);    /* mac_mlme.c */
void mac_rxDataReq(mac_rxFrame_t *rx);     /* mac_indirect.c */
void mac_rxPanConflict(mac_rxFrame_t *rx); /* mac_mlme.c, coordinator */
void mac_rxOrphan(mac_rxFrame_t *rx);      /* mac_mlme.c */
void mac_rxRealign(mac_rxFrame_t *rx);     /* mac_mlme.c */

/* ---- data service and polling (mac_data.c) ----------------------------- */
void mac_dataConfirm(zb_buf_t *buf, uint8_t status, int8_t rssi);
void mac_pollReq(zb_buf_t *buf);
void mac_pollDone(zb_buf_t *buf, uint8_t status);
/* Post-poll receive window (7.2). */
void mac_pollWindowOpen(void);
void mac_pollWindowClose(void);
void mac_beaconDone(uint8_t status);
void mac_dataInit(void);
void mac_frameTotalWaitUpdate(void);
void mac_dataPoll(void); /* window and beacon timeouts */

/* ---- management (mac_mlme.c) ------------------------------------------- */
void mac_scanReq(zb_buf_t *buf);
void mac_startReq(zb_buf_t *buf);
void mac_resetReq(zb_buf_t *buf);
void mac_assocReq(zb_buf_t *buf);
void mac_assocRsp(zb_buf_t *buf);
void mac_disassocReq(zb_buf_t *buf);
void mac_orphanRsp(zb_buf_t *buf);
/* Completion of the command kinds owned by mac_mlme.c. */
void mac_mlmeTxDone(const mac_txFrame_t *f, uint8_t status);
bool mac_mlmeScanning(void);
bool mac_mlmeAssocRxOn(void);         /* waiting for the association response */
bool mac_mlmeAssocAwaitingData(void); /* 4.2: drop other commands */
/* A beacon was accepted; TRUE while a scan counts it. */
void mac_mlmeBeaconSeen(void);
void mac_mlmeInit(void);
void mac_mlmePoll(void); /* scan and association timers */

/* ---- indirect queue (mac_indirect.c, router roles) --------------------- */
#if ZB_ROUTER_ROLE
/* Takes a copy of the frame. MAC_SUCCESS or MAC_STA_TRANSACTION_OVERFLOW.
 * The confirm is that of f->kind, delivered through mac_txDone. */
uint8_t mac_indirectAdd(const mac_txFrame_t *f, uint8_t addrMode, const uint8_t *addr);
/* Completion of a frame with trans set; removes or keeps the transaction and
 * returns TRUE when f must now be confirmed. */
bool mac_indirectTxDone(const mac_txFrame_t *f, uint8_t status);
void mac_indirectInit(void);
#endif

#endif /* MAC_INT_H */
