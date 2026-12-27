/* SPDX-License-Identifier: Apache-2.0 */
/* Internal to APS. Files:
 *   aps.c        init, counters, handles, tick, second-clock stop
 *   aps_tx.c     data requests, transmission cache, confirms, commands
 *   aps_rx.c     indications, acknowledgements, duplicates, group delivery
 *   aps_frag.c   fragmentation, both directions
 *   aps_bind.c   binding table and its persistence
 *   aps_intrp.c  inter-PAN
 *
 * Who defines what. aps.c: init, the SDK symbols of aps.md 1 that concern the
 * AIB and counters, aps_handleAlloc, aps_secondTick. aps_tx.c: the data
 * request, aps_nwkSend, aps_confirm, aps_nwk_data_confirm_cb, aps_hdrBuild,
 * aps_cmdFrameBuild, aps_cmdSend, aps_relaySend, aps_tx*. aps_rx.c:
 * aps_nwk_data_indication_cb, aps_hdrParse, aps_ackSend, aps_rxInit,
 * aps_dup*. aps_frag.c: aps_frag*. aps_bind.c: the binding table and its SDK
 * symbols. aps_intrp.c: aps_interPanSend, aps_interPanDataIndCb. */
#ifndef APS_INT_H
#define APS_INT_H

#include "zbi.h"
#include "aps_api.h"
#include "aps_stackUse.h"
#include "aps_if.h"
#include "nwk_if.h"

#define APS_FC_TYPE(fc)        ((fc) & 3)
#define APS_FC_DATA            0
#define APS_FC_CMD             1
#define APS_FC_ACK             2
#define APS_FC_INTERPAN        3
#define APS_FC_DELIVERY(fc)    (((fc) >> 2) & 3)
#define APS_DELIVERY_UNICAST   0
#define APS_DELIVERY_BROADCAST 2
#define APS_DELIVERY_GROUP     3
#define APS_FC_ACKFMT          0x10
#define APS_FC_SECURITY        0x20
#define APS_FC_ACKREQ          0x40
#define APS_FC_EXT             0x80

#define APS_FRAG_NONE  0
#define APS_FRAG_FIRST 1
#define APS_FRAG_PART  2

typedef struct {
	uint8_t fc;
	uint8_t dstEp;
	uint16_t group;
	uint16_t cluster;
	uint16_t profile;
	uint8_t srcEp;
	uint8_t counter;
	uint8_t extFc;
	uint8_t block;
	uint8_t ackBits;
	uint8_t hdrLen; /* up to the auxiliary header */
} _attribute_aligned_(4) aps_hdr_t;

/* FALSE when len is shorter than the frame control announces. */
bool aps_hdrParse(aps_hdr_t *h, const uint8_t *p, uint8_t len);
uint8_t aps_hdrBuild(uint8_t *p, const aps_hdr_t *h);

aps_tx_cache_list_t *aps_txGet(uint8_t handle); /* active entry, or NULL */
uint8_t aps_handleAlloc(void);                  /* 0x00..0x3f, not in use */
/* Hand an APDU in buf to NWK. apdu lies in buf with headroom. Consumes buf;
 * aps_nwk_data_confirm_cb follows with handle. */
void aps_nwkSend(zb_buf_t *buf, uint8_t *apdu, uint8_t len, uint16_t dst, uint8_t dstMode, uint8_t radius, bool nwkSecure,
		 bool discoverRoute, bool skipRouting, uint8_t handle);
void aps_reqConfirm(const aps_data_req_t *req, uint8_t status);
void aps_confirm(const apsdeDataConf_t *cnf, uint8_t status);
void aps_cnfFill(apsdeDataConf_t *cnf, const aps_data_req_t *req);

/* Acknowledgement received (aps.md 6.5). */
void aps_txAckReceived(uint16_t src, const aps_hdr_t *h);
void aps_txTick(void);
bool aps_txPending(void);
void aps_txInit(void);

void aps_dupTick(void);
bool aps_dupPending(void);
void aps_rxInit(void);
/* Acknowledge a received data frame; bitfield and block for fragments. */
bool aps_ackSend(const aps_data_ind_t *ind, const aps_hdr_t *h, bool secured, bool nwkSecured,
		 uint8_t block, uint8_t ackBits);

void aps_fragInit(void);
/* A block; buf holds the indication and is consumed. */
void aps_fragReceive(zb_buf_t *buf, const aps_data_ind_t *ind, const aps_hdr_t *h, bool secured,
		     bool nwkSecured);
/* Acknowledgement of a block; FALSE when it is not for the running send. */
bool aps_fragAck(uint16_t src, const aps_hdr_t *h);
/* NWK confirm of a block; FALSE when the handle is not a block's. */
bool aps_fragNwkConfirm(uint8_t handle, uint8_t status);

void aps_bindInit(void);

/* TRUE when a joined device addresses itself, by either address. */
bool aps_dstIsSelf(uint8_t dstMode, const aps_address_t *addr);
/* The indication of a request that this device sends to itself. The caller sets
 * asdu. */
void aps_selfInd(aps_data_ind_t *ind, const aps_data_req_t *req, uint8_t dstEp, uint8_t counter, uint16_t len);
void aps_interPanSend(zb_buf_t *buf); /* buf: aps_data_req_t */
/* NWK confirm of an inter-PAN frame; FALSE when the handle is none. */
bool aps_interPanConfirm(uint8_t handle, uint8_t status);

#endif /* APS_INT_H */
