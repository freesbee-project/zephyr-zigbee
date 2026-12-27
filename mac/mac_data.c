/* SPDX-License-Identifier: Apache-2.0 */
/* MCPS-DATA, polling (child side) and beacons in both directions (mac.md 6, 7,
 * 11). Indirect transactions of parents are in mac_indirect.c. */
#include "zbi.h"
#include "mac_int.h"
#include "ev.h"
#include "ev_timer.h"
#include "random.h"
#include "aps_api.h"
#include "nwk_ctx.h"
#include "nwk_neighbor.h"

/* Confirmed-but-not-deliverable primitives are retried through the task queue. */
#define MAC_RSSI_NONE        (-110) /* mac.md 5.3 */
#define BEACON_TRIES         3      /* mac.md 11.2 */
#define BEACON_DELAY_MIN_MS  1
#define BEACON_DELAY_SPAN_MS 21
#define BEACON_PAYLOAD_LEN   15  /* mac.md 11.1 */
#define BEACON_HDR_FIELDS    4   /* superframe, GTS, pending spec */
#define ZB_PHY_FRAME_SYMBOLS 296 /* ZB_PHY_MAX_FRAME_DURATION */
#define WAIT_TIME_LIMIT      0xffffu
#define BEACON_ORDER_OFF     15 /* mac.md 3.5: beacon order and SO 15 */

/* Window after a poll (7.2) and the beacon delay (11.2): software timers, so
 * that they do not depend on the main loop's pace. */
static ev_timer_event_t windowEvt;
static ev_timer_event_t beaconEvt;
static bool beaconDue;    /* a beacon waits for the command buffer */
static bool beaconReqDue; /* so does a stand-alone beacon request */

/* ---- helpers ------------------------------------------------------------ */

static void copyAddr(addr_t *a, uint8_t mode, const zb_addr_t *s)
{
	a->addrMode = mode;
	if (mode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		a->addr.shortAddr = s->shortAddr;
	} else if (mode == ZB_ADDR_64BIT_DEV) {
		memcpy(a->addr.extAddr, s->extAddr, sizeof(addrExt_t));
	}
}

/* Destination as the MAC confirm reports it (mac.md 6.2). */
static uint16_t confirmDst(uint8_t mode, uint16_t shortAddr)
{
	if (mode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		return shortAddr;
	}
	if (mode == ZB_ADDR_64BIT_DEV) {
		return MAC_ADDR_USE_EXT;
	}
	return MAC_SHORT_ADDR_NONE;
}

/* Posts a confirm; on overflow the buffer stays with us, so it is retried
 * through the task queue (the primitive stays in hdr.id). zb_TaskPost
 * releases it if that overflows too. */
static void postCnf(uint8_t prim, zb_buf_t *buf);

static void retryCnf(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;

	postCnf(buf->hdr.id, buf);
}

static void postCnf(uint8_t prim, zb_buf_t *buf)
{
	if (zb_PrimitivePost(ZB_Q_MAC2NWK, prim, buf) != ZB_RET_OK) {
		zb_TaskPost(retryCnf, buf);
	}
}

/* Writes the MCPS-DATA.confirm over the request and posts it. All values come
 * from the caller, so the frame in the buffer may be overwritten. */
static void dataConfirmFields(zb_buf_t *buf, uint8_t handle, uint8_t *msdu, uint16_t macDst, uint8_t status, int8_t rssi)
{
	zb_mscp_data_conf_t c;

	buf->hdr.rssi = rssi;
	buf->hdr.macTxFifo = 0;
	memset(&c, 0, sizeof c);
	c.msdu = msdu;
	c.msduHandle = handle;
	c.status = status;
	c.macDstAddr = macDst;
	c.rssi = rssi;
	c.lqi = rf_getLqi(rssi);
	memcpy(buf->buf, &c, sizeof c);
	postCnf(MAC_MCPS_DATA_CNF, buf);
}

/* ---- MCPS-DATA.request (mac.md 6.1) -------------------------------------- */

void zb_MacMcpsDataRequestProc(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	/* The request lies at offset 0 and is overwritten by the header below,
	 * so every field is read first. */
	zb_mscp_data_req_t req;
	uint16_t fcf;
	uint16_t cnfDst = MAC_SHORT_ADDR_NONE;
	uint8_t dstMode;
	uint8_t hdrBuf[MAC_MAX_HDR_LEN];
	uint8_t *frame;
	uint32_t off;
	uint8_t hl, len, status;
	uint8_t ack, compress, bcast;
	mac_txFrame_t f;

	memcpy(&req, buf->buf, sizeof req);
	status = MAC_STA_INVALID_PARAMETER;
	if (req.dstAddr.addrMode > ZB_ADDR_64BIT_DEV ||
	    req.dstAddr.addrMode == ZB_ADDR_16BIT_GROUP ||
	    req.srcAddr.addrMode > ZB_ADDR_64BIT_DEV ||
	    req.srcAddr.addrMode == ZB_ADDR_16BIT_GROUP) {
		goto reject;
	}

	bcast = req.dstAddr.addrMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST &&
		req.dstAddr.addr.shortAddr == MAC_SHORT_ADDR_BROADCAST;
	ack = (req.txOptions & MAC_TX_OPTION_ACKNOWLEDGED_BIT) != 0 && !bcast;
	compress = req.dstAddr.addrMode != ZB_ADDR_NO_ADDR &&
		   req.srcAddr.addrMode != ZB_ADDR_NO_ADDR && req.dstPanId == g_zbMacPib.panId;

	dstMode = req.dstAddr.addrMode;
	fcf = MAC_FRAME_TYPE_DATA | (ack ? MAC_FCF_ACKREQ : 0) | (compress ? MAC_FCF_COMPRESS : 0) |
	      ((uint16_t)dstMode << 10) | ((uint16_t)req.srcAddr.addrMode << 14);
	cnfDst = confirmDst(dstMode, req.dstAddr.addr.shortAddr);
	hl = mac_hdrWrite(hdrBuf, fcf, ZB_MAC_DSN(), req.dstPanId, g_zbMacPib.panId, &req.dstAddr);
	len = (uint8_t)(hl + req.msduLength);
	if (len > MAC_MAX_FRAME) {
		status = MAC_STA_FRAME_TOO_LONG;
		goto reject;
	}
	/* The header goes in front of the payload, inside the buffer. */
	if (req.msdu == NULL) {
		goto reject;
	}
	off = (uint32_t)(req.msdu - buf->buf);
	if (off < hl || off + req.msduLength + 2 > ZB_BUF_SIZE) {
		goto reject;
	}
	frame = buf->buf + off - hl;
	memcpy(frame, hdrBuf, hl);
	ZB_INC_MAC_DSN();

	if (dstMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		if (bcast) {
			ZBI_DIAG(macTxBcast);
		} else {
			ZBI_DIAG(macTxUcast);
		}
	}

	/* What the confirm needs, kept in the header of the buffer (see
	 * mac_dataConfirm). */
	buf->hdr.handle = req.msduHandle;
	buf->hdr.id = (uint8_t)(frame - buf->buf);
	buf->hdr.macTxFifo = 1;

	f.frame = frame;
	f.len = len;
	f.kind = MAC_TXK_DATA;
	f.buf = buf;
	f.trans = NULL;

#if ZB_ROUTER_ROLE
	if ((req.txOptions & MAC_TX_OPTION_INDIRECT_TRANSMISSION_BIT) && !bcast &&
	    (dstMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST || dstMode == ZB_ADDR_64BIT_DEV)) {
		/* Kept by the indirect queue; the confirm comes at its completion,
		 * in this buffer. */
		status = mac_indirectAdd(&f, dstMode, (const uint8_t *)&req.dstAddr.addr);
	} else
#endif
	{
		status = mac_txEnqueue(&f);
	}
	if (status != MAC_SUCCESS) {
		mac_dataConfirm(buf, status, MAC_RSSI_NONE);
	}
	return;

reject:
	dataConfirmFields(buf, req.msduHandle, req.msdu, cnfDst, status, MAC_RSSI_NONE);
}

/* Completion of a data frame, main context, from mac_txDone. Also used by the
 * indirect queue. The frame is still in the buffer; the header tells where. */
void mac_dataConfirm(zb_buf_t *buf, uint8_t status, int8_t rssi)
{
	uint8_t handle = buf->hdr.handle;
	uint32_t off = buf->hdr.id;
	uint8_t *frame = buf->buf + off;
	/* Our own header: the short destination lies behind the PAN identifier. */
	uint16_t fcf = zbi_get16(frame);

	dataConfirmFields(buf, handle, frame + zb_MacHdrSize(fcf),
			  confirmDst((uint8_t)MAC_FCF_DSTMODE(fcf), zbi_get16(frame + 5)), status, rssi);
}

/* ---- polling, child side (mac.md 7) -------------------------------------- */

/* Ends the receive window; caller has already decided it is over. */
static void windowEnd(void)
{
	if (g_zbMacCtx.indirectData) {
		g_zbMacCtx.indirectData = 0;
		mac_rxStateUpdate();
		mac_trigger_tx(NULL);
	}
}

static int windowTimeoutCb(void *arg)
{
	(void)arg;
	windowEnd();
	return -1;
}

void mac_pollWindowOpen(void)
{
	uint32_t ms = (uint32_t)g_zbMacPib.frameTotalWaitTime * ZB_US_PER_SYMBOL / 1000;

	if (ms == 0) {
		ms = 1;
	}
	windowEvt.cb = windowTimeoutCb;
	windowEvt.data = NULL;
	ev_on_timer(&windowEvt, ms);
	g_zbMacCtx.indirectData = 1;
	mac_rxStateUpdate();
}

void mac_pollWindowClose(void)
{
	ev_unon_timer(&windowEvt);
	windowEnd();
}

/* MLME-POLL.request: data request command to the coordinator (mac.md 7.1). */
void mac_pollReq(zb_buf_t *buf)
{
	mac_mlme_poll_req_t req;
	uint8_t cmd = MAC_CMD_DATA_REQUEST;
	uint8_t shortSrc = g_zbMacPib.shortAddress <= 0xfffdu;
	addr_t coord;
	uint8_t st;

	memcpy(&req, buf->buf, sizeof req);

	if (req.coordAddrMode != ZB_ADDR_16BIT_DEV_OR_BROADCAST &&
	    req.coordAddrMode != ZB_ADDR_64BIT_DEV) {
		mac_pollDone(buf, MAC_STA_INVALID_PARAMETER);
		return;
	}
	memcpy(&coord.addr, &req.coordAddr, sizeof coord.addr);

	st = mac_cmdSend(
		MAC_FRAME_TYPE_COMMAND | MAC_FCF_ACKREQ | MAC_FCF_COMPRESS |
			((uint16_t)req.coordAddrMode << 10) |
			((uint16_t)(shortSrc ? ZB_ADDR_16BIT_DEV_OR_BROADCAST : ZB_ADDR_64BIT_DEV)
			 << 14),
		g_zbMacPib.panId, g_zbMacPib.panId, &coord, &cmd, 1, MAC_TXK_POLL, buf);
	if (st != MAC_SUCCESS) {
		mac_pollDone(buf, MAC_STA_NO_RESOURCES);
	}
}

/* Completion of MAC_TXK_POLL. An acknowledgement without pending bit is
 * MAC_STA_NO_DATA; a pending bit opens the receive window. */
void mac_pollDone(zb_buf_t *buf, uint8_t status)
{
	mac_mlme_poll_conf_t c;
	uint8_t st = status;

	if (st == MAC_SUCCESS) {
		st = MAC_STA_NO_DATA;
	}
	if (st == MAC_STA_FRAME_PENDING) {
		mac_pollWindowOpen();
	}
	c.status = st;
	memcpy(buf->buf, &c, sizeof c);
	postCnf(MAC_MLME_POLL_CNF, buf);
}

/* ---- beacons (mac.md 11) ------------------------------------------------- */

/* Layout of a received beacon payload (mac.md 3.5). FALSE when it is not one
 * this stack accepts (11.1). */
static bool beaconLayout(const uint8_t *p, uint8_t n, uint16_t *sf, uint8_t *pend, uint8_t *payloadOff)
{
	uint8_t listLen;
	uint8_t gts;

	if (n < BEACON_HDR_FIELDS) {
		return false;
	}
	*sf = zbi_get16(p);
	gts = p[2];
	*pend = p[3];
	if ((*sf & 0x0fff) != 0x0fff || gts != 0) {
		return false;
	}
	listLen = (uint8_t)((*pend & 7) * 2 + ((*pend >> 4) & 7) * 8);
	if (n < BEACON_HDR_FIELDS + listLen + BEACON_PAYLOAD_LEN) {
		return false;
	}
	*payloadOff = (uint8_t)(BEACON_HDR_FIELDS + listLen);
	return true;
}

/* MLME-BEACON-NOTIFY.indication (mac.md 11.1). */
void mac_rxBeacon(mac_rxFrame_t *rx)
{
	const uint8_t *p = rx->payload;
	uint16_t sf = 0;
	uint8_t pend = 0;
	uint8_t off = 0;
	uint8_t pl[BEACON_PAYLOAD_LEN];
	uint8_t *psdu;
	zb_mlme_beacon_notify_ind_t ind;

	if (!beaconLayout(p, rx->payloadLen, &sf, &pend, &off)) {
		zb_buf_free(rx->buf);
		return;
	}
	mac_mlmeBeaconSeen();
	if (macAppIndCb && macAppIndCb->macBeaconRcvCb && !macAppIndCb->macBeaconRcvCb(rx->frame)) {
		zb_buf_free(rx->buf);
		return;
	}
	if (g_zbMacPib.autoReq) {
		zb_buf_free(rx->buf);
		return;
	}

	/* The indication overlaps the frame: everything is taken from the frame
	 * first, the payload is saved and put back at the end of the buffer. */
	memcpy(pl, p + off, BEACON_PAYLOAD_LEN);
	psdu = rx->buf->buf + ZB_BUF_SIZE - BEACON_PAYLOAD_LEN;
	memcpy(psdu, pl, BEACON_PAYLOAD_LEN);

	memset(&ind, 0, sizeof ind);
	ind.panDesc.timestamp = rx->timestamp;
	ind.panDesc.coordPanId = rx->hdr.srcPan;
	ind.panDesc.superframeSpec = sf;
	copyAddr(&ind.panDesc.coordAddr, rx->hdr.srcMode, &rx->hdr.src);
	ind.panDesc.logicalChannel = g_zbMacCtx.curChannel;
	ind.panDesc.channelPage = 0;
	ind.panDesc.linkQuality = rx->lqi;
	ind.pAddrList = NULL;
	ind.psdu = psdu;
	ind.bsn = rx->hdr.seq;
	ind.pendAddrSpec = pend;
	ind.psduLength = BEACON_PAYLOAD_LEN;
	memcpy(rx->buf->buf, &ind, sizeof ind);

	/* Overflow releases the buffer inside the queue (common.md 4.2). */
	zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MLME_BEACON_NOTIFY_IND, rx->buf);
}

/* Beacon request, a stand-alone one, all roles (mac.md 10, last paragraph). */
void mac_beaconRequestSend(void)
{
	uint8_t cmd = MAC_CMD_BEACON_REQUEST;

	beaconReqDue = mac_cmdSend(0x0803, MAC_PAN_ID_BROADCAST, 0, NULL, &cmd, 1,
				   MAC_TXK_BEACON_REQ, NULL) == MAC_STA_TX_ACTIVE;
}

#if ZB_ROUTER_ROLE

/* Sends the pending beacon once the command buffer is free. */
static void beaconSend(void)
{
	uint8_t pl[BEACON_HDR_FIELDS + sizeof(zb_mac_beacon_payload_t)];
	uint8_t n;
	zb_superframe_spec_t sf;

	nwk_beaconPayloadUpdate();

	memset(&sf, 0, sizeof sf);
	sf.beaconOrder = BEACON_ORDER_OFF;
	sf.superframeOrder = BEACON_ORDER_OFF;
	sf.finalCapSlot = BEACON_ORDER_OFF;
	sf.batteryLifeExtension = g_zbMacPib.battLifeExt ? 1 : 0;
	sf.panCoordinator = aps_ib.aps_designated_coordinator ? 1 : 0;
	sf.associatePermit = g_zbMacPib.associationPermit ? 1 : 0;
	memcpy(pl, &sf, 2);
	pl[2] = 0; /* GTS specification */
	pl[3] = 0; /* pending address specification */

	n = g_zbMacPib.beaconPayloadLen;
	if (n > sizeof(zb_mac_beacon_payload_t)) {
		n = sizeof(zb_mac_beacon_payload_t);
	}
	memcpy(pl + BEACON_HDR_FIELDS, &g_zbMacPib.beaconPayload, n);

	if (mac_cmdSend(MAC_FRAME_BEACON | ((uint16_t)ZB_ADDR_16BIT_DEV_OR_BROADCAST << 14), 0,
			g_zbMacPib.panId, NULL, pl, (uint8_t)(BEACON_HDR_FIELDS + n), MAC_TXK_BEACON,
			NULL) == MAC_SUCCESS) {
		beaconDue = false;
	}
}

static int beaconDelayCb(void *arg)
{
	(void)arg;
	beaconDue = true;
	return -1;
}

/* Beacon request received (mac.md 11.2). */
void mac_rxBeaconReq(mac_rxFrame_t *rx)
{
	if ((macAppIndCb == NULL || macAppIndCb->macBeaconReqRcvCb == NULL ||
	     macAppIndCb->macBeaconReqRcvCb(rx->frame)) &&
	    g_zbNwkCtx.joined && !g_zbNwkCtx.joined_pro &&
	    rx->lqi >= NWK_NEIGHBORTBL_ADD_LQITHRESHOLD && g_zbNIB.capabilityInfo.devType &&
	    g_zbMacPib.beaconPayloadLen != 0 && g_zbMacCtx.beaconTriesNum == 0 &&
	    rx->payloadLen >= 1 && rx->payload[0] == MAC_CMD_BEACON_REQUEST) {
		g_zbMacCtx.beaconTriesNum = BEACON_TRIES;
		beaconDue = false;
		beaconEvt.cb = beaconDelayCb;
		beaconEvt.data = NULL;
		ev_on_timer(&beaconEvt, BEACON_DELAY_MIN_MS + (uint32_t)(rand() % BEACON_DELAY_SPAN_MS));
	}
	zb_buf_free(rx->buf);
}

/* Completion of MAC_TXK_BEACON. A failed beacon is built again, up to
 * BEACON_TRIES in all (mac.md 11.2). */
void mac_beaconDone(uint8_t status)
{
	if (status != MAC_SUCCESS && g_zbMacCtx.beaconTriesNum > 1) {
		g_zbMacCtx.beaconTriesNum--;
		beaconDue = true;
	} else {
		g_zbMacCtx.beaconTriesNum = 0;
	}
}

#else

void mac_rxBeaconReq(mac_rxFrame_t *rx)
{
	zb_buf_free(rx->buf);
}

void mac_beaconDone(uint8_t status)
{
	(void)status;
}

#endif /* ZB_ROUTER_ROLE */

/* ---- initialisation and the main-context poll ---------------------------- */

/* Frame total wait time (mac.md 7.2): 296 x (1 + S) symbols, limited. */
void mac_frameTotalWaitUpdate(void)
{
	uint32_t n = g_zbMacPib.maxCsmaBackoffs;
	uint32_t minBe = g_zbMacPib.minBe;
	uint32_t maxBe = g_zbMacPib.maxBe;
	uint32_t m = 0;
	uint32_t total;

	if (minBe > 16 || maxBe > 16) {
		g_zbMacPib.frameTotalWaitTime = WAIT_TIME_LIMIT;
		return;
	}
	if (maxBe > minBe) {
		m = maxBe - minBe;
		if (m > n) {
			m = n;
		}
	}
	/* 1 + sum of 2^(minBe + k) for k < m, then n - m times 2^maxBe - 1. */
	total = ZB_PHY_FRAME_SYMBOLS *
		(1 + (1ul << (minBe + m)) - (1ul << minBe) + (n - m) * ((1ul << maxBe) - 1));
	if (total > WAIT_TIME_LIMIT) {
		total = WAIT_TIME_LIMIT;
	}
	g_zbMacPib.frameTotalWaitTime = (uint16_t)total;
}

void mac_dataInit(void)
{
	mac_frameTotalWaitUpdate();
	ev_unon_timer(&windowEvt);
	ev_unon_timer(&beaconEvt);
	beaconDue = false;
	beaconReqDue = false;
	g_zbMacCtx.indirectData = 0;
	g_zbMacCtx.beaconTriesNum = 0;
}

void mac_dataPoll(void)
{
	if (beaconReqDue) {
		mac_beaconRequestSend();
	}
#if ZB_ROUTER_ROLE
	if (beaconDue) {
		beaconSend();
	}
#endif
}

/* ---- receive: MCPS-DATA.indication ----------------------------------------- */

/* MCPS-DATA.indication (mac.md 6.3). Its structure is written over the frame;
 * the payload is moved to the end of the buffer first when it would be hit. */
void mac_rxData(mac_rxFrame_t *rx)
{
	zb_mscp_data_ind_t ind;
	mac_hdr_t *h = &rx->hdr;
	uint8_t *payload = rx->payload;
	uint8_t len = rx->payloadLen;
	bool pending;

	if (len == 0 || mac_mlmeScanning()) {
		zb_buf_free(rx->buf);
		return;
	}

	if (h->dstMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		if (h->dst.shortAddr == MAC_SHORT_ADDR_BROADCAST) {
			ZBI_DIAG(macRxBcast);
		} else {
			ZBI_DIAG(macRxUcast);
		}
	}
	pending = (h->fcf & MAC_FCF_PENDING) != 0 && !g_zbMacPib.rxOnWhenIdle;

	if ((uint32_t)(payload - rx->buf->buf) < sizeof(zb_mscp_data_ind_t)) {
		/* A relay transmits from here: the data request wants two free
		 * octets behind the payload. */
		memmove(rx->buf->buf + ZB_BUF_SIZE - 2 - len, payload, len);
		payload = rx->buf->buf + ZB_BUF_SIZE - 2 - len;
	}

	memset(&ind, 0, sizeof ind);
	ind.timestamp = rx->timestamp;
	ind.msdu = payload;
	ind.msduLength = len;
	ind.mpduLinkQuality = rx->lqi;
	ind.dsn = h->seq;
	ind.srcPanId = h->srcPan;
	ind.dstPanId = h->dstMode == ZB_ADDR_NO_ADDR ? h->srcPan : h->dstPan;
	copyAddr(&ind.srcAddr, h->srcMode, &h->src);
	copyAddr(&ind.dstAddr, h->dstMode, &h->dst);
	memcpy(rx->buf->buf, &ind, sizeof ind);

	rx->buf->hdr.rssi = rx->rssi;
	rx->buf->hdr.pending = pending ? 1 : 0;
	/* Overflow releases the buffer inside the queue (mac.md 6.3). */
	zb_PrimitivePost(ZB_Q_MAC2NWK, MAC_MCPS_DATA_IND, rx->buf);
}
