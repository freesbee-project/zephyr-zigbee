/* SPDX-License-Identifier: Apache-2.0 */
/* Green Power stubs (gp.md 3, 4, 5, 9): the MAC side (cGp_*), the dedicated
 * stub's receive path with its indication table (dGp_dataInd, gpSecRsp), its
 * transmit queue (gpDataReq, replies, gpTranimitGPDF) and the one-second
 * clock of the duplicate table.
 *
 * Who defines what: every function of cGP_stub.h and dGP_stub.h except
 * gpCcmStar (gp_sec.c) and the duplicate, channel and base functions of
 * gp_base.c; gp_secondTick (zbi_tick.h); g_gpDataIndSecReqTab and gpTxQueue.
 *
 * Buffers: a buffer that holds a primitive keeps it at offset 0; a frame
 * lies at the end of the data area, so the primitive can be written over the
 * start without touching it. Every buffer is freed, passed on or reused.
 *
 * The whole file is compiled in every role and empty in the end device. */
#include "zbi.h"
#include "zbi_tick.h"
#include "ev_timer.h"
#include "gp_base.h"
#include "gp_sec.h"

/* The library defines these, so it aligns them (zbi.h). */
extern gp_data_ind_entry_t g_gpDataIndSecReqTab[] _attribute_aligned_(4);
extern gp_data_req_pending_t gpTxQueue _attribute_aligned_(4);
extern gp_base_t g_gpBaseCtx _attribute_aligned_(4);

#if ZB_ROUTER_ROLE

/* Octets at the start of a buffer that a primitive may occupy. */
#define GP_PRIM_HEAD                 32
/* Largest frame the MAC sends without its check sequence. */
#define GP_MAX_FRAME                 125
/* Octets a reply needs in front of its frame for the MAC header. */
#define GP_REPLY_HEAD                24
#define GP_CMD_CHANNEL_CONFIGURATION 0xF3
#define GP_FRAME_VERSION             3

/* Indication table and transmit queue (gp.md 4, 5). */
gp_data_ind_entry_t g_gpDataIndSecReqTab[GP_DATA_IND_SEC_REQ_TAB_NUM];
gp_data_req_pending_t gpTxQueue;

static gp_stubCb_t *gpCb;
static uint8_t gpHandleNext = GP_HANDLE_MIN;

/* A GPDF as far as its structure goes (gp.md 2). Pointers refer to the frame. */
typedef struct {
	uint32_t srcId;
	uint32_t counter;
	uint32_t mic;
	const uint8_t *asdu;
	uint8_t frameType;
	bool autoComm;
	bool ext;
	bool rxAfterTx;
	bool direction;
	uint8_t appId;
	uint8_t level;
	uint8_t keyBit;
	uint8_t endpoint;
	uint8_t asduLen;
} _attribute_aligned_(4) gpStubFrame_t;

/* One octet of a frame control field, from its bit structure. */
static uint8_t gpFcOctet(gp_nwkHdrFrameCtrl_t fc)
{
	uint8_t v;

	memcpy(&v, &fc, sizeof v);
	return v;
}

static uint8_t gpExtOctet(gp_extNwkFrameCtrl_t ext)
{
	uint8_t v;

	memcpy(&v, &ext, sizeof v);
	return v;
}

/* p and len lie behind the primitive area, inside the data area. */
static bool gpInBuf(const zb_buf_t *buf, const uint8_t *p, uint16_t len)
{
	const uint8_t *end = buf->buf + ZB_BUF_SIZE;

	return p != NULL && p >= buf->buf + GP_PRIM_HEAD && p <= end && len <= (uint16_t)(end - p);
}

/* Structure of a received GPDF, every length checked before it is read.
 * FALSE for a frame that is malformed or whose parts this stub cannot read. */
static bool gpFrameParse(const uint8_t *f, uint8_t len, gpStubFrame_t *r)
{
	uint8_t fc, e;
	uint8_t pos = 1;

	memset(r, 0, sizeof *r);
	if (f == NULL || len < 1) {
		return FALSE;
	}
	fc = f[0];
	if (((fc >> 2) & 0x0F) != GP_FRAME_VERSION) {
		return FALSE;
	}
	r->frameType = fc & 0x03;
	if (r->frameType > GP_NWK_FRAME_TYPE_MAINTENANCE) {
		return FALSE;
	}
	r->autoComm = ((fc >> 6) & 0x01) != 0;
	r->ext = ((fc >> 7) & 0x01) != 0;
	if (r->ext) {
		if (len < 2) {
			return FALSE;
		}
		e = f[1];
		pos = 2;
		r->appId = e & 0x07;
		r->level = (e >> 3) & 0x03;
		r->keyBit = (e >> 5) & 0x01;
		r->rxAfterTx = ((e >> 6) & 0x01) != 0;
		r->direction = ((e >> 7) & 0x01) != 0;
	}
	if (r->level == GP_SEC_LEVEL_RESERVED) {
		return FALSE;
	}
	if (r->appId != GP_APP_ID_SRC_ID && r->appId != GP_APP_ID_GPD) {
		return FALSE;
	}
	if (r->appId == GP_APP_ID_SRC_ID && (r->frameType == GP_NWK_FRAME_TYPE_DATA || r->ext)) {
		if (len < pos + 4) {
			return FALSE;
		}
		r->srcId = zbi_get32(f + pos);
		pos += 4;
	}
	if (r->ext && r->appId == GP_APP_ID_GPD) {
		if (len < pos + 1) {
			return FALSE;
		}
		r->endpoint = f[pos];
		pos += 1;
	}
	if (r->level == GP_SEC_LEVEL_4BFC_4BMIC || r->level == GP_SEC_LEVEL_4BFC_4BMIC_ENCRYPTION) {
		/* Counter, command identifier and MIC at least. */
		if (len < pos + 4 + 1 + 4) {
			return FALSE;
		}
		r->counter = zbi_get32(f + pos);
		pos += 4;
		r->mic = zbi_get32(f + len - 4);
		r->asduLen = (uint8_t)(len - pos - 4);
	} else {
		if (len < pos + 1) {
			return FALSE;
		}
		r->asduLen = (uint8_t)(len - pos);
	}
	r->asdu = f + pos;
	return TRUE;
}

/* ---- MAC side (gp.md 3) -------------------------------------------------- */

/* MAC data indication with a GPDF in its payload. Accepted frames become a
 * dgp_data_ind_t in the same buffer and go to dGp_dataInd. */
void cGp_mcpsDataInd(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mscp_data_ind_t ind;
	dgp_data_ind_t d;
	gpStubFrame_t r;

	memcpy(&ind, buf->buf, sizeof ind);
	if (!gpInBuf(buf, ind.msdu, ind.msduLength) ||
	    !gpFrameParse(ind.msdu, ind.msduLength, &r)) {
		zb_buf_free(buf);
		return;
	}
	/* A maintenance frame has no extension; with one, the direction is to the
	 * GPD and auto-commissioning is not combined with rxAfterTx. */
	if ((r.frameType == GP_NWK_FRAME_TYPE_MAINTENANCE && r.ext) || (r.ext && r.direction) ||
	    (r.autoComm && r.rxAfterTx)) {
		zb_buf_free(buf);
		return;
	}

	memset(&d, 0, sizeof d);
	d.gpMpdu = ind.msdu;
	d.gpMpduLen = ind.msduLength;
	d.srcPanId = ind.srcPanId;
	d.dstPanId = ind.dstPanId;
	memcpy(&d.srcAddr, &ind.srcAddr.addr, sizeof(zb_addr_t));
	memcpy(&d.dstAddr, &ind.dstAddr.addr, sizeof(zb_addr_t));
	d.srcAddrMode = ind.srcAddr.addrMode;
	d.dstAddrMode = ind.dstAddr.addrMode;
	d.rssi = buf->hdr.rssi;
	d.lqi = ind.mpduLinkQuality;
	d.seqNum = ind.dsn;
	memcpy(buf->buf, &d, sizeof d);
	dGp_dataInd(buf);
}

/* Transmits a cgp_data_req_t held in a buffer, from a timer. The frame lies
 * behind the primitive; the MAC reads the request before it writes its header. */
int32_t cGp_dataReq(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	cgp_data_req_t r;
	zb_mscp_data_req_t m;

	memcpy(&r, buf->buf, sizeof r);
	if (!gpInBuf(buf, r.gpMpdu, r.gpMpduLen) || r.gpMpduLen == 0 ||
	    r.srcAddrMode > ZB_ADDR_64BIT_DEV || r.dstAddrMode > ZB_ADDR_64BIT_DEV ||
	    r.srcAddrMode == ZB_ADDR_16BIT_GROUP || r.dstAddrMode == ZB_ADDR_16BIT_GROUP) {
		zb_buf_free(buf);
		return -1;
	}
	memset(&m, 0, sizeof m);
	m.dstPanId = r.dstPanId;
	m.srcAddr.addrMode = r.srcAddrMode;
	m.dstAddr.addrMode = r.dstAddrMode;
	if (r.srcAddrMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		m.srcAddr.addr.shortAddr = r.srcAddr.shortAddr;
	} else if (r.srcAddrMode == ZB_ADDR_64BIT_DEV) {
		memcpy(m.srcAddr.addr.extAddr, r.srcAddr.extAddr, sizeof(addrExt_t));
	}
	if (r.dstAddrMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		m.dstAddr.addr.shortAddr = r.dstAddr.shortAddr;
	} else if (r.dstAddrMode == ZB_ADDR_64BIT_DEV) {
		memcpy(m.dstAddr.addr.extAddr, r.dstAddr.extAddr, sizeof(addrExt_t));
	}
	m.msdu = r.gpMpdu;
	m.msduLength = r.gpMpduLen;
	m.msduHandle = r.gpMpduHandle;
	/* The MAC always uses CSMA-CA, so the CSMA option is not passed on. */
	m.txOptions = r.txOptions.useMACACK ? MAC_TX_OPTION_ACKNOWLEDGED_BIT : 0;
	memcpy(buf->buf, &m, sizeof m);
	zb_MacMcpsDataRequest(buf);
	return -1;
}

/* MAC data confirm. Hands the status and handle to cGpDataCnfHandler. */
void cGp_dataCnf(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mscp_data_conf_t c;
	cgp_data_cnf_t r;

	memcpy(&c, buf->buf, sizeof c);
	r.status = c.status;
	r.gpMpduHandle = c.msduHandle;
	memcpy(buf->buf, &r, sizeof r);
	cGpDataCnfHandler(buf);
}

/* ---- dedicated stub: confirms (gp.md 3) ----------------------------------- */

static void gpConfirm(uint8_t status, uint8_t handle)
{
	gp_data_cnf_t c;

	if (gpCb != NULL && gpCb->gpDataCnfCb != NULL) {
		c.status = status;
		c.gpepHandle = handle;
		gpCb->gpDataCnfCb(&c);
	}
}

void cGpDataCnfHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	cgp_data_cnf_t r;

	memcpy(&r, buf->buf, sizeof r);
	zb_buf_free(buf);
	if (r.gpMpduHandle == GP_HANDLE_CHANNEL_CONFIGURATION) {
		gpTransmitChannelTimeoutStop();
	}
	gpConfirm(GP_DATA_CNF_STATUS_GPDF_SENDING_FINALIZED, r.gpMpduHandle);
}

/* ---- dedicated stub: tables (gp.md 4) ------------------------------------- */

gp_nwkHdrFrameCtrl_t gpNwkHdrFrameCtrlBuild(uint8_t frameType, bool autoComm, uint8_t appId, uint8_t secLevel,
					    uint8_t secKey, bool rxAfterTx, bool direction,
					    gp_extNwkFrameCtrl_t *pExtNwkFrameCtrl)
{
	gp_nwkHdrFrameCtrl_t fc;
	gp_extNwkFrameCtrl_t ext;

	memset(&fc, 0, sizeof fc);
	fc.frameType = frameType;
	fc.protocolVer = GP_FRAME_VERSION;
	fc.autoCommissioning = autoComm ? 1 : 0;
	if (pExtNwkFrameCtrl != NULL) {
		memset(&ext, 0, sizeof ext);
		ext.appId = appId;
		ext.securityLevel = secLevel;
		ext.securityKey = secKey;
		ext.rxAfterTx = rxAfterTx ? 1 : 0;
		ext.direction = direction ? 1 : 0;
		*pExtNwkFrameCtrl = ext;
		fc.nwkFrameCtrlExtension = 1;
	}
	return fc;
}

void gpStubCbInit(gp_stubCb_t *cb)
{
	uint8_t i;

	gpTxQueueFree();
	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		gpDataIndSecReqEntryClear(&g_gpDataIndSecReqTab[i]);
		memset(&g_gpDataIndSecReqTab[i], 0, sizeof g_gpDataIndSecReqTab[i]);
	}
	gpCb = cb;
}

void gpTxQueueFree(void)
{
	if (gpTxQueue.used && gpTxQueue.buf != NULL) {
		zb_buf_free((zb_buf_t *)gpTxQueue.buf);
	}
	memset(&gpTxQueue, 0, sizeof gpTxQueue);
}

void gpTxQueueMaintenceClear(void)
{
	if (gpTxQueue.used && gpTxQueue.buf != NULL && gpTxQueue.buf->appId == GP_APP_ID_SRC_ID &&
	    gpTxQueue.buf->gpdId.srcId == 0) {
		gpTxQueueFree();
	}
}

gp_data_ind_entry_t *gpDataIndEntryFreeGet(void)
{
	uint8_t i;

	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		if (!g_gpDataIndSecReqTab[i].used) {
			return &g_gpDataIndSecReqTab[i];
		}
	}
	return NULL;
}

void gpDataIndSecReqEntryClear(gp_data_ind_entry_t *pEntry)
{
	if (pEntry == NULL) {
		return;
	}
	if (pEntry->buf != NULL) {
		zb_buf_free((zb_buf_t *)pEntry->buf);
	}
	pEntry->buf = NULL;
	pEntry->timeout = 0;
	pEntry->reserved = 0;
	pEntry->used = 0;
}

uint8_t dGpStubHandleGet(void)
{
	uint8_t h = gpHandleNext;

	gpHandleNext = (h >= GP_HANDLE_MAX) ? GP_HANDLE_MIN : (uint8_t)(h + 1);
	return h;
}

gp_data_ind_entry_t *gpDataIndGet(uint8_t handle)
{
	uint8_t i;

	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		if (g_gpDataIndSecReqTab[i].used &&
		    g_gpDataIndSecReqTab[i].dGpStubHandle == handle) {
			return &g_gpDataIndSecReqTab[i];
		}
	}
	return NULL;
}

/* ---- dedicated stub: receive (gp.md 4) ------------------------------------ */

/* cGp_dataReq returns int32_t, a timer callback int: they differ where int is
 * 16 bits. */
static int dataReqCb(void *arg)
{
	return (int)cGp_dataReq(arg);
}

/* Builds the reply to a received frame from the queued request and sends it
 * GP_TX_OFFSET later (gp.md 5). The queue is emptied when the reply is sent. */
static void gpReplySend(const gp_data_req_t *q, bool maint)
{
	gp_nwkHdrFrameCtrl_t fc;
	gp_extNwkFrameCtrl_t ext;
	cgp_data_req_t cr;
	zb_buf_t *rb;
	uint16_t n, off;
	uint8_t *p;
	uint8_t hdrLen;

	if (maint) {
		fc = gpNwkHdrFrameCtrlBuild(GP_NWK_FRAME_TYPE_MAINTENANCE, FALSE, GP_APP_ID_SRC_ID,
					    0, 0, FALSE, FALSE, NULL);
		hdrLen = 1;
	} else {
		fc = gpNwkHdrFrameCtrlBuild(GP_NWK_FRAME_TYPE_DATA, FALSE, q->appId, 0, 0, FALSE,
					    TRUE, &ext);
		hdrLen = (uint8_t)(2 + ((q->appId == GP_APP_ID_SRC_ID) ? 4 : 1));
	}
	n = (uint16_t)(hdrLen + 1 + q->gpdAsduLen);
	if (n > GP_MAX_FRAME || ZB_BUF_SIZE - 2 - n < GP_PRIM_HEAD + GP_REPLY_HEAD) {
		return;
	}
	rb = zb_buf_allocate();
	if (rb == NULL) {
		return;
	}
	off = (uint16_t)(ZB_BUF_SIZE - 2 - n);
	p = rb->buf + off;
	*p++ = gpFcOctet(fc);
	if (!maint) {
		*p++ = gpExtOctet(ext);
		if (q->appId == GP_APP_ID_SRC_ID) {
			p = zbi_put32(p, q->gpdId.srcId);
		} else {
			*p++ = q->endpoint;
		}
	}
	*p++ = q->gpdCmdId;
	if (q->gpdAsduLen != 0) {
		memcpy(p, q->gpdAsdu, q->gpdAsduLen);
	}

	memset(&cr, 0, sizeof cr);
	cr.gpMpdu = rb->buf + off;
	cr.gpMpduLen = (uint8_t)n;
	cr.dstPanId = MAC_SHORT_ADDR_BROADCAST;
	cr.srcAddrMode = ZB_ADDR_NO_ADDR;
	if (!maint && q->appId == GP_APP_ID_GPD) {
		cr.dstAddrMode = ZB_ADDR_64BIT_DEV;
		memcpy(cr.dstAddr.extAddr, q->gpdId.gpdIeeeAddr, sizeof(addrExt_t));
	} else {
		cr.dstAddrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
		cr.dstAddr.shortAddr = MAC_SHORT_ADDR_BROADCAST;
	}
	cr.gpMpduHandle = q->gpepHandle;
	cr.txOptions.useMACACK = 0;
	memcpy(rb->buf, &cr, sizeof cr);
	if (!ev_timer_taskPost(dataReqCb, rb, GP_TX_OFFSET)) {
		zb_buf_free(rb);
		return;
	}
	gpTxQueueFree();
}

/* Sends the queued frame in reply to a frame of the given GPD if the queue
 * holds one for it. maint: the reply to a maintenance frame, which is the
 * queued SrcID 0 entry of application 0. */
static void gpReplyTo(bool maint, uint8_t appId, gpdId_t gpdId, uint8_t endpoint)
{
	const gp_data_req_t *q;

	if (!gpTxQueue.used || gpTxQueue.buf == NULL) {
		return;
	}
	q = gpTxQueue.buf;
	if (maint) {
		if (q->appId != GP_APP_ID_SRC_ID || q->gpdId.srcId != 0) {
			return;
		}
	} else {
		if (q->appId != appId) {
			return;
		}
		if (appId == GP_APP_ID_GPD) {
			if (memcmp(q->gpdId.gpdIeeeAddr, gpdId.gpdIeeeAddr, sizeof(addrExt_t)) !=
			    0) {
				return;
			}
			if (q->endpoint != endpoint && endpoint != GP_ENDPOINT_ALL) {
				return;
			}
		} else if (q->gpdId.srcId != gpdId.srcId) {
			return;
		}
	}
	gpReplySend(q, maint);
}

/* A GPDF from the MAC (dgp_data_ind_t in buf). Dropped or accepted: an
 * accepted frame is kept in the table and GP-SEC.request goes to the GPEP. */
void dGp_dataInd(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	dgp_data_ind_t ind;
	gpStubFrame_t r;
	gp_data_ind_t gi;
	gp_data_ind_entry_t *e;
	gp_sec_req_t req;
	zb_buf_t *rb;
	gpdId_t id;
	uint8_t n, cmd, handle;
	uint16_t off;
	uint32_t counter;

	memcpy(&ind, buf->buf, sizeof ind);
	n = ind.gpMpduLen;
	if (!gpInBuf(buf, ind.gpMpdu, n) || !gpFrameParse(ind.gpMpdu, n, &r) ||
	    (uint16_t)(ZB_BUF_SIZE - n) < sizeof gi) {
		zb_buf_free(buf);
		return;
	}
	cmd = r.asdu[0];
	/* Dropped frames (gp.md 4). */
	if ((r.appId == GP_APP_ID_GPD && ind.srcAddrMode != ZB_ADDR_64BIT_DEV) ||
	    (r.level != GP_SEC_LEVEL_4BFC_4BMIC_ENCRYPTION && GPD_CMD_ID_IS_INVALID(cmd)) ||
	    (r.frameType == GP_NWK_FRAME_TYPE_MAINTENANCE && GPD_CMD_ID_IS_INVALID(cmd)) ||
	    r.level == GP_SEC_LEVEL_RESERVED) {
		zb_buf_free(buf);
		return;
	}
	/* No indication while the radio is on a temporary transmit channel. */
	if (g_gpBaseCtx.transmitChannelTimeoutEvt != NULL &&
	    ev_timer_exist(g_gpBaseCtx.transmitChannelTimeoutEvt)) {
		zb_buf_free(buf);
		return;
	}
	memset(&id, 0, sizeof id);
	if (r.appId == GP_APP_ID_SRC_ID) {
		id.srcId = r.srcId;
	} else {
		memcpy(id.gpdIeeeAddr, ind.srcAddr.extAddr, sizeof(addrExt_t));
	}
	counter = (r.level == GP_SEC_LEVEL_NO_SECURITY) ? ind.seqNum : r.counter;
	if (gpDataIndDuplicateFind(r.appId, id, counter, 0)) {
		zb_buf_free(buf);
		return;
	}
	if (gpCb == NULL || gpCb->gpSecReqCb == NULL) {
		zb_buf_free(buf);
		return;
	}
	rb = zb_buf_allocate();
	if (rb == NULL) {
		zb_buf_free(buf);
		return;
	}
	e = gpDataIndEntryFreeGet();
	if (e == NULL) {
		zb_buf_free(rb);
		zb_buf_free(buf);
		return;
	}

	/* The indication takes the start of the buffer, so the frame moves to its
	 * end first; the command identifier keeps its offset in the frame. */
	off = (uint16_t)(r.asdu - ind.gpMpdu);
	memmove(buf->buf + ZB_BUF_SIZE - n, ind.gpMpdu, n);
	memset(&gi, 0, sizeof gi);
	gi.gpdAsdu = buf->buf + ZB_BUF_SIZE - n + off;
	gi.gpdAsduLen = r.asduLen;
	gi.gpdCmdId = cmd;
	gi.srcId = (r.appId == GP_APP_ID_SRC_ID) ? r.srcId : 0;
	gi.gpdSecFrameCnt = counter;
	gi.mic = r.mic;
	memcpy(&gi.srcAddr, &ind.srcAddr, sizeof(zb_addr_t));
	gi.srcPanId = ind.srcPanId;
	gi.autoCommissioning = r.autoComm;
	gi.rxAfterTx = r.rxAfterTx;
	gi.status = GP_DATA_IND_STATUS_SEC_SUCCESS;
	gi.rssi = ind.rssi;
	gi.lqi = ind.lqi;
	gi.seqNum = ind.seqNum;
	gi.srcAddrMode = ind.srcAddrMode;
	gi.appId = r.appId;
	gi.gpdfSecurityLevel = r.level;
	gi.gpdfKeyType = 0;
	gi.endpoint = r.endpoint;
	gi.frameType = r.frameType;
	memcpy(buf->buf, &gi, sizeof gi);

	handle = dGpStubHandleGet();
	e->buf = (gp_data_ind_t *)buf->buf;
	e->frameCounter = counter;
	e->gpdId = id;
	e->timeout = 0;
	e->dGpStubHandle = handle;
	e->appId = r.appId;
	e->gpdfSecKey = r.keyBit;
	e->gpdfSecLevel = r.level;
	e->reserved = 0;
	e->used = 1;

	memset(&req, 0, sizeof req);
	req.gpdId = id;
	req.gpdSecFrameCnt = counter;
	req.appId = r.appId;
	req.endpoint = r.endpoint;
	req.gpdfSecurityLevel = r.level;
	req.gpdfKeyType = r.keyBit;
	req.dgpStubHandle = handle;
	memcpy(rb->buf, &req, sizeof req);
	/* The GPEP owns rb now; e must not be used after the call. */
	gpCb->gpSecReqCb(rb);
}

/* GP-SEC.response from the GPEP (gp.md 4). */
void gpSecRsp(void *arg)
{
	zb_buf_t *rb = (zb_buf_t *)arg;
	gp_sec_rsp_t s;
	gp_data_ind_entry_t *e;
	gp_data_ind_t *gi;
	uint8_t secStatus = GP_DATA_IND_STATUS_SEC_SUCCESS;
	bool ok = TRUE;
	bool verified = FALSE;
	bool replyWanted;

	memcpy(&s, rb->buf, sizeof s);
	zb_buf_free(rb);

	e = gpDataIndGet(s.dgpStubHandle);
	if (e == NULL || e->reserved || e->buf == NULL) {
		return;
	}
	gi = e->buf;

	switch (s.status) {
	case GP_SEC_RSP_STATUS_MATCH:
	case GP_SEC_RSP_STATUS_TX_THEN_DROP:
		if (gpCcmStar(e->appId, e->gpdId, e->gpdfSecKey, e->gpdfSecLevel, gi->endpoint,
			      e->frameCounter, gi->gpdAsduLen, gi->gpdAsdu, gi->autoCommissioning,
			      gi->rxAfterTx, gi->mic, s.gpdKey) == SUCCESS) {
			verified = TRUE;
			secStatus = (e->gpdfSecLevel == GP_SEC_LEVEL_NO_SECURITY)
					    ? GP_DATA_IND_STATUS_NO_SECURITY
					    : GP_DATA_IND_STATUS_SEC_SUCCESS;
		} else {
			ok = FALSE;
			secStatus = GP_DATA_IND_STATUS_AUTH_FAILURE;
		}
		break;
	case GP_SEC_RSP_STATUS_PASS_UNPROCESSED:
		secStatus = GP_DATA_IND_STATUS_UNPROCESSED;
		break;
	default:
		/* DROP_FRAME and ERROR: released at once, no indication. */
		gpDataIndSecReqEntryClear(e);
		return;
	}

	if (verified) {
		/* The command identifier was encrypted in a level 3 frame. */
		if (e->gpdfSecLevel == GP_SEC_LEVEL_4BFC_4BMIC_ENCRYPTION) {
			gi->gpdCmdId = gi->gpdAsdu[0];
		}
		if (GPD_CMD_ID_IS_INVALID(gi->gpdCmdId)) {
			gpDataIndSecReqEntryClear(e);
			return;
		}
	}
	gi->gpdfKeyType = s.gpdfKeyType;
	replyWanted = (gi->frameType == GP_NWK_FRAME_TYPE_MAINTENANCE) ? !gi->autoCommissioning
								       : gi->rxAfterTx;
	if (ok && replyWanted) {
		gpReplyTo(gi->frameType == GP_NWK_FRAME_TYPE_MAINTENANCE, e->appId, e->gpdId,
			  gi->endpoint);
	}
	if (s.status == GP_SEC_RSP_STATUS_TX_THEN_DROP && ok) {
		gpDataIndSecReqEntryClear(e);
		return;
	}

	gi->status = secStatus;
	if (gpCb == NULL || gpCb->gpDataIndCb == NULL) {
		gpDataIndSecReqEntryClear(e);
		return;
	}
	e->timeout = g_gpBaseCtx.gpDuplicateTimeout;
	e->reserved = (e->timeout != 0) ? 1 : 0;
	gpCb->gpDataIndCb(gi);
	if (e->timeout == 0) {
		gpDataIndSecReqEntryClear(e);
	}
}

/* Stub clock: ages the retained entries (gp.md 4). Entries waiting for the
 * GP-SEC.response do not age. */
void gp_secondTick(void)
{
	uint8_t i;
	gp_data_ind_entry_t *e;

	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		e = &g_gpDataIndSecReqTab[i];
		if (!e->used || !e->reserved) {
			continue;
		}
		if (e->timeout > 1) {
			e->timeout--;
		} else {
			gpDataIndSecReqEntryClear(e);
		}
	}
}

/* ---- dedicated stub: transmit queue (gp.md 5) ------------------------------ */

static bool gpIdMatch(const gp_data_req_t *q, uint8_t appId, gpdId_t gpdId, uint8_t endpoint, bool useEp)
{
	if (q->appId != appId) {
		return FALSE;
	}
	if (appId == GP_APP_ID_GPD) {
		if (memcmp(q->gpdId.gpdIeeeAddr, gpdId.gpdIeeeAddr, sizeof(addrExt_t)) != 0) {
			return FALSE;
		}
		return !useEp || q->endpoint == endpoint;
	}
	return q->gpdId.srcId == gpdId.srcId;
}

/* GP-DATA.request for the queue. buf holds the request and its payload. */
void gpDataReq(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	gp_data_req_t req;
	uint8_t status, handle;
	bool match;

	memcpy(&req, buf->buf, sizeof req);
	if (!req.txOptions.useGpTxQueue ||
	    (req.appId != GP_APP_ID_SRC_ID && req.appId != GP_APP_ID_GPD)) {
		zb_buf_free(buf);
		return;
	}
	if (req.gpdAsduLen != 0 && !gpInBuf(buf, req.gpdAsdu, req.gpdAsduLen)) {
		zb_buf_free(buf);
		return;
	}
	match = gpTxQueue.used && gpTxQueue.buf != NULL &&
		gpIdMatch(gpTxQueue.buf, req.appId, req.gpdId, req.endpoint,
			  req.appId == GP_APP_ID_GPD && req.txOptions.txOnMatchingEndpoint);

	/* The handle of the entry that leaves the queue, else the request's. */
	handle = match ? gpTxQueue.gpepHandle : req.gpepHandle;
	if (req.action) {
		if (match) {
			status = GP_DATA_CNF_STATUS_ENTRY_REPLACED;
			gpTxQueueFree();
		} else if (!gpTxQueue.used) {
			status = GP_DATA_CNF_STATUS_ENTRY_ADDED;
		} else {
			status = GP_DATA_CNF_STATUS_TX_QUEUE_FULL;
			zb_buf_free(buf);
			gpConfirm(status, handle);
			return;
		}
		gpTxQueue.buf = (gp_data_req_t *)buf->buf;
		gpTxQueue.gpepHandle = req.gpepHandle;
		gpTxQueue.used = 1;
	} else {
		status = GP_DATA_CNF_STATUS_ENTRY_REMOVED;
		if (match) {
			gpTxQueueFree();
		}
		zb_buf_free(buf);
	}
	gpConfirm(status, handle);
}

/* Convenience for the GPEP: copies the request and its payload into a new
 * buffer and queues it from a task. The caller's structure keeps the handle. */
void gpTranimitGPDF(gp_data_req_t *pGpDataReq)
{
	zb_buf_t *buf;
	gp_data_req_t tmp;
	uint16_t off;
	uint8_t n;

	if (pGpDataReq == NULL) {
		return;
	}
	n = (pGpDataReq->gpdAsdu != NULL) ? pGpDataReq->gpdAsduLen : 0;
	if ((size_t)(ZB_BUF_SIZE - n) < GP_PRIM_HEAD + sizeof(gp_data_req_t)) {
		return;
	}
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return;
	}
	off = (uint16_t)(ZB_BUF_SIZE - n);
	pGpDataReq->gpepHandle = (pGpDataReq->gpdCmdId == GP_CMD_CHANNEL_CONFIGURATION)
					 ? GP_HANDLE_CHANNEL_CONFIGURATION
					 : dGpStubHandleGet();
	if (n != 0) {
		memcpy(buf->buf + off, pGpDataReq->gpdAsdu, n);
	}
	tmp = *pGpDataReq;
	tmp.gpdAsdu = buf->buf + off;
	tmp.gpdAsduLen = n;
	memcpy(buf->buf, &tmp, sizeof tmp);
	/* The task queue releases buf if it cannot take the task. */
	ZB_SCHEDULE_TASK(gpDataReq, buf);
}

#endif /* ZB_ROUTER_ROLE */
