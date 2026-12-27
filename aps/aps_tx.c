/* SPDX-License-Identifier: Apache-2.0 */
/* APS transmission (aps.md 4, 5, 6, 9 sending, 11.2, 11.3): data, group,
 * binding and command requests, the transmission cache and its state machine,
 * confirms and their effects on ZDO and security, the address request, relays,
 * and the frame header builder. Who defines what: see aps_int.h.
 *
 * Buffer layout of a cache entry. The APDU (header and payload, unsecured)
 * lies in a packet buffer at `payload`; the octet before it holds the APDU
 * length. The entry keeps the buffer until its final confirm. Flags of the
 * entry: resv[1] (TXF_*), blockNum = radius. Each transmission copies the APDU
 * into a new buffer, secures that copy, and hands it to NWK, so that a
 * retransmission gets a fresh APS frame counter (aps.md 6.3).
 *
 * Layout of a buffer sent to NWK: the APDU starts at TX_ASDU_OFS minus its
 * header and auxiliary header; the payload starts at TX_ASDU_OFS. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "ev.h"
#include "ev_buffer.h"
#include "ev_timer.h"
#include "nwk.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "zb_af.h"
#include "aps_int.h"
#include "aps_if.h"

/* Payload position of an ASDU in a packet buffer; leaves room in front for the
 * headers and, behind it, for the APS and NWK MICs. */
#define TX_ASDU_OFS  104
#define TX_ASDU_MAX  80
#define TX_TAIL      (2 * SS_MIC_LEN)
/* A queued APDU starts here (one octet before is free). */
#define TX_CMD_OFS   96
#define TX_RELAY_MAX 96
#define TX_HDR_MAX   16

#if TX_ASDU_OFS + TX_ASDU_MAX + TX_TAIL > ZB_BUF_SIZE ||                                           \
	TX_CMD_OFS + TX_HDR_MAX + TX_ASDU_MAX > ZB_BUF_SIZE
#error "APS request layout does not fit the packet buffer"
#endif

/* Flags of a cache entry, in resv[1]. */
#define TXF_KEYID_MASK    0x03
#define TXF_APS_SECURE    0x04
#define TXF_EXT_NONCE     0x08
#define TXF_NWK_SECURE    0x10
#define TXF_SKIP_ROUTING  0x20
#define TXF_NWK_MCAST     0x40
#define TXF_NO_DISC_ROUTE 0x80

/* An aliased entry has resv[0] set and keeps the alias at the start of its
 * packet buffer, in front of the APDU: NWK address, sequence number. */
#define TX_ALIAS_LEN 3

/* Internal result of txQueue: no packet buffer, nothing confirmed. */
#define TXQ_NOBUF 0xfe

#define BIND_STEP_MS          100
#define ENDDEV_TIMEOUT_REQ_MS 200
#define ZDP_BROADCAST_ADDR    0xfffc
#define ZDP_ADDR_REQ_LEN      11
#define ZDP_ADDR_RSP_MIN      12
#define ZDP_NO_STATUS         0

/* Binding fan-out job: request, ASDU copy, then the binding table overlay. */
typedef struct {
	aps_data_req_t req;
	uint8_t asdu[TX_ASDU_MAX];
	uint8_t n;
	uint8_t next;
} bindJob_t;

/* Header octets of bind_dst_list_tbl without its list; the list follows them. */
#define BIND_TBL_HDR (sizeof(bind_dst_list_tbl) - sizeof(((bind_dst_list_tbl *)0)->list))

static void txFinish(aps_tx_cache_list_t *e, uint8_t status);
static void txStart(aps_tx_cache_list_t *e);
static void txRetry(aps_tx_cache_list_t *e, uint8_t status);

#if ZB_ED_ROLE
static ev_timer_event_t *edTimeoutEvt;
#endif

/* ---- helpers ------------------------------------------------------------- */

/* The packet buffer that holds p. */
static zb_buf_t *bufOf(const uint8_t *p)
{
	uint32_t off = (uint32_t)(p - (const uint8_t *)&g_mPool.pool[0]);

	return &g_mPool.pool[off / sizeof(zb_buf_t)];
}

/* An active entry with this handle, or NULL. */
aps_tx_cache_list_t *aps_txGet(uint8_t handle)
{
	uint8_t i;

	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];

		if (e->used && e->state != APX_TX_CACHE_STA_DONE && e->handler == handle) {
			return e;
		}
	}
	return NULL;
}

/* AM_OK is 0 in nwk_addr_map.c. */
static bool extToShort(const uint8_t *ext, uint16_t *nwk)
{
	uint16_t idx = 0;

	/* The map keeps a broadcast value for an address that another node has
	 * taken: it is unknown, not a destination (aps.md 4.3). */
	return zb_ShortAddrByExtAddr(nwk, (uint8_t *)ext, &idx) == 0 && ZBI_IS_UNICAST(*nwk);
}

static bool shortToExt(uint16_t nwk, uint8_t *ext)
{
	uint16_t idx = 0;

	return zb_ExtAddrByShortAddr(nwk, ext, &idx) == 0;
}

/* Unicast destination: needs a security key and a NWK acknowledgement. */
static bool isUnicast(const aps_tx_cache_list_t *e)
{
	if (e->dstAddrMode == APS_LONG_DSTADDR_WITHEP) {
		return TRUE;
	}
	return e->dstAddrMode == APS_SHORT_DSTADDR_WITHEP && ZBI_IS_UNICAST(e->dstAddr.addr_short);
}

/* NWK address of the destination; FALSE while an IEEE address is unknown. */
static bool destShort(const aps_tx_cache_list_t *e, uint16_t *nwk)
{
	if (e->dstAddrMode == APS_SHORT_DSTADDR_WITHEP) {
		*nwk = e->dstAddr.addr_short;
		return TRUE;
	}
	if (e->dstAddrMode == APS_LONG_DSTADDR_WITHEP) {
		return extToShort(e->dstAddr.addr_long, nwk);
	}
	return FALSE;
}

/* The fields every request has. */
static void nwkReqInit(nlde_data_req_t *req, uint8_t *apdu, uint8_t len, uint16_t dst, uint8_t mode, uint8_t radius,
		       uint8_t handle)
{
	memset(req, 0, sizeof *req);
	req->dstAddr = dst;
	req->addrMode = mode;
	req->radius = radius;
	req->nonmemberRadius = aps_ib.aps_nonmember_radius;
	req->ndsuHandle = handle;
	req->nsdu = apdu;
	req->nsduLen = len;
}

/* Hands req to NWK in buf. A request the NWK queue refuses is answered here with
 * a failed confirm, so every request gets one. */
static void nwkPost(zb_buf_t *buf, const nlde_data_req_t *req)
{
	nlde_data_cnf_t cnf;
	uint8_t handle = req->ndsuHandle;

	memcpy(buf->buf, req, sizeof *req);
	if (zb_NwkNldeDataRequest(buf) != ZB_RET_OK) {
		memset(&cnf, 0, sizeof cnf);
		cnf.status = NWK_STATUS_INVALID_REQUEST;
		cnf.nsduHandle = handle;
		memcpy(buf->buf, &cnf, sizeof cnf);
		zb_TaskPost(aps_nwk_data_confirm_cb, buf);
	}
}

void aps_nwkSend(zb_buf_t *buf, uint8_t *apdu, uint8_t len, uint16_t dst, uint8_t dstMode, uint8_t radius, bool nwkSecure,
		 bool discoverRoute, bool skipRouting, uint8_t handle)
{
	nlde_data_req_t req;

	nwkReqInit(&req, apdu, len, dst, dstMode, radius, handle);
	req.securityEnable = nwkSecure;
	req.discoverRoute = discoverRoute ? 1 : 0;
	req.unicastSkipRouting = skipRouting;
	nwkPost(buf, &req);
}

/* ---- confirms ------------------------------------------------------------ */

#if ZB_ED_ROLE
static int edTimeoutRun(void)
{
	nwkEndDevTimeoutReqSend((reqTimeoutEnum_t)g_zbNIB.endDevTimeoutDefault, 0);
	return -1;
}

static int edTimeoutCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&edTimeoutEvt, edTimeoutRun());
}
#endif

/* aps.md 5: the Device_annce confirm, whatever its status, starts the End
 * Device Timeout Request on an end device of stack revision above 20. */
static void devAnnounceConfirmed(uint8_t status)
{
	addrExt_t own;
	uint16_t cur = 0;
	uint16_t ref = 0;

	memcpy(own, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	if (status == APS_STATUS_SUCCESS && zb_ShortAddrByExtAddr(&cur, own, &ref) == 0 &&
	    cur != NIB_NETWORK_ADDRESS()) {
		(void)zb_NwkAddrMapAdd(NIB_NETWORK_ADDRESS(), own, &ref);
		zb_info_save(NULL);
	}
#if ZB_ED_ROLE
	if (af_nodeDescStackRevisionGet() > 20) {
		if (!zbi_timerStart(&edTimeoutEvt, edTimeoutCb, ENDDEV_TIMEOUT_REQ_MS)) {
			(void)edTimeoutRun(); /* at once instead */
		}
	}
#endif
}

void aps_confirm(const apsdeDataConf_t *cnf, uint8_t status)
{
	uint8_t handle = cnf->handle;

	if (handle < APS_CMD_HANDLE_TRANSPORT_KEY) {
		apsdeDataConf_t *c = (apsdeDataConf_t *)ev_buf_allocate(sizeof(apsdeDataConf_t));

		if (c == NULL) {
			return; /* lost silently, aps.md 5 */
		}
		*c = *cnf;
		c->status = status;
		zb_TaskPost(af_dataCnfHandler, c);
		return;
	}
	switch (handle) {
	case APS_CMD_HANDLE_DEVICE_ANNOUNCE:
		devAnnounceConfirmed(status);
		break;
#if !ZB_ED_ROLE
	case APS_CMD_HANDLE_SWITCH_KEY:
	case APS_CMD_HANDLE_NWK_KEY:
	case APS_CMD_HANDLE_TXKEYCMD_RELAY:
		ss_apsCmdConfirm(handle, status,
				 (cnf->dstAddrMode == APS_LONG_DSTADDR_WITHEP)
					 ? ZBI_ADDR_NONE
					 : cnf->dstAddr.addr_short);
		break;
#endif
	default:
		break;
	}
}

/* ---- transmission cache ---------------------------------------------------- */

/* Releases the entry and its buffer, then confirms. */
static void txFinish(aps_tx_cache_list_t *e, uint8_t status)
{
	apsdeDataConf_t cnf;

	memset(&cnf, 0, sizeof cnf);
	memcpy(&cnf.dstAddr, &e->dstAddr, sizeof cnf.dstAddr);
	cnf.dstAddrMode = e->dstAddrMode;
	cnf.srcEndpoint = e->ep;
	cnf.dstEndpoint = e->dstEndpoint;
	cnf.clusterId = e->clusterId;
	cnf.handle = e->handler;
	cnf.apsCnt = e->apsCount;
	zb_buf_free(bufOf(e->payload));
	e->used = 0;
	e->state = APX_TX_CACHE_STA_DONE;
	aps_confirm(&cnf, status);
}

/* Copies the APDU into a new buffer, secures the copy if asked, and hands it
 * to NWK. Returns APS_STATUS_SUCCESS when handed over, else the reason. */
static uint8_t txSend(aps_tx_cache_list_t *e)
{
	uint8_t plen = e->payload[-1];
	uint8_t flags = e->resv[1];
	aps_hdr_t h;
	zb_buf_t *nb;
	uint8_t *apdu;
	uint8_t hdrLen, body, aux = 0, keyId, nonce, S;
	uint16_t total, dst = 0;
	uint8_t mode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	addrExt_t ext;
	bool secure, interPan;

	if (!aps_hdrParse(&h, e->payload, plen) || h.hdrLen > plen) {
		return APS_STATUS_INVALID_PARAMETER;
	}
	hdrLen = h.hdrLen;
	body = (uint8_t)(plen - hdrLen);
	if (body > TX_ASDU_MAX) {
		return APS_STATUS_INVALID_PARAMETER;
	}
	interPan = e->interPAN;
	secure = !interPan && (flags & TXF_APS_SECURE) && isUnicast(e);
	keyId = flags & TXF_KEYID_MASK;
	nonce = (flags & TXF_EXT_NONCE) ? 1 : 0;
	if (secure) {
		aux = SS_APS_AUX_LEN(keyId, nonce);
	}

	if (e->dstAddrMode == APS_SHORT_GROUPADDR_NOEP) {
		if (flags & TXF_NWK_MCAST) {
			dst = e->dstAddr.addr_short;
			mode = ZB_ADDR_16BIT_MULTICAST;
		} else {
			dst = GROUP_MESSAGE_SEND_ADDRESS;
		}
	} else if (!destShort(e, &dst) && !interPan) {
		return APS_STATUS_NO_SHORT_ADDRESS;
	}

	if (e->dstAddrMode == APS_LONG_DSTADDR_WITHEP && (secure || interPan)) {
		memcpy(ext, e->dstAddr.addr_long, sizeof(addrExt_t));
	} else if (secure && !shortToExt(dst, ext)) {
		return APS_STATUS_SECURITY_FAIL;
	}

	nb = zb_buf_allocate();
	if (nb == NULL) {
		return APS_STATUS_INTERNAL_BUF_FULL;
	}
	S = (uint8_t)(TX_ASDU_OFS - hdrLen - aux);
	apdu = nb->buf + S;
	memcpy(apdu, e->payload, hdrLen);
	memcpy(nb->buf + TX_ASDU_OFS, e->payload + hdrLen, body);

	total = (uint16_t)(hdrLen + body);
	if (secure) {
		apdu[0] |= APS_FC_SECURITY;
		if (!ss_apsSecure(apdu, hdrLen, body, ext, keyId, nonce)) {
			zb_buf_free(nb);
			return APS_STATUS_SECURITY_FAIL;
		}
		total = (uint16_t)(hdrLen + aux + body + SS_MIC_LEN);
	}

	{
		nlde_data_req_t req;

		if (interPan) {
			bool byExt = e->dstAddrMode == APS_LONG_DSTADDR_WITHEP;

			nwkReqInit(&req, apdu, (uint8_t)total, 0,
				   byExt ? ZB_ADDR_64BIT_DEV : ZB_ADDR_16BIT_DEV_OR_BROADCAST,
				   e->blockNum, e->handler);
			if (byExt) {
				memcpy(req.ieeAddr, ext, sizeof(addrExt_t));
			}
			memcpy(nb->buf, &req, sizeof req);
			nwk_interPanDataReq(nb, 0xffff);
			return APS_STATUS_SUCCESS;
		}
		nwkReqInit(&req, apdu, (uint8_t)total, dst, mode, e->blockNum, e->handler);
		req.securityEnable = (flags & TXF_NWK_SECURE) != 0;
		req.discoverRoute = (g_zbNwkCtx.discoverRoute != 0) && !(flags & TXF_NO_DISC_ROUTE);
		req.unicastSkipRouting = (flags & TXF_SKIP_ROUTING) != 0;
		if (e->resv[0]) {
			const uint8_t *alias = bufOf(e->payload)->buf;

			req.useAlias = TRUE;
			req.aliasSrcAddr = zbi_get16(alias);
			req.aliasSeqNum = alias[2];
		}
		nwkPost(nb, &req);
	}
	return APS_STATUS_SUCCESS;
}

/* Address request of the entry (aps.md 4.3): NWK_addr_req broadcast to 0xFFFC.
 * Its confirm is not used; the timeout ends the wait. */
static bool txAddrReqSend(aps_tx_cache_list_t *e)
{
	zb_buf_t *nb = zb_buf_allocate();
	aps_hdr_t h;
	uint8_t hl, *p;

	if (nb == NULL) {
		return FALSE;
	}
	memset(&h, 0, sizeof h);
	h.fc = APS_FC_DATA | (APS_DELIVERY_BROADCAST << 2);
	h.counter = aps_get_counter_value();
	hl = aps_hdrBuild(nb->buf + TX_CMD_OFS, &h);

	e->zdpSeqnoAddrReq = (uint8_t)ZB_RANDOM();
	p = nb->buf + TX_CMD_OFS + hl;
	p[0] = e->zdpSeqnoAddrReq;
	memcpy(p + 1, e->dstAddr.addr_long, sizeof(addrExt_t));
	p[9] = 0;  /* request type: single device */
	p[10] = 0; /* start index */

	aps_nwkSend(nb, nb->buf + TX_CMD_OFS, (uint8_t)(hl + ZDP_ADDR_REQ_LEN), ZDP_BROADCAST_ADDR,
		    ZB_ADDR_16BIT_DEV_OR_BROADCAST, 0, TRUE, TRUE, FALSE, APS_CMD_HANDLE_ACK);
	return TRUE;
}

/* First transmission of an entry, or the address request for it. */
static void txStart(aps_tx_cache_list_t *e)
{
	uint16_t nwk = 0;
	uint8_t st;

	/* Only an IEEE address can be unknown; a group has no short address. */
	if (e->dstAddrMode == APS_LONG_DSTADDR_WITHEP && !destShort(e, &nwk)) {
		if (e->state != APX_TX_CACHE_STA_TODO) {
			return; /* still waiting for the response */
		}
		if (!txAddrReqSend(e)) {
			txFinish(e, APS_STATUS_INTERNAL_BUF_FULL);
			return;
		}
		e->state = APX_TX_CACHE_STA_ADDR_REQ;
		{
			int t = (APS_ACK_EXPIRY + 1) * APS_MAX_FRAME_RETRIES;

			e->apsAddrWaitTimeout = (int8_t)(t > 127 ? 127 : t);
		}
		return;
	}
	st = txSend(e);
	if (st != APS_STATUS_SUCCESS) {
		txFinish(e, st);
		return;
	}
	e->state = APX_TX_CACHE_STA_TXING;
}

/* A failed attempt: resend while an acknowledgement is awaited and retries are
 * left, otherwise confirm with the status (aps.md 6.2). */
static void txRetry(aps_tx_cache_list_t *e, uint8_t status)
{
	uint8_t st;

	if (e->ackNeed && e->retries > 0) {
		e->retries--;
		st = txSend(e);
		if (st != APS_STATUS_SUCCESS) {
			txFinish(e, st);
			return;
		}
		e->state = APX_TX_CACHE_STA_RETRY;
		e->apsAckWaitTimeOut = (int8_t)APS_ACK_EXPIRY;
		return;
	}
	txFinish(e, status);
}

void apsTxEventPost(aps_tx_cache_list_t *e, aps_tx_cache_evt_e evt, uint8_t status)
{
	if (e == NULL || !e->used) {
		return;
	}
	if (evt == APS_TX_EVENT_DONE) {
		txFinish(e, status);
		return;
	}
	switch (e->state) {
	case APX_TX_CACHE_STA_TODO:
	case APX_TX_CACHE_STA_ADDR_REQ:
		if (evt == APS_TX_EVENT_TX_TODO) {
			txStart(e);
		}
		break;
	case APX_TX_CACHE_STA_TXING:
	case APX_TX_CACHE_STA_RETRY:
	case APX_TX_CACHE_STA_WAITING_ACK:
		if (evt == APS_TX_EVENT_WAITING_ACK) {
			e->state = APX_TX_CACHE_STA_WAITING_ACK;
			e->apsAckWaitTimeOut = (int8_t)APS_ACK_EXPIRY;
		} else if (evt == APS_TX_EVENT_RETRY) {
			txRetry(e, status);
		}
		break;
	default:
		break;
	}
}

aps_tx_cache_list_t *apsTxDataPost(bool ackNeed, bool addrReqNeed, bool interPAN, uint8_t *pdu,
				   apsdeDataConf_t *pCnf)
{
	uint8_t i;
	aps_tx_cache_list_t *slot = NULL;

	if (aps_txGet(pCnf->handle) != NULL) {
		pCnf->status = APS_STATUS_HANDLE_BACKING;
		return NULL;
	}
	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];

		if (!e->used) {
			if (slot == NULL) {
				slot = e;
			}
		} else if (addrReqNeed && e->state == APX_TX_CACHE_STA_ADDR_REQ &&
			   e->dstAddrMode == APS_LONG_DSTADDR_WITHEP &&
			   memcmp(e->dstAddr.addr_long, pCnf->dstAddr.addr_long,
				  sizeof(addrExt_t)) == 0) {
			pCnf->status = APS_STATUS_SHORT_ADDR_REQUESTING;
			return NULL;
		}
	}
	if (slot == NULL) {
		pCnf->status = APS_STATUS_INTERNAL_BUF_FULL;
		return NULL;
	}

	memset(slot, 0, sizeof *slot);
	slot->used = 1;
	slot->ackNeed = ackNeed ? 1 : 0;
	slot->addrReqNeed = addrReqNeed ? 1 : 0;
	slot->interPAN = interPAN ? 1 : 0;
	slot->state = APX_TX_CACHE_STA_TODO;
	slot->handler = pCnf->handle;
	slot->apsCount = pCnf->apsCnt;
	slot->clusterId = pCnf->clusterId;
	slot->dstAddrMode = pCnf->dstAddrMode;
	memcpy(&slot->dstAddr, &pCnf->dstAddr, sizeof(slot->dstAddr));
	slot->dstEndpoint = pCnf->dstEndpoint;
	slot->ep = pCnf->srcEndpoint;
	slot->payload = pdu;
	slot->retries = APS_MAX_FRAME_RETRIES;
	return slot;
}

void aps_txAckReceived(uint16_t src, const aps_hdr_t *h)
{
	uint8_t i;

	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];
		aps_hdr_t eh;
		uint16_t nwk = 0;

		if (!e->used || e->state == APX_TX_CACHE_STA_DONE ||
		    e->state == APX_TX_CACHE_STA_TODO || e->state == APX_TX_CACHE_STA_ADDR_REQ) {
			continue;
		}
		if (!aps_hdrParse(&eh, e->payload, e->payload[-1])) {
			continue;
		}
		if (destShort(e, &nwk) && nwk != src) {
			continue;
		}
		if (h->counter != eh.counter) {
			continue;
		}
		if (APS_FC_TYPE(eh.fc) == APS_FC_CMD) {
			if (!(h->fc & APS_FC_ACKFMT)) {
				continue;
			}
		} else if (APS_FC_TYPE(eh.fc) != APS_FC_DATA || (h->fc & APS_FC_ACKFMT) ||
			   h->cluster != eh.cluster || h->profile != eh.profile ||
			   h->dstEp != eh.srcEp || h->srcEp != eh.dstEp) {
			continue;
		}
		apsTxEventPost(e, APS_TX_EVENT_DONE, APS_STATUS_SUCCESS);
		return;
	}
}

/* NWK confirm of a request (aps.md 6.4). Handles that no entry holds belong to
 * fragmentation or are internal; they are released here. */
void aps_nwk_data_confirm_cb(void *p)
{
	zb_buf_t *buf = (zb_buf_t *)p;
	nlde_data_cnf_t c;
	aps_tx_cache_list_t *e;

	if (buf == NULL) {
		return;
	}
	memcpy(&c, buf->buf, sizeof c);
	zb_buf_free(buf);

	e = aps_txGet(c.nsduHandle);
	if (e == NULL ||
	    (e->state != APX_TX_CACHE_STA_TXING && e->state != APX_TX_CACHE_STA_RETRY)) {
		if (!aps_fragNwkConfirm(c.nsduHandle, c.status)) {
			(void)aps_interPanConfirm(c.nsduHandle, c.status);
		}
		return;
	}
	if (c.status == NWK_STATUS_SUCCESS || c.status == MAC_STA_FRAME_PENDING) {
		if (e->ackNeed) {
			apsTxEventPost(e, APS_TX_EVENT_WAITING_ACK, 0);
		} else {
			apsTxEventPost(e, APS_TX_EVENT_DONE, APS_STATUS_SUCCESS);
		}
	} else if (c.status == NWK_STATUS_ROUTE_DISCOVERY_FAILED ||
		   c.status == MAC_STA_TRANSACTION_EXPIRED) {
		apsTxEventPost(e, APS_TX_EVENT_DONE, c.status);
	} else {
		apsTxEventPost(e, APS_TX_EVENT_RETRY, c.status);
	}
}

/* Second tick: acknowledgement waits and address request waits (aps.md 6.5). */
void aps_txTick(void)
{
	uint8_t i;

	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];

		if (!e->used) {
			continue;
		}
		if (e->state == APX_TX_CACHE_STA_WAITING_ACK && e->apsAckWaitTimeOut > 0) {
			e->apsAckWaitTimeOut--;
			if (e->apsAckWaitTimeOut == 0) {
				apsTxEventPost(e, APS_TX_EVENT_RETRY, APS_STATUS_NO_ACK);
			}
		} else if (e->state == APX_TX_CACHE_STA_ADDR_REQ && e->apsAddrWaitTimeout > 0) {
			e->apsAddrWaitTimeout--;
			if (e->apsAddrWaitTimeout == 0) {
				apsTxEventPost(e, APS_TX_EVENT_DONE, APS_STATUS_NO_SHORT_ADDRESS);
			}
		}
	}
}

bool aps_txPending(void)
{
	uint8_t i;

	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		const aps_tx_cache_list_t *e = &aps_txCache_tbl[i];

		if (e->used && (e->state == APX_TX_CACHE_STA_WAITING_ACK ||
				e->state == APX_TX_CACHE_STA_ADDR_REQ)) {
			return TRUE;
		}
	}
	return FALSE;
}

void aps_txInit(void)
{
	uint8_t i;

	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];

		if (e->used) {
			zb_buf_free(bufOf(e->payload));
		}
		memset(&aps_txCache_tbl[i], 0, sizeof(aps_tx_cache_list_t));
	}
}

/* NWK_addr_rsp of ZDO for a held frame (aps.md 4.3, zdp payload: sequence,
 * status, IEEE address, NWK address). TRUE when it released a frame. */
bool aps_nwkAddrRspReceived(const uint8_t *zdp, uint8_t len)
{
	uint8_t i;

	if (zdp == NULL || len < ZDP_ADDR_RSP_MIN || zdp[1] != ZDP_NO_STATUS) {
		return FALSE;
	}
	for (i = 0; i < APS_TX_CACHE_TABLE_SIZE; i++) {
		aps_tx_cache_list_t *e = &aps_txCache_tbl[i];
		uint16_t ref = 0;

		if (!e->used || e->state != APX_TX_CACHE_STA_ADDR_REQ ||
		    e->dstAddrMode != APS_LONG_DSTADDR_WITHEP || e->zdpSeqnoAddrReq != zdp[0] ||
		    memcmp(e->dstAddr.addr_long, zdp + 2, sizeof(addrExt_t)) != 0) {
			continue;
		}
		(void)zb_NwkAddrMapAdd(zbi_get16(zdp + 10), (uint8_t *)zdp + 2, &ref);
		apsTxEventPost(e, APS_TX_EVENT_TX_TODO, 0);
		return TRUE;
	}
	return FALSE;
}

/* ---- frame headers and commands --------------------------------------------- */

uint8_t aps_hdrBuild(uint8_t *p, const aps_hdr_t *h)
{
	uint8_t *q = p;
	uint8_t type = APS_FC_TYPE(h->fc);
	uint8_t delivery = APS_FC_DELIVERY(h->fc);
	bool cmdAck = type == APS_FC_ACK && (h->fc & APS_FC_ACKFMT);

	*q++ = h->fc;
	if (type == APS_FC_CMD || cmdAck) {
		*q++ = h->counter;
		return (uint8_t)(q - p);
	}
	if (type == APS_FC_INTERPAN) {
		if (delivery == APS_DELIVERY_GROUP) {
			q = zbi_put16(q, h->group);
		}
		q = zbi_put16(q, h->cluster);
		q = zbi_put16(q, h->profile);
		return (uint8_t)(q - p);
	}
	if (type == APS_FC_DATA && delivery == APS_DELIVERY_GROUP) {
		q = zbi_put16(q, h->group);
	} else {
		*q++ = h->dstEp;
	}
	q = zbi_put16(q, h->cluster);
	q = zbi_put16(q, h->profile);
	*q++ = h->srcEp;
	*q++ = h->counter;
	if (h->fc & APS_FC_EXT) {
		*q++ = h->extFc;
		*q++ = h->block;
		if (type == APS_FC_ACK) {
			*q++ = h->ackBits;
		}
	}
	return (uint8_t)(q - p);
}

/* Writes the unsecured command frame; aux octets are left free for security. */
static void cmdWrite(uint8_t *out, const aps_cmdReq_t *req, uint8_t aux, uint8_t counter)
{
	out[0] = APS_FC_CMD | (req->ackRequest ? APS_FC_ACKREQ : 0) | (aux ? APS_FC_SECURITY : 0);
	out[1] = counter;
	memcpy(out + 2 + aux, req->cmd, req->len);
}

uint8_t aps_cmdFrameBuild(uint8_t *out, const aps_cmdReq_t *req)
{
	/* Commands carry the source address (ss.md 6.1). */
	uint8_t aux = req->apsSecure ? SS_APS_AUX_LEN(req->keyId, TRUE) : 0;

	cmdWrite(out, req, aux, aps_get_counter_value());
	if (aux == 0) {
		return (uint8_t)(2 + req->len);
	}
	if (!ss_apsSecure(out, 2, req->len, req->dstExt, req->keyId, TRUE)) {
		return 0;
	}
	return (uint8_t)(2 + aux + req->len + SS_MIC_LEN);
}

/* Sets what apsTxDataPost does not take and sends the new entry. */
static void txLaunch(aps_tx_cache_list_t *e, uint8_t flags, uint8_t radius)
{
	e->resv[1] = flags;
	e->blockNum = radius;
	txStart(e);
}

/* Queues the APDU of len octets that lies at TX_CMD_OFS of nb. Takes nb. */
static bool pduLaunch(zb_buf_t *nb, uint8_t len, uint16_t dstAddr, uint8_t handle, uint8_t flags, uint8_t radius)
{
	uint8_t *pdu = nb->buf + TX_CMD_OFS;
	aps_hdr_t h;
	apsdeDataConf_t cnf;
	aps_tx_cache_list_t *e;

	(void)aps_hdrParse(&h, pdu, len); /* complete by construction */
	pdu[-1] = len;
	memset(&cnf, 0, sizeof cnf);
	cnf.dstAddr.addr_short = dstAddr;
	cnf.dstAddrMode = APS_SHORT_DSTADDR_WITHEP;
	cnf.dstEndpoint = h.dstEp;
	cnf.srcEndpoint = h.srcEp;
	cnf.handle = handle;
	cnf.apsCnt = h.counter;
	cnf.clusterId = h.cluster;

	e = apsTxDataPost((h.fc & APS_FC_ACKREQ) != 0, FALSE, FALSE, pdu, &cnf);
	if (e == NULL) {
		zb_buf_free(nb);
		return FALSE;
	}
	txLaunch(e, flags, radius);
	return TRUE;
}

bool aps_cmdSend(const aps_cmdReq_t *req)
{
	zb_buf_t *nb;
	uint8_t flags = 0;

	if (req == NULL || req->cmd == NULL || req->len == 0 || req->len > TX_ASDU_MAX) {
		return FALSE;
	}
	nb = zb_buf_allocate();
	if (nb == NULL) {
		return FALSE;
	}
	/* Plaintext: security is applied when it is sent (aps.md 6.3). */
	cmdWrite(nb->buf + TX_CMD_OFS, req, 0, aps_get_counter_value());
	if (req->apsSecure) {
		flags |= TXF_APS_SECURE | TXF_EXT_NONCE | (req->keyId & TXF_KEYID_MASK);
	}
	if (req->nwkSecure) {
		flags |= TXF_NWK_SECURE;
	}
	if (req->noRouteDiscovery) {
		flags |= TXF_NO_DISC_ROUTE;
	}
	return pduLaunch(nb, (uint8_t)(2 + req->len), req->dstAddr, req->handle, flags, req->radius);
}

bool aps_relaySend(uint16_t dstAddr, const uint8_t *apdu, uint8_t len, uint8_t handle)
{
	aps_hdr_t h;
	zb_buf_t *nb;

	if (apdu == NULL || len == 0 || len > TX_RELAY_MAX || !aps_hdrParse(&h, apdu, len) ||
	    h.hdrLen > len || len - h.hdrLen > TX_ASDU_MAX) {
		return FALSE;
	}
	nb = zb_buf_allocate();
	if (nb == NULL) {
		return FALSE;
	}
	memcpy(nb->buf + TX_CMD_OFS, apdu, len); /* sent unchanged: no security is added */
	return pduLaunch(nb, len, dstAddr, handle, 0, 1);
}

/* ---- data requests ----------------------------------------------------------- */

/* A confirm for a request that did not enter the cache. */
void aps_cnfFill(apsdeDataConf_t *cnf, const aps_data_req_t *req)
{
	memset(cnf, 0, sizeof *cnf);
	memcpy(&cnf->dstAddr, &req->aps_addr, sizeof cnf->dstAddr);
	cnf->dstAddrMode = req->dst_addr_mode;
	cnf->dstEndpoint =
		(req->dst_addr_mode == APS_SHORT_GROUPADDR_NOEP) ? 0 : req->aps_addr.dst_endpoint;
	cnf->srcEndpoint = req->src_endpoint;
	cnf->handle = req->handle;
	cnf->apsCnt = req->apsCnt;
	cnf->clusterId = req->cluster_id;
}

void aps_reqConfirm(const aps_data_req_t *req, uint8_t status)
{
	apsdeDataConf_t cnf;

	aps_cnfFill(&cnf, req);
	aps_confirm(&cnf, status);
}

/* One frame of a request, to its destination with its handle and counter. The
 * ASDU is copied; the caller keeps its own. Returns APS_STATUS_SUCCESS when the
 * entry is queued, TXQ_NOBUF when no buffer was available, else the status. */
static uint8_t txQueue(const aps_data_req_t *req, const uint8_t *asdu, uint8_t len)
{
	zb_buf_t *nb;
	aps_hdr_t h;
	uint8_t mode = req->dst_addr_mode;
	uint8_t delivery = APS_DELIVERY_UNICAST;
	uint8_t hl, flags = 0;
	uint8_t *pdu;
	bool ackNeed = FALSE, unicast;
	apsdeDataConf_t cnf;
	aps_tx_cache_list_t *e;

	memset(&h, 0, sizeof h);
	h.cluster = req->cluster_id;
	h.profile = req->profile_id;
	h.srcEp = req->src_endpoint;
	h.counter = req->apsCnt;
	h.extFc = req->extFrameCtrl;
	h.block = req->blockNum;
	h.dstEp = req->aps_addr.dst_endpoint;

	if (mode == APS_SHORT_GROUPADDR_NOEP) {
		if (NIB_GET_USE_MULTICAST()) {
			delivery = APS_DELIVERY_BROADCAST;
			h.dstEp = 0xff;
			flags |= TXF_NWK_MCAST;
		} else {
			delivery = APS_DELIVERY_GROUP;
			h.group = req->aps_addr.dst_group_addr;
		}
	} else if (mode == APS_SHORT_DSTADDR_WITHEP &&
		   !ZBI_IS_UNICAST(req->aps_addr.dst_short_addr)) {
		delivery = APS_DELIVERY_BROADCAST;
	}
	unicast = delivery == APS_DELIVERY_UNICAST;
	h.fc = (uint8_t)(APS_FC_DATA | (delivery << 2));
	/* The acknowledgement of an aliased frame would go to the alias. */
	if (unicast && !req->useAlias && (req->tx_options & APS_TX_OPT_ACK_TX)) {
		h.fc |= APS_FC_ACKREQ;
		ackNeed = TRUE;
	}
	if (req->extFrameCtrl != 0) {
		h.fc |= APS_FC_EXT;
	}
	if (unicast && (req->tx_options & APS_TX_OPT_SECURITY_ENABLED)) {
		flags |= TXF_APS_SECURE | SS_KEYID_DATA;
		if (req->tx_options & APS_TX_OPT_INCLUDE_NONCE) {
			flags |= TXF_EXT_NONCE;
		}
	}
	if (req->enableNWKsecurity) {
		flags |= TXF_NWK_SECURE;
	}
	if (req->tx_options & APS_TX_OPT_UNICAST_SKIP_ROUTING) {
		flags |= TXF_SKIP_ROUTING;
	}

	nb = zb_buf_allocate();
	if (nb == NULL) {
		return TXQ_NOBUF;
	}
	pdu = nb->buf + TX_CMD_OFS;
	hl = aps_hdrBuild(pdu, &h);
	if (len) {
		memcpy(pdu + hl, asdu, len);
	}
	pdu[-1] = (uint8_t)(hl + len);

	aps_cnfFill(&cnf, req);
	e = apsTxDataPost(ackNeed, mode == APS_LONG_DSTADDR_WITHEP, FALSE, pdu, &cnf);
	if (e == NULL) {
		zb_buf_free(nb);
		return cnf.status;
	}
	if (req->useAlias) {
		zbi_put16(nb->buf, req->aliasSrcAddr);
		nb->buf[TX_ALIAS_LEN - 1] = req->aliasSeqNum;
		e->resv[0] = 1;
	}
	txLaunch(e, flags, req->radius);
	return APS_STATUS_SUCCESS;
}

bool aps_dstIsSelf(uint8_t dstMode, const aps_address_t *addr)
{
	if (!g_zbNwkCtx.joined) {
		return FALSE;
	}
	if (dstMode == APS_SHORT_DSTADDR_WITHEP) {
		return addr->dst_short_addr == NIB_NETWORK_ADDRESS();
	}
	return dstMode == APS_LONG_DSTADDR_WITHEP &&
	       memcmp(addr->dst_ext_addr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) == 0;
}

void aps_selfInd(aps_data_ind_t *ind, const aps_data_req_t *req, uint8_t dstEp, uint8_t counter, uint16_t len)
{
	uint16_t own = NIB_NETWORK_ADDRESS();

	memset(ind, 0, sizeof *ind);
	ind->dst_addr_mode = APS_SHORT_DSTADDR_WITHEP;
	ind->dst_ep = dstEp;
	ind->dst_addr = own;
	ind->src_addr_mode = APS_SHORT_SRCADDR_WITHEP;
	ind->src_ep = req->src_endpoint;
	ind->src_short_addr = own;
	ind->srcMacAddr = own;
	ind->profile_id = req->profile_id;
	ind->cluster_id = req->cluster_id;
	ind->asduLength = len;
	ind->aps_counter = counter;
	ind->status = APS_STATUS_SUCCESS;
	/* The security the frame would have had: receivers refuse some requests
	 * that arrive without any. */
	ind->security_status =
		((req->tx_options & APS_TX_OPT_SECURITY_ENABLED) ? SECURITY_IN_APSLAYER : 0) |
		(req->enableNWKsecurity ? SECURITY_IN_NWKLAYER : 0);
}

/* A request to the device itself (port-commits.md, 6c10509): confirmed, and
 * indicated in the same buffer, whose ASDU lies behind the indication. Takes
 * the buffer. */
static void selfDeliver(zb_buf_t *buf, const aps_data_req_t *req)
{
	aps_data_ind_t ind;
	uint8_t *asdu = buf->buf + TX_ASDU_OFS;

	if (TX_ASDU_OFS + (uint16_t)req->asdu_length > ZB_BUF_SIZE) {
		aps_reqConfirm(req, APS_STATUS_INVALID_PARAMETER);
		zb_buf_free(buf);
		return;
	}
	memmove(asdu, req->asdu, req->asdu_length);
	aps_selfInd(&ind, req, req->aps_addr.dst_endpoint, req->apsCnt, req->asdu_length);
	ind.asdu = asdu;
	memcpy(buf->buf, &ind, sizeof ind);
	aps_reqConfirm(req, APS_STATUS_SUCCESS);
	(void)zb_TaskPost(af_aps_data_entry, buf); /* consumes buf in any case */
}

/* A frame to the device itself (aps.md 4.3, binding): no frame, a local
 * indication to the registered endpoint, no confirm. */
static void deliverLocal(const aps_data_req_t *req, const uint8_t *asdu, uint8_t dstEp, uint8_t counter)
{
	aps_data_ind_t ind;
	uint8_t *d;

	aps_selfInd(&ind, req, dstEp, counter, req->asdu_length);
	d = aps_evInd(&ind, asdu, req->asdu_length);
	if (d != NULL) {
		zb_TaskPost(af_aps_data_entry, d);
	}
}

/* One destination of a binding job. Returns 0 when it is done, or
 * TXQ_NOBUF when it must wait (final FALSE). */
static uint8_t bindDest(bindJob_t *job, const bind_dst_list *d, bool final)
{
	aps_data_req_t r = job->req;
	bool first = job->next == 0;
	uint8_t st;

	/* The list has the modes of a request, group or IEEE address, not the
	 * APS_BIND_DST_ADDR_* of the old table format. */
	r.dst_addr_mode = d->dst_addr_mode;
	r.aps_addr = d->aps_addr;
	if (r.dst_addr_mode == APS_LONG_DSTADDR_WITHEP &&
	    memcmp(r.aps_addr.dst_ext_addr, NIB_IEEE_ADDRESS(), sizeof(addrExt_t)) == 0) {
		deliverLocal(&r, job->asdu, r.aps_addr.dst_endpoint,
			     first ? r.apsCnt : aps_get_counter_value());
		return 0;
	}
	if (!first) {
		r.handle = aps_handleAlloc();
	}
	if (r.handle == 0xff) {
		if (!final) {
			return TXQ_NOBUF;
		}
		r.handle = 0;
		st = APS_STATUS_INTERNAL_BUF_FULL;
	} else {
		if (!first) {
			r.apsCnt = aps_get_counter_value();
		}
		st = txQueue(&r, job->asdu, r.asdu_length);
		if (st == TXQ_NOBUF) {
			if (!final) {
				return TXQ_NOBUF;
			}
			st = APS_STATUS_INTERNAL_BUF_FULL;
		}
	}
	if (st != APS_STATUS_SUCCESS) {
		aps_reqConfirm(&r, st);
	}
	return 0;
}

static bind_dst_list *bindItems(bindJob_t *job)
{
	bind_dst_list_tbl *tbl = (bind_dst_list_tbl *)((uint8_t *)job + sizeof(bindJob_t));

	return tbl->list;
}

/* Sends the destinations one by one, BIND_STEP_MS apart (aps.md 4.3). A
 * destination that finds no buffer waits and is not skipped. */
static int bindRun(void *arg)
{
	bindJob_t *job = (bindJob_t *)arg;
	bind_dst_list *items = bindItems(job);

	while (job->next < job->n) {
		uint8_t st = bindDest(job, &items[job->next], FALSE);

		if (st == TXQ_NOBUF) {
			if (ev_timer_taskPost(bindRun, job, BIND_STEP_MS) != NULL) {
				return -1;
			}
			(void)bindDest(job, &items[job->next], TRUE);
		}
		job->next++;
		if (job->next < job->n && ev_timer_taskPost(bindRun, job, BIND_STEP_MS) != NULL) {
			return -1;
		}
	}
	ev_buf_free((uint8_t *)job);
	return -1;
}

static void bindingStart(const aps_data_req_t *req)
{
	uint16_t size = (uint16_t)(sizeof(bindJob_t) + BIND_TBL_HDR +
			 APS_BINDING_TABLE_SIZE * sizeof(bind_dst_list));
	bindJob_t *job = (bindJob_t *)ev_buf_allocate(size);
	bind_dst_list_tbl *tbl;
	uint8_t st;

	if (job == NULL) {
		aps_reqConfirm(req, APS_STATUS_INTERNAL_BUF_FULL);
		return;
	}
	memset(job, 0, size);
	job->req = *req;
	job->req.asdu = job->asdu;
	memcpy(job->asdu, req->asdu, req->asdu_length);
	tbl = (bind_dst_list_tbl *)((uint8_t *)job + sizeof(bindJob_t));

	st = aps_search_dst_from_bind_tbl(&job->req, tbl);
	if (st != APS_STATUS_SUCCESS || tbl->totalCnt == 0) {
		aps_reqConfirm(req, st != APS_STATUS_SUCCESS ? st : APS_STATUS_NO_BOUND_DEVICE);
		ev_buf_free((uint8_t *)job);
		return;
	}
	job->n = tbl->totalCnt > APS_BINDING_TABLE_SIZE ? APS_BINDING_TABLE_SIZE : tbl->totalCnt;
	job->next = 0;
	(void)bindRun(job);
}

uint8_t apsDataRequest(aps_data_req_t *dataReq, uint8_t *asdu, uint8_t length)
{
	zb_buf_t *buf;
	uint8_t *copy;
	uint8_t h;

	if (length > TX_ASDU_MAX) {
		return 0x06;
	}
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return 0x39;
	}
	/* The confirm of a Device_annce is acted on here (aps.md 3.4). */
	if (dataReq->profile_id == 0 && dataReq->cluster_id == DEVICE_ANNCE_CLID &&
	    aps_txGet(APS_CMD_HANDLE_DEVICE_ANNOUNCE) == NULL) {
		h = APS_CMD_HANDLE_DEVICE_ANNOUNCE;
	} else {
		h = aps_handleAlloc();
	}
	if (h == 0xff) {
		zb_buf_free(buf);
		return 0x39;
	}
	dataReq->handle = h;
	copy = buf->buf + TX_ASDU_OFS;
	if (length != 0 && asdu != NULL) {
		memcpy(copy, asdu, length);
	}
	memcpy(buf->buf, dataReq, sizeof *dataReq);
	memcpy(buf->buf + __builtin_offsetof(aps_data_req_t, asdu), &copy, sizeof copy);
	buf->buf[__builtin_offsetof(aps_data_req_t, asdu_length)] = length;
	if (zb_TaskPost(aps_data_request, buf) != ZB_RET_OK) {
		return 0x39;
	}
	return 0;
}

void aps_data_request(void *p)
{
	zb_buf_t *buf = (zb_buf_t *)p;
	aps_data_req_t req;
	uint8_t st;

	if (buf == NULL) {
		return;
	}
	memcpy(&req, buf->buf, sizeof req);
	if (req.asdu == NULL) {
		zb_buf_free(buf);
		return;
	}
	if (req.asdu < buf->buf || req.asdu + req.asdu_length > buf->buf + ZB_BUF_SIZE ||
	    req.asdu_length > TX_ASDU_MAX) {
		aps_reqConfirm(&req, APS_STATUS_INVALID_PARAMETER);
		zb_buf_free(buf);
		return;
	}
	if (req.tx_options & APS_TX_OPT_INTRA_PAN) {
		aps_interPanSend(buf); /* takes the buffer */
		return;
	}
	if (aps_dstIsSelf(req.dst_addr_mode, &req.aps_addr)) {
		selfDeliver(buf, &req); /* takes the buffer */
		return;
	}

	switch (req.dst_addr_mode) {
	case APS_SHORT_GROUPADDR_NOEP:
	case APS_SHORT_DSTADDR_WITHEP:
	case APS_LONG_DSTADDR_WITHEP:
		st = txQueue(&req, req.asdu, req.asdu_length);
		if (st == TXQ_NOBUF) {
			st = APS_STATUS_INTERNAL_BUF_FULL;
		}
		if (st != APS_STATUS_SUCCESS) {
			aps_reqConfirm(&req, st);
		}
		break;
	default:
		if (req.extFrameCtrl != 0) {
			ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_APS_PARAM);
			aps_reqConfirm(&req, APS_STATUS_INVALID_PARAMETER);
		} else {
			bindingStart(&req);
		}
		break;
	}
	zb_buf_free(buf);
}
