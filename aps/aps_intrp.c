/* SPDX-License-Identifier: Apache-2.0 */
/* APS inter-PAN (aps.md 9, 11.4, Annex G): the compact frame for sending and
 * the indication of a received inter-PAN frame. Who defines what: see
 * aps_int.h.
 *
 * Layout of a request buffer: the NLDE request at the start, the two octets of
 * the NWK stub header at INTRP_STUB_OFF, the APS frame behind them. The NWK
 * request writes the stub and takes ownership of the buffer. */
#include "aps_int.h"
#include "nwk.h"
#include "nwk_nib.h"
#include "zb_af.h"
#include "zb_task_queue.h"
#include "ev_buffer.h"
#include "tl_zb_mac.h"

#define INTRP_STUB_OFF    96
#define INTRP_RX_OFF      ((sizeof(aps_data_ind_t) + 3u) & ~3u)
#define INTRP_EP_MAX      240
#define INTRP_HDR_UNICAST 5 /* frame control, cluster, profile */
#define INTRP_HDR_GROUP   7 /* frame control, group, cluster, profile */

/* The request and the stub must fit before the frame. */
typedef char apsIntrpRoom[(INTRP_STUB_OFF >= sizeof(zb_mscp_data_req_t)) ? 1 : -1];
typedef char apsIntrpReq[(INTRP_STUB_OFF >= sizeof(aps_data_req_t)) ? 1 : -1];

/* PAN identifier of the last inter-PAN sender, for a reply to that PAN
 * (aps.md 9). No header names the accessor; see the report. */
uint16_t aps_interPanPeerPanId;

/* What the confirm of a sent frame needs; NWK reports only the handle. The
 * slots are one event buffer, held while any confirm is awaited. */
#define INTRP_PENDING 4
#define INTRP_SIZE    (INTRP_PENDING * sizeof(apsdeDataConf_t))

/* A slot is busy while status is set. */
static apsdeDataConf_t *intrpPending;

/* The oldest slot is reused when all are busy. */
static uint8_t intrpNext;

static void intrpRelease(void)
{
	uint8_t i;

	for (i = 0; i < INTRP_PENDING; i++) {
		if (intrpPending[i].status) {
			return;
		}
	}
	(void)ev_buf_free((uint8_t *)intrpPending);
	intrpPending = NULL;
}

bool aps_interPanConfirm(uint8_t handle, uint8_t status)
{
	apsdeDataConf_t *c, cnf;

	if (intrpPending == NULL) {
		return FALSE;
	}
	for (c = intrpPending; c < intrpPending + INTRP_PENDING; c++) {
		if (c->status && c->handle == handle) {
			cnf = *c;
			cnf.status = FALSE;
			c->status = FALSE;
			intrpRelease();
			aps_confirm(&cnf, status);
			return TRUE;
		}
	}
	return FALSE;
}

/* The confirm of a request as AF will see it; status TRUE marks a busy slot.
 * Internal handles are not confirmed to AF. */
static void intrpCnfFill(apsdeDataConf_t *cnf, const aps_data_req_t *req)
{
	aps_cnfFill(cnf, req);
	cnf->status = TRUE;
	cnf->dstEndpoint = req->aps_addr.dst_endpoint;
}

void aps_interPanSend(zb_buf_t *buf)
{
	aps_data_req_t req;
	nlde_data_req_t nr;
	apsdeDataConf_t cnf;
	uint8_t *nsdu, *p;
	uint8_t mode, hl, len, status;

	memcpy(&req, buf->buf, sizeof req);
	mode = req.dst_addr_mode;
	len = req.asdu_length;
	hl = mode == APS_SHORT_GROUPADDR_NOEP ? INTRP_HDR_GROUP : INTRP_HDR_UNICAST;

	status = APS_STATUS_INVALID_PARAMETER;
	if (req.asdu == NULL || req.asdu < buf->buf ||
	    (uint16_t)(req.asdu - buf->buf) + len > ZB_BUF_SIZE) {
		goto fail;
	}
	/* Binding (0x00 and others) has no inter-PAN form. */
	if (mode != APS_SHORT_GROUPADDR_NOEP && mode != APS_SHORT_DSTADDR_WITHEP &&
	    mode != APS_LONG_DSTADDR_WITHEP) {
		goto fail;
	}
	status = APS_STATUS_ASDU_TOO_LONG;
	if ((uint16_t)INTRP_STUB_OFF + 2 + hl + len > ZB_BUF_SIZE) {
		goto fail;
	}

	/* The ASDU may lie anywhere in the buffer: move it first, then write the
	 * header in front of it. */
	nsdu = buf->buf + INTRP_STUB_OFF + 2;
	memmove(nsdu + hl, req.asdu, len);
	nsdu[0] = APS_FC_INTERPAN | (APS_DELIVERY_UNICAST << 2);
	p = nsdu + 1;
	if (mode == APS_SHORT_GROUPADDR_NOEP) {
		nsdu[0] = APS_FC_INTERPAN | (APS_DELIVERY_GROUP << 2);
		p = zbi_put16(p, req.aps_addr.dst_group_addr);
	}
	p = zbi_put16(p, req.cluster_id);
	(void)zbi_put16(p, req.profile_id);

	memset(&nr, 0, sizeof nr);
	nr.nsdu = nsdu;
	nr.nsduLen = (uint8_t)(hl + len);
	nr.ndsuHandle = req.handle;
	if (mode == APS_LONG_DSTADDR_WITHEP) {
		nr.addrMode = ZB_ADDR_64BIT_DEV;
		memcpy(nr.ieeAddr, req.aps_addr.dst_ext_addr, EXT_ADDR_LEN);
		nr.dstAddr = 0xFFFF;
	} else {
		/* The group address and the short address share their place. */
		nr.addrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
		nr.dstAddr = req.aps_addr.dst_short_addr;
	}
	memcpy(buf->buf, &nr, sizeof nr);
	if (req.handle < 0x40) {
		if (intrpPending == NULL) {
			intrpPending = (apsdeDataConf_t *)ev_buf_allocate(INTRP_SIZE);
			if (intrpPending == NULL) {
				status = APS_STATUS_TABLE_FULL;
				goto fail;
			}
			memset(intrpPending, 0, INTRP_SIZE);
		}
		intrpCnfFill(&intrpPending[intrpNext], &req);
		intrpNext = (uint8_t)((intrpNext + 1) % INTRP_PENDING);
	}
	nwk_interPanDataReq(buf, 0xFFFF);
	return;

fail:
	/* A request that could not be sent: its confirm goes out at once. */
	zb_buf_free(buf);
	if (req.handle < 0x40) {
		intrpCnfFill(&cnf, &req);
		aps_confirm(&cnf, status);
	}
}

void aps_interPanDataIndCb(void *p)
{
	zb_buf_t *buf = (zb_buf_t *)p;
	zb_mscp_data_ind_t mi;
	aps_data_ind_t ind;
	const uint8_t *f;
	uint8_t n, hl, ep, fc;
	uint16_t off;

	memcpy(&mi, buf->buf, sizeof mi);
	if (mi.msdu == NULL || mi.msdu < buf->buf) {
		goto drop;
	}
	off = (uint16_t)(mi.msdu - buf->buf);
	n = mi.msduLength;
	if (off + n > ZB_BUF_SIZE || n <= 2) {
		goto drop;
	}
	/* The first two octets are the NWK stub; APS starts behind them. */
	f = mi.msdu + 2;
	n = (uint8_t)(n - 2);
	fc = f[0];
	if (APS_FC_TYPE(fc) != APS_FC_INTERPAN || APS_FC_DELIVERY(fc) == 1) {
		goto drop;
	}
	hl = APS_FC_DELIVERY(fc) == APS_DELIVERY_GROUP ? INTRP_HDR_GROUP : INTRP_HDR_UNICAST;
	if (n < hl) {
		goto drop;
	}
	n = (uint8_t)(n - hl);
	if (INTRP_RX_OFF + n > ZB_BUF_SIZE) {
		goto drop;
	}

	memset(&ind, 0, sizeof ind);
	ind.dst_addr_mode = APS_SHORT_DSTADDR_WITHEP;
	ind.dst_addr = NIB_NETWORK_ADDRESS();
	if (hl == INTRP_HDR_GROUP) {
		ind.dst_addr_mode = APS_SHORT_GROUPADDR_NOEP;
		ind.dst_addr = zbi_get16(f + 1);
	}
	ind.cluster_id = zbi_get16(f + hl - 4);
	ind.profile_id = zbi_get16(f + hl - 2);

	/* The first registered endpoint whose simple descriptor lists the cluster
	 * as input or output. */
	for (ep = 1;; ep++) {
		af_simple_descriptor_t *sd = af_simpleDescGet(ep);

		if (sd != NULL && af_clsuterIdMatched(ind.cluster_id, sd)) {
			break;
		}
		if (ep == INTRP_EP_MAX) {
			goto drop;
		}
	}

	aps_interPanPeerPanId = mi.srcPanId;

	ind.dst_ep = ep;
	if (mi.srcAddr.addrMode == ZB_ADDR_64BIT_DEV) {
		ind.src_addr_mode = APS_LONG_SRCADDR_WITHEP;
		memcpy(ind.src_ext_addr, mi.srcAddr.addr.extAddr, EXT_ADDR_LEN);
		ind.srcMacAddr = ZBI_ADDR_NONE;
	} else {
		ind.src_addr_mode = APS_SHORT_SRCADDR_WITHEP;
		ind.src_short_addr = mi.srcAddr.addr.shortAddr;
		ind.srcMacAddr = mi.srcAddr.addr.shortAddr;
	}
	ind.asduLength = n;
	ind.asdu = buf->buf + INTRP_RX_OFF;
	ind.rx_tick = mi.timestamp;
	ind.lqi = mi.mpduLinkQuality;
	/* The ASDU moves behind the indication; the source may overlap it. */
	memmove(buf->buf + INTRP_RX_OFF, f + hl, n);
	memcpy(buf->buf, &ind, sizeof ind);
	zb_TaskPost(af_aps_data_entry, buf);
	return;

drop:
	zb_buf_free(buf);
}
