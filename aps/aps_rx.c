/* SPDX-License-Identifier: Apache-2.0 */
/* APS reception (aps.md 7, 7.4 to 7.6, 11.1 to 11.3): header parsing, the
 * NLDE-DATA indication, acknowledgements, duplicate records, group delivery
 * and the acceptance of commands by role. Who defines what: see aps_int.h.
 *
 * Every length is checked against the frame control before a field is read.
 * The buffer of an indication is consumed on every path. */
#include "aps_int.h"
#include "nwk.h"
#include "nwk_nib.h"
#include "nwk_ctx.h"
#include "nwk_addr_map.h"
#include "zb_af.h"
#include "zb_task_queue.h"

/* Where an indication's payload sits: behind aps_data_ind_t at the start. */
#define RX_IND_OFF   ((sizeof(aps_data_ind_t) + 3u) & ~3u)
/* Where an acknowledgement APDU sits in its buffer: behind the NLDE request
 * and the headroom that NWK and MAC need. */
#define ACK_APDU_OFF 96
/* Duplicate records age in whole seconds and hold 7 at most (aps.md 7.4). */
#define DUP_LIFE_MAX 7

/* The buffer layout must leave NWK and MAC their headroom. */
typedef char apsRxAckRoom[(ACK_APDU_OFF >= sizeof(zb_mscp_data_req_t)) ? 1 : -1];
typedef char apsRxIndRoom[(RX_IND_OFF + SS_APS_AUX_MAX + 127 + SS_MIC_LEN <= ZB_BUF_SIZE) ? 1 : -1];

static apsDataIndCb_t dataIndObserver;

void zb_apsDataIndRegister(apsDataIndCb_t cb)
{
	dataIndObserver = cb;
}

/* ---- header ------------------------------------------------------------- */

bool aps_hdrParse(aps_hdr_t *h, const uint8_t *p, uint8_t len)
{
	uint8_t type, base;
	bool grouped = FALSE;

	memset(h, 0, sizeof *h);
	if (len < 1) {
		return FALSE;
	}
	h->fc = p[0];
	type = (uint8_t)APS_FC_TYPE(h->fc);

	if (type == APS_FC_CMD || (type == APS_FC_ACK && (h->fc & APS_FC_ACKFMT))) {
		if (len < (type == APS_FC_CMD ? 3 : 2)) {
			return FALSE;
		}
		h->counter = p[1];
		h->hdrLen = 2; /* a command identifier is payload, see aps_int.h */
		return TRUE;
	}
	if (type == APS_FC_INTERPAN) {
		return FALSE; /* parsed by aps_intrp.c */
	}
	if (type == APS_FC_DATA) {
		if (APS_FC_DELIVERY(h->fc) == 1) {
			return FALSE; /* reserved delivery mode */
		}
		grouped = APS_FC_DELIVERY(h->fc) == APS_DELIVERY_GROUP;
	}

	base = grouped ? 9 : 8;
	if (len < base) {
		return FALSE;
	}
	if (grouped) {
		h->group = zbi_get16(p + 1);
	} else {
		h->dstEp = p[1];
	}
	{
		const uint8_t *q = p + base - 6;

		h->cluster = zbi_get16(q);
		h->profile = zbi_get16(q + 2);
		h->srcEp = q[4];
		h->counter = q[5];
	}
	h->hdrLen = base;

	if (h->fc & APS_FC_EXT) {
		if (type == APS_FC_ACK) {
			/* Block acknowledgement: extended frame control, block, bitfield. */
			if (len < (uint8_t)(base + 3)) {
				return FALSE;
			}
			h->extFc = p[base];
			h->block = p[base + 1];
			h->ackBits = p[base + 2];
			h->hdrLen = (uint8_t)(base + 3);
			return TRUE;
		}
		if (len < (uint8_t)(base + 1)) {
			return FALSE;
		}
		h->extFc = p[base];
		h->hdrLen = (uint8_t)(base + 1);
		if ((h->extFc & 3) != 0) {
			if (len < (uint8_t)(base + 2)) {
				return FALSE;
			}
			h->block = p[base + 1];
			h->hdrLen = (uint8_t)(base + 2);
		}
	}
	return TRUE;
}

/* ---- duplicates (aps.md 7.4) -------------------------------------------- */

/* The address map entry of a short address in use, or NULL. */
static zb_addr_map_entry_t *dupEntry(uint16_t shortAddr)
{
	uint16_t i;

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		zb_addr_map_entry_t *e = &g_nwkAddrMap.addrMap[i];

		if (e->used && e->shortAddr == shortAddr) {
			return e;
		}
	}
	return NULL;
}

/* Sources without an address map entry: the one heard longest ago gives way. */
#define DUP_OTHERS 8

static struct {
	uint16_t addr;
	uint8_t cnt;
	uint8_t clock; /* 0: free */
} _attribute_aligned_(4) dupOthers[DUP_OTHERS];

static bool dupOther(uint16_t addr, uint8_t counter, uint8_t life)
{
	uint8_t i;
	uint8_t slot = 0;
	bool dup;

	for (i = 0; i < DUP_OTHERS; i++) {
		if (dupOthers[i].clock != 0 && dupOthers[i].addr == addr) {
			slot = i;
			break;
		}
		if (dupOthers[i].clock < dupOthers[slot].clock) {
			slot = i;
		}
	}
	dup = dupOthers[slot].clock != 0 && dupOthers[slot].addr == addr &&
	      dupOthers[slot].cnt == counter;
	dupOthers[slot].addr = addr;
	dupOthers[slot].cnt = counter;
	dupOthers[slot].clock = life;
	return dup;
}

uint8_t aps_duplicate_check(uint16_t src_addr, uint8_t aps_counter)
{
	zb_addr_map_entry_t *e = dupEntry(src_addr);
	uint16_t life;
	bool dup;

	life = (uint16_t)APS_ACK_EXPIRY * (uint16_t)APS_MAX_FRAME_RETRIES + 1u;
	if (life > DUP_LIFE_MAX) {
		life = DUP_LIFE_MAX;
	}
	if (e == NULL) {
		return dupOther(src_addr, aps_counter, (uint8_t)life) ? 1 : 0;
	}
	dup = e->aps_dup_clock != 0 && e->aps_dup_cnt == aps_counter;
	e->aps_dup_cnt = aps_counter;
	e->aps_dup_clock = (uint8_t)life;
	return dup ? 1 : 0;
}

void aps_dupTick(void)
{
	uint16_t i;

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		zb_addr_map_entry_t *e = &g_nwkAddrMap.addrMap[i];

		if (e->aps_dup_clock != 0) {
			e->aps_dup_clock--;
		}
	}
	for (i = 0; i < DUP_OTHERS; i++) {
		if (dupOthers[i].clock != 0) {
			dupOthers[i].clock--;
		}
	}
}

bool aps_dupPending(void)
{
	uint16_t i;

	for (i = 0; i < DUP_OTHERS; i++) {
		if (dupOthers[i].clock != 0) {
			return TRUE;
		}
	}

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		if (g_nwkAddrMap.addrMap[i].aps_dup_clock != 0) {
			return TRUE;
		}
	}
	return FALSE;
}

void aps_rxInit(void)
{
	uint16_t i;

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		g_nwkAddrMap.addrMap[i].aps_dup_cnt = 0;
		g_nwkAddrMap.addrMap[i].aps_dup_clock = 0;
	}
}

/* ---- acknowledgements (aps.md 11.3) -------------------------------------- */

bool aps_ackSend(const aps_data_ind_t *ind, const aps_hdr_t *h, bool secured, bool nwkSecured,
		 uint8_t block, uint8_t ackBits)
{
	zb_buf_t *buf;
	uint8_t *apdu;
	uint8_t n;
	addrExt_t *peer;

	buf = zb_buf_allocate();
	if (buf == NULL) {
		return FALSE;
	}
	apdu = buf->buf + ACK_APDU_OFF;

	{
		aps_hdr_t a;
		bool cmd = APS_FC_TYPE(h->fc) == APS_FC_CMD;

		a = *h; /* cluster, profile, counter */
		a.fc = APS_FC_ACK;
		if (cmd) {
			/* Command acknowledgements are never APS-secured. */
			a.fc |= APS_FC_ACKFMT;
			secured = FALSE;
		} else {
			/* Endpoints are swapped with respect to the data. */
			a.dstEp = h->srcEp;
			a.srcEp = h->dstEp;
			if ((h->extFc & 3) != 0) {
				a.fc |= APS_FC_EXT;
				a.extFc = 2; /* what 2.2.5.2.3 asks */
				a.block = block;
				a.ackBits = ackBits;
			}
		}
		n = aps_hdrBuild(apdu, &a);
		if (secured) {
			peer = zb_ExtAddrPtrByShortAddr(ind->src_short_addr);
			apdu[0] |= APS_FC_SECURITY;
			if (peer == NULL ||
			    !ss_apsSecure(apdu, n, 0, (const uint8_t *)peer, SS_KEYID_DATA, FALSE)) {
				zb_buf_free(buf);
				return FALSE;
			}
			n = (uint8_t)(n + SS_APS_AUX_LEN(SS_KEYID_DATA, FALSE) + SS_MIC_LEN);
		}
	}

	/* Route discovery is on; the acknowledgement is never repeated. */
	aps_nwkSend(buf, apdu, n, ind->src_short_addr, APS_SHORT_DSTADDR_WITHEP, 0, nwkSecured,
		    TRUE, FALSE, APS_CMD_HANDLE_ACK);
	return TRUE;
}

/* A received acknowledgement, data or command, block or not. */
static void rxAck(zb_buf_t *buf, uint16_t src, const aps_hdr_t *h)
{
	if ((h->fc & (APS_FC_ACKFMT | APS_FC_EXT)) == APS_FC_EXT) {
		(void)aps_fragAck(src, h); /* checks extFc */
	} else {
		aps_txAckReceived(src, h);
	}
	zb_buf_free(buf);
}

/* ---- commands (aps.md 7.6) ----------------------------------------------- */

/* dst is the own address or a broadcast one: only the network key and the
 * key switch are sent to all (R22 4.4.3, 4.4.6). */
static bool cmdAccepted(uint8_t id, uint16_t dst)
{
	if (!ZBI_IS_UNICAST(dst) && id != 0x05 && id != 0x09) {
		return FALSE;
	}
#if ZB_COORDINATOR_ROLE
	return id == 0x06 || id == 0x08 || id == 0x0F; /* Update-Device, Request-Key, Verify-Key */
#elif ZB_ROUTER_ROLE
	/* Remove-Device is accepted here only in a centralised network; ss decides. */
	return id == 0x05 || id == 0x07 || id == 0x09 || id == 0x0E || id == 0x0F || id == 0x10;
#else
	return id == 0x05 || id == 0x09 || id == 0x0F || id == 0x10;
#endif
}

/* ---- delivery ------------------------------------------------------------ */

/* Gives an indication to each member endpoint of a group. The copies are made
 * before the first one is posted, since the first post hands buf away. */
static void deliverGroup(zb_buf_t *buf, const aps_data_ind_t *ind, uint16_t group)
{
	uint8_t n = 0, i;
	uint8_t *eps;
	uint16_t off;

	if (aps_group_search_by_addr(group) == NULL) {
		zb_buf_free(buf);
		return;
	}
	eps = aps_group_ep_info_get(group, &n);
	if (eps == NULL || n == 0) {
		zb_buf_free(buf);
		return;
	}
	if (n > APS_EP_NUM_IN_GROUP_TBL) {
		n = APS_EP_NUM_IN_GROUP_TBL;
	}
	off = (uint16_t)(ind->asdu - buf->buf);

	for (i = 0; i < n; i++) {
		zb_buf_t *tgt = (i + 1 < n) ? zb_buf_allocate() : NULL;
		aps_data_ind_t x = *ind;

		if (tgt == NULL) {
			tgt = buf; /* the last one, or no memory for more */
			n = (uint8_t)(i + 1);
		} else {
			memcpy(tgt->buf, buf->buf, ZB_BUF_SIZE);
		}
		x.dst_addr_mode = APS_SHORT_GROUPADDR_NOEP;
		x.dst_addr = group;
		x.dst_ep = eps[i];
		x.asdu = tgt->buf + off;
		memcpy(tgt->buf, &x, sizeof x);
		zb_TaskPost(af_aps_data_entry, tgt);
	}
}

/* ---- NLDE-DATA.indication (aps.md 7.1) ----------------------------------- */

void aps_nwk_data_indication_cb(void *p)
{
	zb_buf_t *buf = (zb_buf_t *)p;
	nlde_data_ind_t nd;
	aps_hdr_t h;
	aps_data_ind_t ind;
	ss_apsCmdInd_t ci;
	uint8_t *frame;
	uint8_t *payload;
	uint8_t payloadLen, auxLen = 0;
	uint16_t nsduOff, groupAddr = 0;
	bool secured = FALSE, nwkSecured, isCmd, groupAps, groupNwk, group, ackOk;

	memcpy(&nd, buf->buf, sizeof nd);
	if (nd.nsdu == NULL || nd.nsduLen == 0 || nd.nsdu < buf->buf) {
		zb_buf_free(buf);
		return;
	}
	nsduOff = (uint16_t)(nd.nsdu - buf->buf);
	if (nsduOff + nd.nsduLen > ZB_BUF_SIZE || RX_IND_OFF + nd.nsduLen > ZB_BUF_SIZE) {
		zb_buf_free(buf);
		return;
	}
	/* 1. the header that the frame control announces must be present */
	if (!aps_hdrParse(&h, nd.nsdu, nd.nsduLen)) {
		zb_buf_free(buf);
		return;
	}
	if (APS_FC_TYPE(h.fc) == APS_FC_ACK) {
		rxAck(buf, nd.srcAddr, &h);
		return;
	}
	if (APS_FC_TYPE(h.fc) != APS_FC_DATA && APS_FC_TYPE(h.fc) != APS_FC_CMD) {
		zb_buf_free(buf);
		return;
	}

	nwkSecured = nd.securityUse;
	groupNwk = nd.dstAddrMode == APS_SHORT_GROUPADDR_NOEP;
	isCmd = APS_FC_TYPE(h.fc) == APS_FC_CMD;
	groupAps = !isCmd && APS_FC_DELIVERY(h.fc) == APS_DELIVERY_GROUP;

	group = groupAps || groupNwk;

	if (isCmd) {
		/* Commands are never fragmented: an extended header is dropped
		 * silently (aps.md 8.2). */
		if ((h.fc & APS_FC_EXT) || nd.srcAddr == NIB_NETWORK_ADDRESS() || groupNwk ||
		    (nd.dstAddr != NIB_NETWORK_ADDRESS() && ZBI_IS_UNICAST(nd.dstAddr))) {
			zb_buf_free(buf);
			return;
		}
	} else if (!groupAps && !groupNwk) {
		/* 2. unicast and broadcast data must match a local endpoint */
		if (!af_profileMatchedLocal(h.profile, h.dstEp)) {
			zb_buf_free(buf);
			return;
		}
	}
	if (group) {
		groupAddr = groupNwk ? nd.dstAddr : h.group;
	}

	/* 3. move the APDU to its final place, then remove APS security there */
	frame = buf->buf + RX_IND_OFF;
	memmove(frame, nd.nsdu, nd.nsduLen);
	memset(&ci, 0, sizeof ci);
	if (h.fc & APS_FC_SECURITY) {
		uint8_t len = nd.nsduLen;

		if (!ss_apsUnsecure(frame, h.hdrLen, &len, nd.srcAddr, &auxLen, &ci.sec)) {
			zb_buf_free(buf);
			return;
		}
		if ((uint16_t)h.hdrLen + auxLen + len > nd.nsduLen) {
			zb_buf_free(buf);
			return;
		}
		payloadLen = len;
		secured = TRUE;
	} else {
		payloadLen = (uint8_t)(nd.nsduLen - h.hdrLen);
	}
	payload = frame + h.hdrLen + auxLen;

	/* The command identifier is encrypted with the payload: it is known only
	 * now. */
	if (isCmd && (payloadLen == 0 || !cmdAccepted(payload[0], nd.dstAddr))) {
		zb_buf_free(buf);
		return;
	}

	memset(&ind, 0, sizeof ind);
	ind.dst_addr_mode = (group) ? APS_SHORT_GROUPADDR_NOEP : APS_SHORT_DSTADDR_WITHEP;
	ind.dst_ep = h.dstEp;
	ind.dst_addr = (group) ? groupAddr : nd.dstAddr;
	ind.src_addr_mode = APS_SHORT_SRCADDR_WITHEP;
	ind.src_ep = h.srcEp;
	ind.src_short_addr = nd.srcAddr;
	ind.profile_id = h.profile;
	ind.cluster_id = h.cluster;
	ind.asduLength = payloadLen;
	ind.asdu = payload;
	ind.rx_tick = nd.rxTime;
	ind.srcMacAddr = nd.srcMacAddr;
	ind.status = 0;
	ind.security_status =
		(secured ? SECURITY_IN_APSLAYER : 0) | (nwkSecured ? SECURITY_IN_NWKLAYER : 0);
	ind.lqi = nd.lqi;
	ind.rssi = buf->hdr.rssi;
	ind.aps_counter = h.counter;

	if (!isCmd && !g_zbNwkCtx.joined) {
		zb_buf_free(buf);
		return;
	}

	/* 4. blocks of a fragmented ASDU; aps_frag.c acknowledges them itself */
	if (!isCmd && (h.fc & APS_FC_EXT) && (h.extFc & 3) != 0) {
		memcpy(buf->buf, &ind, sizeof ind);
		aps_fragReceive(buf, &ind, &h, secured, nwkSecured);
		return;
	}

	/* 5. acknowledgement, if one is requested; otherwise the sender repeats */
	if ((h.fc & APS_FC_ACKREQ) && !groupNwk && ZBI_IS_UNICAST(nd.dstAddr) &&
	    (isCmd || APS_FC_DELIVERY(h.fc) == APS_DELIVERY_UNICAST)) {
		ackOk = aps_ackSend(&ind, &h, secured, nwkSecured, 0, 0);
		if (!ackOk) {
			zb_buf_free(buf);
			return;
		}
	}

	/* 6. duplicates are acknowledged above and not delivered again */
	if (aps_duplicate_check(nd.srcAddr, h.counter)) {
		zb_buf_free(buf);
		return;
	}

	/* 7. observer, then delivery */
	memcpy(buf->buf, &ind, sizeof ind);
	if (dataIndObserver != NULL) {
		dataIndObserver(buf);
	}

	if (isCmd) {
		ci.cmd = ind.asdu;
		ci.len = payloadLen;
		ci.srcAddr = nd.srcAddr;
		ci.dstAddr = nd.dstAddr;
		ci.srcMacAddr = nd.srcMacAddr;
		ci.nwkSecured = nwkSecured;
		ci.apsSecured = secured;
		ss_apsCmdHandle(buf, &ci);
		return;
	}
	if (group) {
		deliverGroup(buf, &ind, groupAddr);
		return;
	}
	zb_TaskPost(af_aps_data_entry, buf);
}
