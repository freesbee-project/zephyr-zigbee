/* SPDX-License-Identifier: Apache-2.0 */
/* Link status (nwk-routing.md 1; nwk-frames.md 3.9): the periodic report of
 * the router and coordinator neighbours, its reception (outgoing costs,
 * sibling entries), and the ageing of the neighbours. Router roles only. */
#include "zbi.h"
#include "zb_buffer.h"
#include "tl_zb_mac.h"
#include "ev_timer.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

#if ZB_ROUTER_ROLE

/* Command identifier and options octets of the link status payload. */
#define LNK_CMD_OVERHEAD 2
/* Octets of one entry: address, costs. */
#define LNK_ENTRY_LEN    3
/* The entry count is a 5 bit field. */
#define LNK_MAX_ENTRIES  31
/* Jitter added to each period, in ms: small against the period. */
#define LNK_JITTER_MS    256u

static ev_timer_event_t *linkTimer;
static bool linkOn; /* link status is to be sent periodically */

static u32 linkPeriodMs(void)
{
	return (u32)g_zbNIB.linkStatusPeriod * 1000u + (u32)zb_random() % LNK_JITTER_MS;
}

/* One period: age the neighbours, then report. A period that is not joined does
 * neither. The period is read again for each run, so a change applies from the
 * next one (nwk-tables.md 1). */
static int linkTimerRun(void)
{
	nwk_linkAgeOrSend();
	if (g_zbNIB.linkStatusPeriod == 0) {
		return -1;
	}
	return (int)linkPeriodMs();
}

static int linkTimerCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&linkTimer, linkTimerRun());
}

void tl_zbNwkLinkStatusStop(void)
{
	linkOn = FALSE;
	zbi_timerStop(&linkTimer);
}

void tl_zbNwkLinkStatusStart(void)
{
	tl_zbNwkLinkStatusStop();
	tl_zbNwkSendLinkStatus();
	if (g_zbNIB.linkStatusPeriod != 0) {
		linkOn = TRUE;
		nwk_linkSecondTick();
	}
}

/* Starts the period timer, also again after the pool refused it. */
void nwk_linkSecondTick(void)
{
	if (linkOn && linkTimer == NULL && g_zbNIB.linkStatusPeriod != 0) {
		(void)zbi_timerStart(&linkTimer, linkTimerCb, linkPeriodMs());
	}
}

/* The router and coordinator neighbours with a measured link, ascending by
 * short address. Returns their number, at most TL_ZB_NEIGHBOR_TABLE_NUM. */
static u8 lnkCollect(linkStatus_entry_t *list)
{
	u8 idx, cnt = tl_zbNeighborTableNumGet();
	u8 n = 0;

	for (idx = 0; idx < cnt && n < TL_ZB_NEIGHBOR_TABLE_NUM; idx++) {
		tl_zb_normal_neighbor_entry_t *e = tl_zbNeighborEntryGetFromIdx(idx);
		linkStatus_entry_t ent;
		u8 j;

		if (e == NULL || e->deviceType == NWK_DEVICE_TYPE_ED || e->lqi == 0) {
			continue;
		}
		memset(&ent, 0, sizeof ent);
		ent.neighborNwkAddr = nwk_nbShort(e);
		ent.linkStatus.incomingCost = nwk_linkCost(e);
		ent.linkStatus.outingCost = e->outgoingCost;

		/* Insertion by short address. */
		j = n;
		while (j > 0 && list[j - 1].neighborNwkAddr > ent.neighborNwkAddr) {
			list[j] = list[j - 1];
			j--;
		}
		list[j] = ent;
		n++;
	}
	return n;
}

void tl_zbNwkSendLinkStatus(void)
{
	linkStatus_entry_t list[TL_ZB_NEIGHBOR_TABLE_NUM];
	u8 n, start, end, cnt, cap;
	bool secure, lastFrame;
	int budget;

	if (!g_zbNwkCtx.joined) {
		return;
	}
	n = lnkCollect(list);

	/* Entries per frame: what fits behind the header of the frame, with the
	 * security overhead when the frame is secured (nwk-frames.md 3.9). */
	secure = nwk_securityInUse();
	{
		nwk_hdr_t h;
		u8 hdrLen;

		nwk_cmdHdrInit(&h, NWK_BROADCAST_ROUTER_COORDINATOR, 1, NULL);
		h.frameControl.security = secure ? 1 : 0;
		hdrLen = getNwkHdrSize(&h);
		budget = (int)NWK_MAX_FRAME - (int)hdrLen - (secure ? SS_MIC_LEN : 0) -
			 LNK_CMD_OVERHEAD;
	}
	if (budget < 2 * LNK_ENTRY_LEN) {
		return;
	}
	cap = (u8)(budget / LNK_ENTRY_LEN);
	if (cap > LNK_MAX_ENTRIES) {
		cap = LNK_MAX_ENTRIES;
	}

	/* The first entry of each frame repeats the last entry of the one before,
	 * so the ranges of the frames overlap. Without neighbours one frame with
	 * no entries and both flags is sent. */
	start = 0;
	for (;;) {
		nwk_hdr_t h;
		nwkCmd_t cmd;
		nwk_frame_t f;

		end = (u8)(n - start > cap ? start + cap : n);
		cnt = (u8)(end - start);
		lastFrame = end == n;

		nwk_cmdHdrInit(&h, NWK_BROADCAST_ROUTER_COORDINATOR, 1, NULL);
		nwk_cmdClear(&cmd, NWK_CMD_LINK_STATUS);
		cmd.linkSt.options.entryCnt = cnt;
		cmd.linkSt.options.firstFrame = start == 0;
		cmd.linkSt.options.lastFrame = lastFrame;
		cmd.linkSt.linkStatusList = &list[start];
		if (nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_LINK_STATUS_CMD_HANDLE)) {
			/* One transmission, no retry, no broadcast record. */
			nwk_frameTransmit(&f, MAC_SHORT_ADDR_BROADCAST);
		}
		if (lastFrame) {
			break;
		}
		start = (u8)(end - 1);
	}
}

/* Own address listed or inside the range of the frame. p: the entries. */
static void lnkRange(const nwkCmd_t *cmd, const u8 *p, u16 own, bool *listed, u8 *listedCost,
		     bool *inRange)
{
	u8 k, n = cmd->linkSt.options.entryCnt;
	bool first = cmd->linkSt.options.firstFrame != 0;
	bool last = cmd->linkSt.options.lastFrame != 0;
	u16 lo, hi;

	*listed = FALSE;
	*listedCost = 0;
	for (k = 0; k < n; k++) {
		if (zbi_get16(p + LNK_ENTRY_LEN * k) == own) {
			*listed = TRUE;
			*listedCost = p[LNK_ENTRY_LEN * k + 2] & 0x07;
		}
	}
	/* A frame of no entries covers a range only when it has both flags. Its
	 * entries are ascending, so the range runs from the first entry to the last,
	 * open below with the first flag and above with the last flag. */
	if (n == 0 && !(first && last)) {
		*inRange = FALSE;
		return;
	}
	lo = first ? 0 : zbi_get16(p);
	hi = last ? 0xffffu : zbi_get16(p + LNK_ENTRY_LEN * (n - 1));
	*inRange = own >= lo && own <= hi;
}

void nwk_linkStatusCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	u16 src = rx->hdr.srcAddr;
	u16 own = NIB_NETWORK_ADDRESS();
	u8 n = cmd->linkSt.options.entryCnt;
	bool listed, inRange;
	u8 listedCost;
	tl_zb_normal_neighbor_entry_t *e;

	/* The count fixes the length (nwk-frames.md 3.9). */
	if (rx->payloadLen != LNK_CMD_OVERHEAD + LNK_ENTRY_LEN * n) {
		ZBI_DIAG(packetValidateDropCount);
		zb_buf_free(rx->buf);
		return;
	}
	lnkRange(cmd, rx->payload + LNK_CMD_OVERHEAD, own, &listed, &listedCost, &inRange);

	e = nwk_neTblGetByShortAddr(src);
	if (e != NULL && e->deviceType == NWK_DEVICE_TYPE_ED) {
		/* End devices send no link status. */
		zb_buf_free(rx->buf);
		return;
	}
	if (e == NULL) {
		/* A sibling is made when its IEEE address is known. */
		tl_zb_normal_neighbor_entry_t ne;
		addrExt_t ext;
		u16 idx = 0;

		if (rx->hdr.frameControl.srcIEEEAddr) {
			memcpy(ext, rx->hdr.srcIeeeAddr, sizeof(addrExt_t));
			if (tl_zbNwkAddrMapAdd(src, ext, &idx) != NWK_STATUS_SUCCESS) {
				zb_buf_free(rx->buf);
				return;
			}
		} else if (tl_zbExtAddrByShortAddr(src, ext, &idx) != 0) {
			zb_buf_free(rx->buf);
			return;
		}
		memset(&ne, 0, sizeof ne);
		ne.addrmapIdx = idx;
		ne.deviceType = (src == 0) ? NWK_DEVICE_TYPE_COORDINATOR : NWK_DEVICE_TYPE_ROUTER;
		ne.relationship = NEIGHBOR_IS_SIBLING;
		ne.rxOnWhileIdle = 1;
		ne.lqi = rx->lqi;
		/* A coordinator that lists this device may evict a neighbour. */
		e = tl_zbNeighborTableUpdate(&ne, (src == 0 && listed) ? 1 : 0);
		if (e == NULL) {
			zb_buf_free(rx->buf);
			return;
		}
	}
	e->deviceType = (src == 0) ? NWK_DEVICE_TYPE_COORDINATOR : NWK_DEVICE_TYPE_ROUTER;
	e->age = 0;
	if (listed) {
		/* The sender's incoming cost for us is our outgoing cost to it. */
		e->outgoingCost = listedCost;
	} else if (inRange) {
		e->outgoingCost = 0;
	}
	zb_buf_free(rx->buf);
}

void nwk_linkAgeOrSend(void)
{
	u8 idx, cnt;

	if (!g_zbNwkCtx.joined) {
		return;
	}
	cnt = tl_zbNeighborTableNumGet();
	for (idx = 0; idx < cnt; idx++) {
		tl_zb_normal_neighbor_entry_t *e = tl_zbNeighborEntryGetFromIdx(idx);
		u16 shortAddr;

		if (e == NULL || e->deviceType == NWK_DEVICE_TYPE_ED) {
			continue;
		}
		if (e->age != 0xff) {
			e->age++;
		}
		/* A limit of 0 would make every neighbour stale at once: no ageing. */
		if (g_zbNIB.routerAgeLimit != 0 && e->age >= g_zbNIB.routerAgeLimit) {
			shortAddr = nwk_nbShort(e);
			e->outgoingCost = 0;
			e->lqi = 0;
			e->transFailure = 0;
			e->age = 0;
			nwk_routeNeighborStale(shortAddr);
		}
	}
	tl_zbNwkSendLinkStatus();
}

#endif /* ZB_ROUTER_ROLE */
