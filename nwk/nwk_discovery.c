/* SPDX-License-Identifier: Apache-2.0 */
/* Beacons, network discovery, ED scan and the beacon payload (nwk-join.md 1,
 * 2, 6.3, 11; mac.md 10, 11).
 *
 * The scan confirm of the MAC is larger than a buffer, so only its leading
 * fields and the energy list are read; the discovery confirm carries the
 * status alone, the results are read from the discovery table (nwk-tables.md
 * 2.4). */
#include "zbi.h"
#include "zbi_tick.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

/* Channels of the ED scan confirm list and the beacon transmit offset. */
#define DISC_TX_OFFSET_NONE 0xffffffu
/* The beacon payload on the air; the structure may be padded at its end. */
#define DISC_BEACON_LEN     15
#define DISC_PROTOCOL_VER   2

/* ---- confirms ----------------------------------------------------------- */

/* NLME-NETWORK-DISCOVERY.confirm: the status only (nwk-join.md 2). */
static void discCnf(zb_buf_t *buf, uint8_t status)
{
	nlme_nwkDisc_cnf_t cnf;

	memset(&cnf, 0, sizeof cnf);
	cnf.status = status;
	memcpy(buf->buf, &cnf, sizeof cnf);
	ZB_SCHEDULE_TASK(zdo_nlmeDiscoveryCnf, buf);
}

/* NLME-ED-SCAN.confirm (zdo.md 6.16): status, then one octet per channel
 * visited, in order. The MAC list is copied out first, as both lie in buf. */
static void edCnf(zb_buf_t *buf, uint8_t status, uint8_t size)
{
	zb_mac_mlme_scan_conf_t *mc = (zb_mac_mlme_scan_conf_t *)buf->buf;
	uint8_t list[MAX_ED_SCAN_RESULTS_SUPPORTED];
	nlme_edScan_cnf_t cnf;

	memset(&cnf, 0, sizeof cnf);
	cnf.status = status;
	if (status == MAC_SUCCESS) {
		if (size > MAX_ED_SCAN_RESULTS_SUPPORTED) {
			size = MAX_ED_SCAN_RESULTS_SUPPORTED;
		}
		memcpy(list, mc->resultList.energyDetectList, size);
		memcpy(cnf.edList, list, size);
	}
	memcpy(buf->buf, &cnf, sizeof cnf);
	ZB_SCHEDULE_TASK(zdo_nlmeEdScanCnf, buf);
}

/* ---- scan requests ------------------------------------------------------ */

void zb_NwkNlmeNwkDiscRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_nwkDisc_req_t req __attribute__((aligned(4)));
	uint32_t chans;

	nwk_load(&req, buf->buf, sizeof req);
	if (g_zbNwkCtx.state != NLME_STATE_IDLE) {
		discCnf(buf, NWK_STATUS_INVALID_REQUEST);
		return;
	}
	chans = req.scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	if (chans == 0) {
		discCnf(buf, NWK_STATUS_INVALID_PARAMETER);
		return;
	}

	g_zbNwkCtx.state = NLME_STATE_DISC;
	if (!nwk_macScan(buf, chans, ACTIVE_SCAN, req.scanDuration)) {
		/* The buffer is still ours. */
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		discCnf(buf, NWK_STATUS_INVALID_REQUEST);
	}
}

void zb_NwkNlmeEDScanRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_edScan_req_t req __attribute__((aligned(4)));

	nwk_load(&req, buf->buf, sizeof req);
	if (g_zbNwkCtx.state != NLME_STATE_IDLE) {
		edCnf(buf, NWK_STATUS_INVALID_REQUEST, 0);
		return;
	}

	g_zbNwkCtx.state = NLME_STATE_ED_SCAN;
	if (!nwk_macScan(buf, req.scanChannels, ED_SCAN, req.scanDuration)) {
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		edCnf(buf, NWK_STATUS_INVALID_REQUEST, 0);
	}
}

/* MAC scan confirm for the discovery and the ED scan (nwk.c dispatches by
 * state). The status and the list size are read before the buffer is
 * rewritten. */
void nwk_discScanCnf(zb_buf_t *buf)
{
	zb_mac_mlme_scan_conf_t *mc = (zb_mac_mlme_scan_conf_t *)buf->buf;
	uint8_t status = mc->status;
	uint8_t size = mc->resultListSize;

	switch (g_zbNwkCtx.state) {
	case NLME_STATE_DISC:
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		discCnf(buf, status);
		break;
	case NLME_STATE_ED_SCAN:
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		edCnf(buf, status, size);
		break;
	default:
		zb_buf_free(buf);
		break;
	}
}

/* The superframe specification is 16 bits on the wire and in the PAN
 * descriptor. */

/* ---- beacon indication -------------------------------------------------- */

static bool discTxOffsetNone(const zb_mac_beacon_payload_t *bp)
{
	return bp->txoffset[0] == 0xff && bp->txoffset[1] == 0xff && bp->txoffset[2] == 0xff;
}

/* The parent that the entry describes was the parent before (rejoin). */
static bool discIsPrevParent(const zb_addition_neighbor_entry_t *e)
{
	zb_normal_neighbor_entry_t *p = nwk_parentGet();
	addrExt_t pe;
	uint16_t ps;

	if (p == NULL) {
		return FALSE;
	}
	ps = nwk_nbShort(p);
	nwk_nbExt(p, pe);
	if (e->addrMode == ADDR_MODE_EXT) {
		return memcmp(e->extAddr, pe, sizeof(addrExt_t)) == 0;
	}
	return e->shortAddr == ps;
}

/* nwk-join.md 1.2: potentialParent. The previous parent of a rejoin is
 * accepted without end device capacity. */
static bool discPotentialParent(const zb_mac_beacon_payload_t *bp,
				const zb_addition_neighbor_entry_t *e, bool rejoin)
{
	if (bp->stack_profile != g_zbNIB.stackProfile) {
		return FALSE;
	}
	if (rejoin && discIsPrevParent(e)) {
		return TRUE;
	}
#if ZB_ED_ROLE
	return bp->end_device_capacity != 0;
#else
	return bp->router_capacity != 0;
#endif
}

/* Stores a beacon in the discovery table (nwk-tables.md 2.4). */
static void discStore(const mac_panDesc_t *pd, const zb_mac_beacon_payload_t *bp,
		      const zb_superframe_spec_t *sf, bool rejoin)
{
	zb_addition_neighbor_entry_t e;
	uint16_t idx;

	memset(&e, 0, sizeof e);
	memcpy(e.extPanId, bp->extended_panid, sizeof(extPANId_t));
	if (pd->coordAddr.addrMode == ZB_ADDR_64BIT_DEV) {
		e.addrMode = ADDR_MODE_EXT;
		memcpy(e.extAddr, pd->coordAddr.addr.extAddr, sizeof(addrExt_t));
		/* The short address is needed to send to the parent: look it up. */
		e.shortAddr = ZBI_ADDR_NONE;
		if (zb_idxByExtAddr(&idx, e.extAddr) == 0) {
			uint16_t known = zb_shortAddrByIdx(idx);

			if (ZBI_IS_UNICAST(known)) {
				e.shortAddr = known;
			}
		}
	} else {
		e.addrMode = ADDR_MODE_SHORT;
		e.shortAddr = pd->coordAddr.addr.shortAddr;
	}
	e.panId = pd->coordPanId;
	e.logicChannel = pd->logicalChannel;
	e.depth = bp->device_depth;
	e.beaconOrder = sf->beaconOrder;
	e.superframeOrder = sf->superframeOrder;
	e.permitJoining = sf->associatePermit;
	e.routerCapacity = bp->router_capacity;
	e.edCapacity = bp->end_device_capacity;
	e.stackProfile = bp->stack_profile;
	e.deviceType = sf->panCoordinator ? NWK_DEVICE_TYPE_COORDINATOR : NWK_DEVICE_TYPE_ROUTER;
	e.lqi = pd->linkQuality;
	e.nwkUpdateId = bp->nwk_update_id;
	e.potentialParent = discPotentialParent(bp, &e, rejoin) ? 1 : 0;

	/* NWK_STATUS_NEIGHBOR_TABLE_FULL: the beacon is simply not kept. */
	(void)zb_AdditionNeighborTableUpdate(&e);
}

/* Formation counts the PANs per channel (nwk-join.md 6.1). */
#if !ZB_ED_ROLE
static void discCountPan(uint8_t channel)
{
	uint8_t *count;

	if (channel < ZB_MAC_CHANNEL_START || channel > ZB_MAC_CHANNEL_STOP) {
		return;
	}
	count = &g_zbNwkCtx.formationInfo.channel_pan_count[channel - ZB_MAC_CHANNEL_START];
	if (*count != 0xff) {
		(*count)++;
	}
}
#endif

#if ZB_ROUTER_ROLE
/* A joined router: PAN identifier conflict (nwk-join.md 11) and the depth of
 * a known neighbour. */
static void discRouterBeacon(const mac_panDesc_t *pd, const zb_mac_beacon_payload_t *bp)
{
	zb_normal_neighbor_entry_t *e;
	addrExt_t ext;

	if (!g_zbNwkCtx.joined) {
		return;
	}
	if (pd->coordPanId == NIB_PAN_ID() &&
	    memcmp(bp->extended_panid, g_zbNIB.extPANId, sizeof(extPANId_t)) != 0) {
		nwk_panIdBeacon(pd->coordPanId, bp->extended_panid);
	} else if (pd->coordPanId != NIB_PAN_ID()) {
		nwk_panIdHeard(pd->coordPanId);
	}
	if (pd->coordAddr.addrMode == ZB_ADDR_64BIT_DEV) {
		memcpy(ext, pd->coordAddr.addr.extAddr, sizeof(addrExt_t));
		e = nwk_neTblGetByExtAddr(ext);
	} else {
		e = nwk_neTblGetByShortAddr(pd->coordAddr.addr.shortAddr);
	}
	if (e != NULL) {
		e->depth = bp->device_depth;
	}
}
#endif

void zb_MacMlmeBeaconNotifyIndicationHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	zb_mlme_beacon_notify_ind_t *ind = (zb_mlme_beacon_notify_ind_t *)buf->buf;
	mac_panDesc_t pd;
	zb_mac_beacon_payload_t bp;
	zb_superframe_spec_t sf;
	const uint8_t *psdu;
	uint8_t len;

	/* psdu lies in buf: everything needed is copied before anything else. */
	memcpy(&pd, &ind->panDesc, sizeof pd);
	psdu = ind->psdu;
	len = ind->psduLength;
	if (psdu == NULL || len != DISC_BEACON_LEN) {
		zb_buf_free(buf);
		return;
	}
	memset(&bp, 0, sizeof bp);
	memcpy(&bp, psdu, DISC_BEACON_LEN);
	memset(&sf, 0, sizeof sf);
	memcpy(&sf, &pd.superframeSpec, sizeof pd.superframeSpec);

	if (bp.protocol_id != 0 || bp.protocol_version != DISC_PROTOCOL_VER ||
	    !discTxOffsetNone(&bp)) {
		zb_buf_free(buf);
		return;
	}

	switch (g_zbNwkCtx.state) {
	case NLME_STATE_DISC:
		if (sf.associatePermit &&
		    (ZB_ASSOCJOIN_PERMIT_PANID == 0xffff ||
		     pd.coordPanId == ZB_ASSOCJOIN_PERMIT_PANID) &&
		    (ZB_ASSOCJOIN_FILTER_PANID == 0xffff ||
		     pd.coordPanId != ZB_ASSOCJOIN_FILTER_PANID)) {
			discStore(&pd, &bp, &sf, FALSE);
		}
		break;
	case NLME_STATE_REJOIN:
		if (memcmp(bp.extended_panid, g_zbNIB.extPANId, sizeof(extPANId_t)) == 0) {
			discStore(&pd, &bp, &sf, TRUE);
		}
		break;
#if !ZB_ED_ROLE
	case NLME_STATE_FORMATION:
		discStore(&pd, &bp, &sf, FALSE);
		discCountPan(pd.logicalChannel);
		break;
#endif
	default:
#if ZB_ROUTER_ROLE
		discRouterBeacon(&pd, &bp);
#endif
		break;
	}
	zb_buf_free(buf);
}

/* ---- beacon payload (mac_if.h, nwk-join.md 1.1) ------------------------- */

/* A place for one more neighbour: a free entry, or one that eviction may take
 * (nwk-tables.md 2.3). Eviction is approximated: a neighbour that is neither
 * parent nor child and that no route uses. */
static bool discNeighborRoom(void)
{
	/* A free place, or an entry that a new neighbour may displace. */
	return zb_NeighborTableNumGet() < ZB_NEIGHBOR_TABLE_SIZE || nwk_neighborEvictable();
}

static bool discAddrMapRoom(void)
{
	return zb_addressTableNumGet() < ZB_NWK_ADDR_MAP_SIZE;
}

static bool discRouterCapacity(void)
{
	if (g_zbNIB.depth >= g_zbNIB.maxDepth) {
		return FALSE;
	}
	return discNeighborRoom() && discAddrMapRoom();
}

static bool discEdCapacity(void)
{
	if (g_zbNIB.depth >= g_zbNIB.maxDepth) {
		return FALSE;
	}
	return zb_NeighborTableChildEDNumGet() < ZB_CHILD_TABLE_SIZE && discNeighborRoom() &&
	       discAddrMapRoom();
}

/* The trust center is reached: this device is the trust center, or a
 * neighbour link to managerAddr has been heard.
 * [DEV] the usable route to managerAddr is not considered here. */
static bool discTcConnected(void)
{
#if ZB_COORDINATOR_ROLE
	return TRUE;
#else
	zb_normal_neighbor_entry_t *e = nwk_neTblGetByShortAddr(g_zbNIB.managerAddr);

	return e != NULL && e->lqi != 0;
#endif
}

void nwk_beaconPayloadUpdate(void)
{
	zb_mac_beacon_payload_t p;

	memset(&p, 0, sizeof p);
	p.protocol_id = 0;
	p.stack_profile = g_zbNIB.stackProfile & 0x0f;
	p.protocol_version = DISC_PROTOCOL_VER;
	p.long_uptime = zbi_uptimeSeconds() > LONG_UPTIME_THRESHOLD ? 1 : 0;
	p.tc_connectivity = discTcConnected() ? 1 : 0;
	p.router_capacity = discRouterCapacity() ? 1 : 0;
	p.device_depth = g_zbNIB.depth & 0x0f;
	p.end_device_capacity = discEdCapacity() ? 1 : 0;
	memcpy(p.extended_panid, g_zbNIB.extPANId, sizeof(extPANId_t));
	p.txoffset[0] = 0xff;
	p.txoffset[1] = 0xff;
	p.txoffset[2] = 0xff;
	p.nwk_update_id = g_zbNIB.updateId;

	g_zbMacPib.beaconPayload = p;
	g_zbMacPib.beaconPayloadLen = DISC_BEACON_LEN;
}
