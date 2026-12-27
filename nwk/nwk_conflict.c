/* SPDX-License-Identifier: Apache-2.0 */
/* Address conflicts (nwk-join.md 10) and PAN identifier conflicts with the
 * network update (nwk-join.md 11). The network update is handled in every
 * role; detection, reports and the manager's choice are router roles only.
 *
 * Only when uniqueAddr is FALSE does any of this act. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "ev_timer.h"
#include "zdo_api.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

/* Upper bound of the random delay of an address conflict report (ms). */
#define CONFLICT_REPORT_JITTER_MS NWK_MAX_BROADCAST_JITTER
/* How long a device waits for a second sighting of a PAN ID conflict. */
#define PAN_WINDOW_MS             2000u
#define PAN_REPORT_HOLD_MS        60000u /* no second report of a conflict before */
/* Retries of a PAN ID change that cannot start yet (ms). */
#define PAN_RETRY_MS              100u
/* Tries to find a PAN ID that no other network uses. */
#define PAN_PICK_TRIES            32u
/* Network reports carry at most this many PAN IDs (5 bit count). */
#define PAN_REPORT_MAX            31u

/* ---- network update (all roles, nwk-join.md 11) ------------------------ */

static ev_timer_event_t *panChgTimer; /* adoption of the new PAN ID */

#if !ZB_ROUTER_ROLE
/* The change is complete: ZDO saves the network data on this status
 * (address 0x0000, code 0x0F). A router reuses its MLME-START confirm. */
static void panNotify(void)
{
	zb_buf_t *buf = zb_buf_allocate();

	if (buf != NULL) {
		zb_NwkNlmeNwkStatusInd(buf, 0, NWK_COMMAND_STATUS_PAN_IDENTIFIER_UPDATE);
	}
}
#endif

#if ZB_ROUTER_ROLE
/* MLME-START with the new PAN ID on the current channel. The confirm is
 * nwk_panIdStartCnf. FALSE when the request could not be made. */
static bool panStartMlme(void)
{
	zb_buf_t *buf = zb_buf_allocate();

	if (buf == NULL) {
		return FALSE;
	}
	g_zbNwkCtx.state = NLME_STATE_PANID_CONFLICT;
	if (!nwk_macStart(buf, g_zbNwkCtx.new_panid, g_zbMacPib.phyChannelCur, TRUE)) {
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		zb_buf_free(buf);
		return FALSE;
	}
	return TRUE;
}
#endif

static int panChgRun(void)
{
	if (!g_zbNwkCtx.panidUpdateRecv) {
		return -1;
	}
#if ZB_ROUTER_ROLE
	/* Done by nwk_panIdStartCnf. While NWK is busy, try again later. */
	if (g_zbNwkCtx.state != NLME_STATE_IDLE || !panStartMlme()) {
		return PAN_RETRY_MS;
	}
	return -1;
#else
	g_zbNIB.panId = g_zbNwkCtx.new_panid;
	g_zbMacPib.panId = g_zbNwkCtx.new_panid;
	g_zbNwkCtx.panidUpdateRecv = 0;
	panNotify();
	return -1;
#endif
}

static int panChgCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&panChgTimer, panChgRun());
}

/* Adopt newPan after nwkBroadcastDeliveryTime. */
static void panChangeSchedule(uint16_t newPan)
{
	uint32_t ms = g_zbNIB.nwkBroadcastDeliveryTime;

	if (ms == 0) {
		ms = NWK_BROADCAST_DELIVERY_TIME;
	}
	g_zbNwkCtx.new_panid = newPan;
	g_zbNwkCtx.panidUpdateRecv = 1;
	zbi_timerStart(&panChgTimer, panChgCb, ms);
}

/* Network update from the network (nwk-join.md 11). Checked: extended PAN
 * ID, type 0 and count 1, and the PAN ID the application accepts. updateId
 * is taken only from the manager. */
void nwk_updateCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	uint16_t newPan = cmd->nwkUpdate.newPanId;
	uint8_t updateId = cmd->nwkUpdate.updateId;
	uint16_t accept = zdo_af_get_accept_nwk_update_pan_id();
	bool fromManager = (rx->hdr.srcAddr == g_zbNIB.managerAddr);
	bool ok = cmd->nwkUpdate.options.updateCmdId == 0 &&
		  cmd->nwkUpdate.options.updateInfoCnt == 1 &&
		  ZB_64BIT_ADDR_CMP(cmd->nwkUpdate.epid, g_zbNIB.extPANId) &&
		  (accept == 0 || accept == 0xFFFF || accept == newPan);

	zb_buf_free(rx->buf);
	if (!ok) {
		return;
	}
	if (fromManager) {
		g_zbNIB.updateId = updateId;
	}
	if (g_zbNwkCtx.panidUpdateRecv || newPan == g_zbNIB.panId) {
		return;
	}
	panChangeSchedule(newPan);
}

void nwk_updateDone(zb_buf_t *buf, uint8_t status)
{
	(void)status;
	zb_buf_free(buf);
}

#if ZB_ROUTER_ROLE

/* ---- state -------------------------------------------------------------- */

static uint32_t startSec;               /* start of operation, for nwk_localConflict */
static ev_timer_event_t *rptTimer; /* network status 0x0D after its jitter */
static bool rptPending;
static uint16_t rptAddr;
static ev_timer_event_t *panWinTimer; /* window of the PAN ID conflict */
static bool panReported;              /* a report of the PAN ID conflict was sent */
static bool panSeenTwice;             /* the conflict is confirmed */

/* Ignored in the first nwkBroadcastDeliveryTime of operation. */
static bool windowOpen(void)
{
	uint32_t secs = (g_zbNIB.nwkBroadcastDeliveryTime + 999u) / 1000u;

	return (zbi_uptimeSeconds() - startSec) < secs;
}

/* PAN ID conflict progress, without timers. */
static void panConflictReset(void)
{
	g_zbNwkCtx.panIdConflict = 0;
	g_zbNwkCtx.known_panids_cnt = 0;
	panReported = FALSE;
	panSeenTwice = FALSE;
}

static void panClear(void)
{
	zbi_timerStop(&panWinTimer);
	zbi_timerStop(&panChgTimer);
	panConflictReset();
	g_zbNwkCtx.panidUpdateRecv = 0;
}

/* ---- address conflicts (nwk-join.md 10) --------------------------------- */

/* Own address conflict. A router takes a new random address and announces
 * it; the coordinator keeps 0x0000. */
static void conflictOwn(void)
{
#if !ZB_COORDINATOR_ROLE
	uint16_t addr = zb_NwkStochasticAddrCal();

	g_zbNIB.nwkAddr = addr;
	g_zbMacPib.shortAddress = addr;
	zdo_ownAddrChanged();
#endif
}

/* Conflict with an end device child: a new address is chosen and sent in an
 * unsolicited rejoin response to the old address. The response goes first,
 * because the old address still selects a sleepy child for it. */
static void conflictChild(zb_normal_neighbor_entry_t *c)
{
	uint16_t oldAddr = nwk_nbShort(c);
	uint16_t newAddr = zb_NwkStochasticAddrCal();
	uint8_t ext[EXT_ADDR_LEN];
	nwkCmd_t cmd;
	nwk_frame_t f;
	uint16_t ref;

	nwk_nbExt(c, ext);
	nwk_cmdClear(&cmd, NWK_CMD_REJOIN_RESPONSE);
	cmd.rejoinRsp.nwkAddr = newAddr;
	cmd.rejoinRsp.rejoinStatus = 0;

	if (!nwk_cmdNew(&f, oldAddr, 1, ext, &cmd, NWK_INTERNAL_REJOIN_RESP_CMD_HANDLE)) {
		return;
	}
	nwk_frameTransmit(&f, oldAddr);
	/* The pair is known, so the address map takes the new address. */
	(void)zb_NwkAddrMapAdd(newAddr, ext, &ref);
	nwk_neighborStore(c);
}

/* Applies the handling for a conflict on addr: the own address, a child, or
 * any other device, whose routes and route records are deleted. */
static void conflictApply(uint16_t addr)
{
	zb_normal_neighbor_entry_t *e;

	if (addr == NIB_NETWORK_ADDRESS()) {
		conflictOwn();
		return;
	}
	e = nwk_neTblGetByShortAddr(addr);
	if (e != NULL && e->relationship == NEIGHBOR_IS_CHILD &&
	    e->deviceType == NWK_DEVICE_TYPE_ED) {
		conflictChild(e);
		return;
	}
	nwk_routeForget(addr);
	nwk_routeRecordForget(addr);
}

/* ---- network status 0x0D ----------------------------------------------- */

/* Sends the report now; a broadcast goes to 0xFFFD (forceSeqNum: sequence
 * number 0, as GP requires). Without a buffer nothing happens. */
void zb_NwkAddrConflictStatusSend(uint16_t dstAddr, uint16_t statusAddr, uint8_t forceSeqNum)
{
	nwk_hdr_t h;
	nwk_frame_t f;

	nwk_cmdHdrInit(&h, dstAddr, 0, NULL);
	if (forceSeqNum) {
		h.seqNum = 0;
	}
	if (!nwk_statusFrame(&f, &h, NWK_COMMAND_STATUS_ADDRESS_CONFLICT, statusAddr)) {
		return;
	}
	if (ZB_NWK_IS_ADDRESS_BROADCAST(dstAddr)) {
		nwk_brcSend(&f);
	} else {
		nwk_unicastSend(&f, FALSE, 0);
	}
}

static void reportFire(void)
{
	if (!rptPending) {
		return;
	}
	rptPending = FALSE;
	zb_NwkAddrConflictStatusSend(NWK_BROADCAST_RX_ON_WHEN_IDLE, rptAddr, 0);
}

static int rptRun(void)
{
	reportFire();
	return -1;
}

static int rptCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&rptTimer, rptRun());
}

/* The report for addr after a random delay. Another address still waiting
 * is sent at once. */
static void reportLater(uint16_t addr)
{
	if (rptPending && rptAddr == addr) {
		return;
	}
	if (rptPending) {
		reportFire();
	}
	rptAddr = addr;
	rptPending = TRUE;
	zbi_timerStart(&rptTimer, rptCb, 1u + (uint32_t)(zb_random() % CONFLICT_REPORT_JITTER_MS));
}

/* A received report for addr: our own pending report for it is cancelled. */
static void reportCancel(uint16_t addr)
{
	if (rptPending && rptAddr == addr) {
		rptPending = FALSE;
		zbi_timerStop(&rptTimer);
	}
}

/* Detection (nwk-join.md 10). TRUE: handling has begun and arg is taken
 * over. FALSE: arg is still the caller's. */
bool zb_NwkAddrConflictDetect(void *arg, uint16_t nwkAddr, addrExt_t ieeeAddr)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t ext[EXT_ADDR_LEN];
	bool conflict = FALSE;

	if (g_zbNIB.uniqueAddr || nwkAddr == 0 || ZB_IS_64BIT_ADDR_ZERO(ieeeAddr)) {
		return FALSE;
	}
	if (nwkAddr == NIB_NETWORK_ADDRESS()) {
		conflict = !ZB_64BIT_ADDR_CMP(ieeeAddr, NIB_IEEE_ADDRESS());
	} else {
		e = nwk_neTblGetByShortAddr(nwkAddr);
		if (e != NULL) {
			nwk_nbExt(e, ext);
			conflict = !ZB_IS_64BIT_ADDR_ZERO(ext) && !ZB_64BIT_ADDR_CMP(ext, ieeeAddr);
		}
	}
	if (!conflict) {
		return FALSE;
	}
	conflictApply(nwkAddr);
	reportLater(nwkAddr);
	if (arg != NULL) {
		zb_buf_free((zb_buf_t *)arg);
	}
	return TRUE;
}

/* A received network status 0x0D: the address is in the first two octets
 * of the buffer. The handling applies without a new report. */
void zb_NwkStatusAddrConflictInd(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	uint16_t addr;

	if (buf == NULL) {
		return;
	}
	addr = zbi_get16(buf->buf);
	zb_buf_free(buf);
	if (g_zbNIB.uniqueAddr || addr == 0) {
		return;
	}
	reportCancel(addr);
	conflictApply(addr);
}

/* A broadcast with the own source address that this device did not send
 * (nwk-join.md 10). */
void nwk_localConflict(void)
{
	uint16_t own = NIB_NETWORK_ADDRESS();

	if (g_zbNIB.uniqueAddr || own == 0 || windowOpen()) {
		return;
	}
	reportLater(own);
	conflictOwn();
}

/* ---- PAN identifier conflict (nwk-join.md 11) --------------------------- */

/* A PAN ID for the network that no listed PAN ID and not the current one
 * uses; 0 when none was found. */
static uint16_t panIdPick(const uint16_t *avoid, uint8_t n)
{
	uint8_t tries;
	uint8_t i;
	uint16_t cand;
	bool bad;

	for (tries = 0; tries < PAN_PICK_TRIES; tries++) {
		cand = (uint16_t)(1u + zb_random() % 0xFFFEu);
		bad = (cand == g_zbNIB.panId);
		for (i = 0; i < n && !bad; i++) {
			bad = (avoid[i] == cand);
		}
		if (!bad) {
			return cand;
		}
	}
	return 0;
}

/* The manager's choice: new PAN ID, update ID, broadcast on the old PAN, then
 * the change after nwkBroadcastDeliveryTime. The application may refuse. */
static void panManagerStart(const uint16_t *avoid, uint8_t n)
{
	nwkCmd_t cmd;
	nwk_frame_t f;
	nwkCmd_nwkUpdate_t upd;
	uint16_t newPan = panIdPick(avoid, n);

	if (newPan == 0) {
		panConflictReset();
		return;
	}
	memset(&upd, 0, sizeof upd);
	memcpy(upd.epid, g_zbNIB.extPANId, sizeof upd.epid);
	upd.newPanId = newPan;
	upd.options.updateInfoCnt = 1;
	upd.options.updateCmdId = 0;
	upd.updateId = (uint8_t)(g_zbNIB.updateId + 1u);
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpNwkUpdateIndCb != NULL &&
	    !zdoAppIndCbLst->zdpNwkUpdateIndCb(&upd)) {
		panConflictReset();
		return;
	}
	nwk_cmdClear(&cmd, NWK_CMD_NETWORK_UPDATE);
	cmd.nwkUpdate = upd;

	if (!nwk_cmdNew(&f, NWK_BROADCAST_ALL_DEVICES, 0, NULL, &cmd,
			NWK_INTERNAL_NETWORK_UPDATE_CMD_PAN_ID_UPDATE_HANDLE)) {
		panConflictReset();
		return;
	}
	g_zbNIB.updateId = upd.updateId;
	nwk_brcSend(&f);
	panChangeSchedule(upd.newPanId);
}

/* Network report to the manager, route discovery allowed. */
static void panReportSend(const uint16_t *ids, uint8_t n)
{
	uint8_t list[2 * PANID_TABLE_SIZE];
	nwkCmd_t cmd;
	nwk_hdr_t h;
	nwk_frame_t f;
	uint8_t i;

	for (i = 0; i < n; i++) {
		zbi_put16(list + 2 * i, ids[i]);
	}
	nwk_cmdClear(&cmd, NWK_CMD_NETWORK_REPORT);
	memcpy(cmd.nwkReport.epid, g_zbNIB.extPANId, sizeof cmd.nwkReport.epid);
	cmd.nwkReport.panIds = list;
	cmd.nwkReport.options.reportInfoCnt = n;
	cmd.nwkReport.options.reportCmdId = 0;
	nwk_cmdHdrInit(&h, g_zbNIB.managerAddr, 0, NULL);
	h.frameControl.discRoute = 1;
	if (nwk_cmdFrame(&f, &h, &cmd, NWK_INTERNAL_NETWORK_REPORT_CMD_HANDLE)) {
		nwk_unicastSend(&f, FALSE, 0);
	}
}

static void panIdKnown(uint16_t panId)
{
	uint8_t i;

	for (i = 0; i < g_zbNwkCtx.known_panids_cnt; i++) {
		if (g_zbNwkCtx.known_panids[i] == panId) {
			return;
		}
	}
	if (i < PANID_TABLE_SIZE) {
		g_zbNwkCtx.known_panids[i] = panId;
		g_zbNwkCtx.known_panids_cnt = (uint8_t)(i + 1);
	}
}

/* Another PAN heard while the conflict is being confirmed: the report names
 * them all, so that the manager avoids them (R22 3.6.1.13.1). */
void nwk_panIdHeard(uint16_t panId)
{
	if (g_zbNwkCtx.panIdConflict && !panReported) {
		panIdKnown(panId);
	}
}

/* End of the window in which PANs are collected, and later of the time in
 * which a report is not repeated. */
static int panWinRun(void)
{
	uint16_t known[PANID_TABLE_SIZE];
	uint8_t n = g_zbNwkCtx.known_panids_cnt;
	uint8_t i;

	if (!panSeenTwice || panReported || !g_zbNwkCtx.joined || g_zbNwkCtx.panidUpdateRecv) {
		panConflictReset();
		return -1;
	}
	for (i = 0; i < n; i++) {
		known[i] = g_zbNwkCtx.known_panids[i];
	}
	if (g_zbNIB.managerAddr == NIB_NETWORK_ADDRESS()) {
		panSeenTwice = FALSE;
		panManagerStart(known, n);
		return -1;
	}
	panReportSend(known, n);
	panReported = TRUE;
	/* The report may be lost or refused: a conflict that stays is reported
	 * again after a while. */
	return (int)PAN_REPORT_HOLD_MS;
}

static int panWinCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&panWinTimer, panWinRun());
}

/* A beacon with our PAN ID and another extended PAN ID (nwk-join.md 11). The
 * first one asks for beacons; the conflict acts only on the second. */
void nwk_panIdBeacon(uint16_t panId, const uint8_t *extPanId)
{
	if (!g_zbNwkCtx.joined || g_zbNwkCtx.panidUpdateRecv || panReported ||
	    panId != g_zbNIB.panId || ZB_64BIT_ADDR_CMP(extPanId, g_zbNIB.extPANId)) {
		return;
	}
	if (g_zbNwkCtx.panIdConflict) {
		panSeenTwice = TRUE;
		return;
	}
	g_zbNwkCtx.panIdConflict = 1;
	g_zbNwkCtx.known_panids_cnt = 0;
	panIdKnown(panId);
	mac_beaconRequestSend();
	zbi_timerStart(&panWinTimer, panWinCb, PAN_WINDOW_MS);
}

/* Network report from a device (nwk-join.md 11). Only the manager acts. */
void nwk_reportCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	uint16_t avoid[PANID_TABLE_SIZE + PAN_REPORT_MAX];
	uint8_t n = cmd->nwkReport.options.reportInfoCnt;
	uint8_t cnt = g_zbNwkCtx.known_panids_cnt;
	uint8_t i;
	bool ok = cmd->nwkReport.options.reportCmdId == 0 &&
		  ZB_64BIT_ADDR_CMP(cmd->nwkReport.epid, g_zbNIB.extPANId) &&
		  g_zbNIB.managerAddr == NIB_NETWORK_ADDRESS() && !g_zbNwkCtx.panidUpdateRecv;

	if (!ok) {
		zb_buf_free(rx->buf);
		return;
	}
	/* The PAN IDs lie in the buffer: copy them before it is freed. */
	for (i = 0; i < cnt && i < PANID_TABLE_SIZE; i++) {
		avoid[i] = g_zbNwkCtx.known_panids[i];
	}
	for (i = 0; i < n; i++) {
		avoid[cnt++] = zbi_get16(cmd->nwkReport.panIds + 2 * i);
	}
	zb_buf_free(rx->buf);
	panManagerStart(avoid, cnt);
}

/* Set on nwk_conflictClear and on NLME-RESET. */
void nwk_conflictClear(void)
{
	startSec = zbi_uptimeSeconds();
	rptPending = FALSE;
	zbi_timerStop(&rptTimer);
	panClear();
}

/* MLME-START confirm of a PAN ID change (nwk-join.md 11). */
void nwk_panIdStartCnf(zb_buf_t *buf)
{
	mac_mlme_startCnf_t c __attribute__((aligned(4)));

	nwk_load(&c, buf->buf, sizeof c);
	g_zbNwkCtx.state = NLME_STATE_IDLE;
	if (c.status != MAC_SUCCESS) {
		panClear();
		zb_buf_free(buf);
		return;
	}
	g_zbNIB.panId = g_zbNwkCtx.new_panid;
	g_zbMacPib.panId = g_zbNwkCtx.new_panid;
	nwk_beaconPayloadUpdate();
	panClear();
	zb_NwkNlmeNwkStatusInd(buf, 0, NWK_COMMAND_STATUS_PAN_IDENTIFIER_UPDATE);
}

#endif /* ZB_ROUTER_ROLE */

void nwk_conflictSecondTick(void)
{
	/* What the pool had no timer for is waited for from now. */
	if (g_zbNwkCtx.panidUpdateRecv && panChgTimer == NULL) {
		panChangeSchedule(g_zbNwkCtx.new_panid);
	}
#if ZB_ROUTER_ROLE
	if (rptPending && rptTimer == NULL) {
		reportFire();
	}
	if (g_zbNwkCtx.panIdConflict && !g_zbNwkCtx.panidUpdateRecv && panWinTimer == NULL) {
		(void)zbi_timerStart(&panWinTimer, panWinCb, PAN_WINDOW_MS);
	}
#endif
}
