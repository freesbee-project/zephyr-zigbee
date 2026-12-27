/* SPDX-License-Identifier: Apache-2.0 */
/* MAC layer core: the context, initialisation and reset, channel selection,
 * the main-context task procedure, the application hooks and the dispatch of
 * transmission completions (mac.md 4.3, 5.3, 13, 14.1). The work itself is in
 * the mac_*.c modules. */
#include "mac_int.h"

/* 14.1 */
zb_mac_ctx_t g_zbMacCtx;

/* 4.3: NULL until the application registers its table. */
mac_appIndCb_t *macAppIndCb;

void mac_appIndCbRegister(mac_appIndCb_t *cb)
{
	macAppIndCb = cb;
}

/* The PIB as after a cold start: the default values, an extended address, a
 * random sequence number and beacon sequence number, and the derived wait
 * time. The radio is not touched. */
static void pibSetDefaults(void)
{
	g_zbMacPib = macPibDefault;
	generateIEEEAddr();
	g_zbMacPib.seqNum = (uint8_t)ZB_RANDOM();
	g_zbMacPib.beaconSeqNum = (uint8_t)ZB_RANDOM();
	if (g_zbMacPib.maxBe < g_zbMacPib.minBe) {
		g_zbMacPib.maxBe = g_zbMacPib.minBe;
	}
	mac_frameTotalWaitUpdate();
	g_zbMacPib.associationPermit = 0;
}

/* One packet buffer for the frames the MAC creates. It is never returned to
 * the pool. */
static void reserveCmdBuffer(void)
{
	zb_buf_t *b = zb_buf_allocate();

	if (b == NULL) {
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_BUFFER_OVERFLOWN);
		g_zbMacCtx.txRawDataBuf = NULL;
		return;
	}
	b->hdr.active = 0;
	g_zbMacCtx.txRawDataBuf = b->buf;
}

void zb_MacInit(uint8_t coldReset)
{
	g_zbMacCtx.status = ZB_MAC_STATE_NORMAL;
	g_zbMacCtx.indirectData = 0;
	g_zbMacCtx.beaconTriesNum = 0;

	if (coldReset) {
		pibSetDefaults();
	}
	g_zbMacPib.associationPermit = 0;
	reserveCmdBuffer();

	mac_trxInit();
	zb_MacChannelSet(g_zbMacPib.phyChannelCur);

	mac_txInit();
	mac_dataInit();
	mac_mlmeInit();
#if ZB_ROUTER_ROLE
	mac_indirectInit();
#endif
}

void zb_MacReset(void)
{
	pibSetDefaults();
}

void zb_MacChannelSet(uint8_t chan)
{
	if (chan < ZB_MAC_CHANNEL_START || chan > ZB_MAC_CHANNEL_STOP) {
		return;
	}
	rf_setChannel(chan);
	g_zbMacCtx.curChannel = chan;
}

/* One message from ZB_Q_NWK2MAC, by its primitive. Unknown or unsupported
 * primitives are released. */
static void reqDispatch(zb_buf_t *buf)
{
	switch (buf->hdr.id) {
	case MAC_MCPS_DATA_REQ:
		zb_MacMcpsDataRequestProc(buf);
		break;
	case MAC_MLME_SCAN_REQ:
		mac_scanReq(buf);
		break;
	case MAC_MLME_START_REQ:
		mac_startReq(buf);
		break;
	case MAC_MLME_RESET_REQ:
		mac_resetReq(buf);
		break;
	case MAC_MLME_ASSOCIATE_REQ:
		mac_assocReq(buf);
		break;
	case MAC_MLME_ASSOCIATE_RES:
		mac_assocRsp(buf);
		break;
	case MAC_MLME_DISASSOCIATE_REQ:
		mac_disassocReq(buf);
		break;
	case MAC_MLME_ORPHAN_RES:
		mac_orphanRsp(buf);
		break;
	case MAC_MLME_POLL_REQ:
		mac_pollReq(buf);
		break;
	default:
		zb_buf_free(buf);
		break;
	}
}

void zb_MacTaskProc(void)
{
	zb_task_t t;

	if (zb_TaskQPop(ZB_Q_NWK2MAC, &t) != NULL && t.data != NULL) {
		reqDispatch((zb_buf_t *)t.data);
	}
	mac_txPoll();
	mac_dataPoll();
	mac_mlmePoll();
}

/* Completion of a queued frame, in main context. An indirect frame is first
 * offered to the transaction code, which decides whether it is confirmed now. */
void mac_txDone(const mac_txFrame_t *f, uint8_t status, int8_t rssi)
{
#if ZB_ROUTER_ROLE
	if (f->trans != NULL && !mac_indirectTxDone(f, status)) {
		return;
	}
#endif

	switch (f->kind) {
	case MAC_TXK_DATA:
		mac_dataConfirm(f->buf, status, rssi);
		break;
	case MAC_TXK_POLL:
		mac_pollDone(f->buf, status);
		break;
	case MAC_TXK_BEACON:
		mac_beaconDone(status);
		break;
	default:
		/* The management kinds; others are ignored there. */
		mac_mlmeTxDone(f, status);
		break;
	}
}
