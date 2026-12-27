/* SPDX-License-Identifier: Apache-2.0 */
/* Green Power base (gp.md 6, 7): duplicate detection over the indication
 * table, the temporary transmit channel period, alias address and tunnelling
 * delay, the alias announcement, the key-type mapping and the key selection
 * for a GP-SEC.response. Roles R and C only; empty in the end device.
 *
 * Who defines what: g_gpBaseCtx and every function of gp_base.h except
 * gpTranimitGPDF (gp_stub.c). The table g_gpDataIndSecReqTab and the entry
 * helpers are defined in gp_stub.c. */
#include "zbi.h"
#include "ev_timer.h"
#include "gp_base.h"
#include "zb_af.h"

/* The library defines these, so it aligns them (zbi.h). */
extern gp_data_ind_entry_t g_gpDataIndSecReqTab[] _attribute_aligned_(4);
extern gp_data_req_pending_t gpTxQueue _attribute_aligned_(4);
extern gp_base_t g_gpBaseCtx _attribute_aligned_(4);

#if ZB_ROUTER_ROLE

#define GP_CHANNEL_BASE                11 /* channel numbers are offsets from this */
#define GP_TRANSMIT_CHANNEL_MS         5000
#define GP_KEY_LEN                     CCM_KEY_SIZE
#define GP_KEY_TYPE_NWK                1
#define GP_KEY_TYPE_DERIVED_INDIVIDUAL 7
#define GP_KEY_TYPE_OUT_OF_THE_BOX     4
#define GP_KEY_TYPE_LAST_VALID         7
#define GP_ALIAS_MIN                   0x0001
#define GP_ALIAS_MAX                   0xFFF6
#define GP_ALIAS_DEFAULT               0x0007

/* Device_annce of the alias (gp.md 6). */
#define GP_ANNCE_NWK_RADIUS 0x1E
#define GP_ANNCE_BROADCAST  0xFFFD
#define GP_ANNCE_CLUSTER    0x0013
#define GP_ANNCE_PROFILE    0x0000
#define GP_ANNCE_LEN        12 /* ZDP payload */

/* The temporary channel period (gp.md 7, 9). Taken from the pool while it runs. */
static ev_timer_event_t *gpChannelEvt;

gp_base_t g_gpBaseCtx = {NULL, 0, 2};

/* Restores the operational channel (channel numbers 11 to 26). */
static void gpChannelRestore(void)
{
	zb_MacChannelSet(g_gpBaseCtx.gpOperationalChannel);
}

/* End of the temporary channel period: back to the operational channel and
 * the queued maintenance frame goes (gp.md 7). */
static int gpTransmitChannelExpireRun(void)
{
	gpChannelRestore();
	gpTxQueueMaintenceClear();
	g_gpBaseCtx.transmitChannelTimeoutEvt = NULL;
	return -1;
}

static int gpTransmitChannelExpire(void *arg)
{
	(void)arg;
	return zbi_timerNext(&gpChannelEvt, gpTransmitChannelExpireRun());
}

static bool gpKeyNonZero(const uint8_t *k)
{
	uint8_t i;

	for (i = 0; i < GP_KEY_LEN; i++) {
		if (k[i] != 0) {
			return TRUE;
		}
	}
	return FALSE;
}

/* The SrcID, or the IEEE address for application id 2, compared as gpdId_t. */
static bool gpdIdSame(uint8_t appId, gpdId_t a, gpdId_t b)
{
	if (appId == GP_APP_ID_GPD) {
		return memcmp(a.gpdIeeeAddr, b.gpdIeeeAddr, sizeof(addrExt_t)) == 0;
	}
	return a.srcId == b.srcId;
}

/* Open GP cluster attributes used for key recovery (gp.md 7). Defined by the
 * open SDK's GP cluster, not in this repository. */
extern uint8_t zclGpAttr_gpSharedSecKey[GP_KEY_LEN];
extern uint8_t zclGpAttr_gpSharedSecKeyType;

void gpSwitchToTransmitChannel(uint8_t operationChannel, uint8_t tempMasterTxChannel)
{
	g_gpBaseCtx.gpOperationalChannel = (uint8_t)(operationChannel + GP_CHANNEL_BASE);
	zb_MacChannelSet((uint8_t)(tempMasterTxChannel + GP_CHANNEL_BASE));
	/* A new call restarts the period. */
	if (!zbi_timerStart(&gpChannelEvt, gpTransmitChannelExpire, GP_TRANSMIT_CHANNEL_MS)) {
		/* Without the timer the channel would not come back. */
		(void)gpTransmitChannelExpireRun();
		return;
	}
	g_gpBaseCtx.transmitChannelTimeoutEvt = gpChannelEvt;
}

void gpTransmitChannelTimeoutStop(void)
{
	if (gpChannelEvt == NULL) {
		return;
	}
	zbi_timerStop(&gpChannelEvt);
	g_gpBaseCtx.transmitChannelTimeoutEvt = NULL;
	gpChannelRestore();
}

uint16_t gpAliasSrcAddrDerived(uint8_t appId, gpdId_t gpdId)
{
	uint16_t low, high, x;

	if (appId != GP_APP_ID_SRC_ID && appId != GP_APP_ID_GPD) {
		return GP_ALIAS_DEFAULT;
	}
	/* For application id 2 the first four octets of the IEEE address. */
	low = (uint16_t)(gpdId.srcId & 0xFFFF);
	high = (uint16_t)(gpdId.srcId >> 16);
	if (low >= GP_ALIAS_MIN && low <= GP_ALIAS_MAX) {
		return low;
	}
	x = (uint16_t)(low ^ high);
	if (x >= GP_ALIAS_MIN && x <= GP_ALIAS_MAX) {
		return x;
	}
	return (low == 0) ? GP_ALIAS_DEFAULT : (uint16_t)(low - 8);
}

uint8_t gppTunnelingDelayGet(bool rxAfterTx, uint8_t lqi, bool firstToForward, bool noRoute)
{
	uint8_t d = rxAfterTx ? 32 : 5;

	if (noRoute) {
		return (uint8_t)(d + 100);
	}
	if (!firstToForward) {
		return (uint8_t)(d + ((lqi != 0) ? 32 : 96));
	}
	return d;
}

/* Broadcasts a Device_annce with the alias as NWK source and short address,
 * IEEE address all 0xFF and capability 0 (gp.md 6). It goes through the stack,
 * which secures it like any other data frame (R22 4.3.1.2); ZDP sequence number
 * and APS counter are 0. */
void gpDevAnnceAliasSend(uint16_t aliasNwkAddr)
{
	uint8_t pdu[GP_ANNCE_LEN];
	epInfo_t info;
	uint8_t apsCnt = 0;
	uint8_t *p = pdu;

	*p++ = 0; /* sequence number */
	p = zbi_put16(p, aliasNwkAddr);
	memset(p, 0xFF, sizeof(addrExt_t));
	p += sizeof(addrExt_t);
	*p = 0; /* capability */

	memset(&info, 0, sizeof info);
	info.dstAddrMode = APS_SHORT_DSTADDR_WITHEP;
	info.dstAddr.shortAddr = GP_ANNCE_BROADCAST;
	info.profileId = GP_ANNCE_PROFILE;
	info.radius = GP_ANNCE_NWK_RADIUS;
	info.useAlias = TRUE;
	info.aliasSrcAddr = aliasNwkAddr;
	(void)af_dataSend(0, &info, GP_ANNCE_CLUSTER, sizeof pdu, pdu, &apsCnt);
}

bool gpSecKeyTypeMappingChk(uint8_t secKeyTypeInProxy, uint8_t secKeyTypeFromGPDF)
{
	bool keyBit = secKeyTypeFromGPDF != 0;

	/* Reserved types and out-of-range values fit no key bit. */
	if (secKeyTypeInProxy > GP_KEY_TYPE_LAST_VALID || secKeyTypeInProxy == 5 ||
	    secKeyTypeInProxy == 6) {
		return TRUE;
	}
	if (keyBit) {
		return secKeyTypeInProxy <= 3;
	}
	return secKeyTypeInProxy == GP_KEY_TYPE_OUT_OF_THE_BOX ||
	       secKeyTypeInProxy == GP_KEY_TYPE_DERIVED_INDIVIDUAL;
}

gpSecRsp_status_t gpKeyRecovery(uint8_t gpdfKeyType, uint8_t entryKeyType, uint8_t *entryKey,
				gpSecRsp_status_t status, uint8_t *pKeyType, uint8_t *pKey)
{
	const uint8_t *key = entryKey;
	bool found = gpKeyNonZero(key);

	if ((gpdfKeyType & 0x01) != 0) {
		/* Individual key only. */
		found = found && (entryKeyType == GP_KEY_TYPE_OUT_OF_THE_BOX ||
				  entryKeyType == GP_KEY_TYPE_DERIVED_INDIVIDUAL);
	} else if (entryKeyType >= GP_KEY_TYPE_NWK && entryKeyType <= 3) {
		/* A shared key: the entry's, the shared one of the same type, and
		 * for type 1 the NWK key. */
		if (!found && zclGpAttr_gpSharedSecKeyType == entryKeyType) {
			key = zclGpAttr_gpSharedSecKey;
			found = gpKeyNonZero(key);
		}
		if (!found && entryKeyType == GP_KEY_TYPE_NWK) {
			key = ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex].key;
			found = gpKeyNonZero(key);
		}
	} else {
		found = FALSE;
	}
	if (!found) {
		return GP_SEC_RSP_STATUS_DROP_FRAME;
	}
	*pKeyType = entryKeyType;
	memcpy(pKey, key, GP_KEY_LEN);
	return status;
}

bool gpDataIndDuplicateFind(uint8_t appId, gpdId_t gpdId, uint32_t secFrameCounter, uint8_t handle)
{
	uint8_t i;
	gp_data_ind_entry_t *e;

	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		e = &g_gpDataIndSecReqTab[i];
		if (e->used && e->dGpStubHandle != handle && e->appId == appId &&
		    e->frameCounter == secFrameCounter && gpdIdSame(appId, e->gpdId, gpdId)) {
			return TRUE;
		}
	}
	return FALSE;
}

/* Frames received through a proxy. A repeat of a tunnelled frame is found as
 * a duplicate even though its entry has the same handle (gp.md 6). */
bool gpDataTunneledDuplicateCheck(uint8_t appId, gpdId_t gpdId, uint32_t secFrameCounter)
{
	uint8_t i;
	gp_data_ind_entry_t *e;

	for (i = 0; i < GP_DATA_IND_SEC_REQ_TAB_NUM; i++) {
		e = &g_gpDataIndSecReqTab[i];
		if (e->used && e->appId == appId && e->frameCounter == secFrameCounter &&
		    gpdIdSame(appId, e->gpdId, gpdId)) {
			return TRUE;
		}
	}
	e = gpDataIndEntryFreeGet();
	if (e == NULL) {
		return TRUE;
	}
	if (g_gpBaseCtx.gpDuplicateTimeout == 0) {
		return FALSE;
	}
	e->buf = NULL;
	e->frameCounter = secFrameCounter;
	e->gpdId = gpdId;
	e->timeout = g_gpBaseCtx.gpDuplicateTimeout;
	e->dGpStubHandle = GP_HANDLE_TUNNELED_GPD_CMD;
	e->appId = appId;
	e->gpdfSecKey = 0;
	e->gpdfSecLevel = 0;
	e->reserved = 1;
	e->used = 1;
	return FALSE;
}

#endif /* ZB_ROUTER_ROLE */
