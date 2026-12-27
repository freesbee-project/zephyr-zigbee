/* SPDX-License-Identifier: Apache-2.0 */
/* ZDP client (zdo.md 5, 6.15): sending of requests (zdo_send_req), the ZDP
 * transaction sequence number, matching of responses to callbacks
 * (zdp_cb_process), the address responses that reach the address map and
 * APS (zdo_remoteAddrNotify), and Device_annce. Who defines what: zdo_int.h. */
#include "zdo_int.h"
#include "zb_af.h"
#include "aps_api.h"
#include "nwk.h"
#include "nwk_nib.h"
#include "nwk_addr_map.h"

/* Registrations held for responses (zdo.md 5.2). */
#define ZDP_CB_NUM        4
/* Longest payload copied for a request; the request is copied, not referenced. */
#define ZDP_SEND_MAX      64
#define ZDP_RSP_BIT       0x8000u /* cluster of a response */
#define ZDP_ADDR_BCAST    0xfffd
/* NWK_addr_rsp and IEEE_addr_rsp: TSN, status, IEEE address, NWK address. */
#define ZDP_ADDR_RSP_MIN  12
#define ZDP_DEV_ANNCE_LEN 12

typedef struct {
	zdo_callback cb;
	uint8_t tsn;
} _attribute_aligned_(4) zdp_cbEntry_t;

/* The first zdpCbNum entries are registered, the oldest first. */
static zdp_cbEntry_t zdpCbTbl[ZDP_CB_NUM];
static uint8_t zdpCbNum;
static uint8_t zdpSeq;

static void zdpCbDrop(uint8_t tsn)
{
	uint8_t i, n = 0;

	for (i = 0; i < zdpCbNum; i++) {
		if (zdpCbTbl[i].tsn != tsn) {
			zdpCbTbl[n++] = zdpCbTbl[i];
		}
	}
	zdpCbNum = n;
}

/* Registration of cb under tsn, which is not registered: when the table is
 * full the oldest one is replaced without a call. */
static void zdpCbAdd(uint8_t tsn, zdo_callback cb)
{
	if (zdpCbNum == ZDP_CB_NUM) {
		zdpCbDrop(zdpCbTbl[0].tsn); /* the TSNs are distinct */
	}
	zdpCbTbl[zdpCbNum].cb = cb;
	zdpCbTbl[zdpCbNum].tsn = tsn;
	zdpCbNum++;
}

/* ---- sequence numbers and sending ---------------------------------------- */

uint8_t zdp_seqNext(void)
{
	return zdpSeq++;
}

/* A ZDP frame: endpoint 0 to endpoint 0 with an APS acknowledgement. */
static void zdpInfoInit(epInfo_t *info, uint8_t mode, uint16_t dst)
{
	memset(info, 0, sizeof *info);
	info->dstAddrMode = mode;
	info->dstAddr.shortAddr = dst;
	info->dstEp = ZDO_EP;
	info->profileId = ZDO_PROFILE_ID;
	info->txOptions = APS_TX_OPT_ACK_TX;
}

bool zdp_frameSend(uint16_t dst, uint16_t cluster, const uint8_t *payload, uint8_t len)
{
	epInfo_t info;
	uint8_t apsCnt = 0;

	zdpInfoInit(&info, APS_SHORT_DSTADDR_WITHEP, dst);
	/* af_dataSend copies the payload; the caller keeps its memory. */
	return af_dataSend(ZDO_EP, &info, cluster, len, (uint8_t *)payload, &apsCnt) == 0;
}

void zdo_send_req(zdo_zdp_req_t *req)
{
	epInfo_t info;
	uint8_t pdu[ZDP_SEND_MAX];
	uint8_t apsCnt = 0;

	if (req == NULL || req->zdu == NULL || req->zduLen == 0 || req->zduLen > ZDP_SEND_MAX) {
		return;
	}
	memcpy(pdu, req->zdu, req->zduLen);
	/* The TSN on the air of a request is the one the response is matched
	 * with. A response carries that of its request in the payload, and the
	 * open dispatcher leaves zdpSeqNum zero (R22 2.4.2.8.1). */
	if (!(req->cluster_id & ZDP_RSP_BIT)) {
		pdu[0] = req->zdpSeqNum;
		zdpCbDrop(req->zdpSeqNum);
		if (req->zdoRspReceivedIndCb != NULL) {
			zdpCbAdd(req->zdpSeqNum, req->zdoRspReceivedIndCb);
		}
	}

	zdpInfoInit(&info, APS_SHORT_DSTADDR_WITHEP, req->dst_nwk_addr);
	if (req->dst_addr_mode == EXT_ADDR_MODE) {
		info.dstAddrMode = APS_LONG_DSTADDR_WITHEP;
		memcpy(info.dstAddr.extAddr, req->st_ext_addr, sizeof(addrExt_t));
	}

	/* A Device_annce for another short address is sent with that address as
	 * the NWK source (alias), sequence number 0 (zdo.md 5.1). */
	if (req->cluster_id == DEVICE_ANNCE_CLID && req->zduLen >= 3) {
		uint16_t announced = zbi_get16(pdu + 1);

		if (announced != NIB_NETWORK_ADDRESS()) {
			info.useAlias = TRUE;
			info.aliasSrcAddr = announced;
			info.aliasSeqNum = 0;
		}
	}
	(void)af_dataSend(ZDO_EP, &info, req->cluster_id, req->zduLen, pdu, &apsCnt);
}

/* ---- responses ----------------------------------------------------------- */

/* A successful NWK_addr_rsp or IEEE_addr_rsp adds the pair to the address
 * map; a NWK_addr_rsp also releases the APS frames that wait for it. */
static void addrRsp(uint16_t cluster, const uint8_t *zdp, uint16_t len)
{
	addrExt_t ext;
	uint16_t ref = 0;

	if (zdp == NULL || len < ZDP_ADDR_RSP_MIN ||
	    (cluster != NWK_ADDR_RSP_CLID && cluster != IEEE_ADDR_RSP_CLID)) {
		return;
	}
	if (cluster == NWK_ADDR_RSP_CLID) {
		/* Checks the status itself; FALSE when nothing waited. */
		(void)aps_nwkAddrRspReceived(zdp, (uint8_t)len);
	}
	if (zdp[1] == 0) {
		memcpy(ext, zdp + 2, sizeof(addrExt_t));
		(void)zb_NwkAddrMapAdd(zbi_get16(zdp + 10), ext, &ref);
	}
}

/* buf is the zdo_zdpDataInd_t the dispatcher built for the response; it
 * stays the dispatcher's and is passed to the registered callback as it is. */
void zdp_cb_process(uint16_t tsn, void *buf)
{
	zdo_zdpDataInd_t *ind = (zdo_zdpDataInd_t *)buf;
	zdo_callback cb = NULL;
	uint8_t t = (uint8_t)tsn;
	uint8_t i;

	if (ind == NULL || ind->zpdu == NULL || ind->length < 1 || ind->zpdu[0] != t) {
		return;
	}
#if ZB_ED_ROLE
	/* The open dispatcher of an end device has no other call for these. */
	addrRsp(ind->clusterId, ind->zpdu, ind->length);
#endif
	for (i = 0; i < zdpCbNum; i++) {
		if (zdpCbTbl[i].tsn == t) {
			cb = zdpCbTbl[i].cb;
			break;
		}
	}
	if (cb != NULL) {
		cb(buf);
	}
}

#if ZB_ROUTER_ROLE
/* The open dispatcher of a router calls this before it builds the indication
 * of zdp_cb_process. buf is neither changed nor freed. */
void zdo_remoteAddrNotify(void *buf)
{
	aps_data_ind_t *ind = (aps_data_ind_t *)buf;

	if (ind != NULL) {
		addrRsp(ind->cluster_id, ind->asdu, ind->asduLength);
	}
}
#endif /* ZB_ROUTER_ROLE */

/* ---- announcements ------------------------------------------------------- */

/* Device_annce: own short address, own IEEE address and the MAC capability,
 * broadcast. Silently omitted when no buffer is available. */
void zdo_devAnnounce(void)
{
	uint8_t pdu[ZDP_DEV_ANNCE_LEN];

	pdu[0] = zdp_seqNext();
	zbi_put16(pdu + 1, NIB_NETWORK_ADDRESS());
	memcpy(pdu + 3, NIB_IEEE_ADDRESS(), sizeof(addrExt_t));
	pdu[11] = af_nodeMacCapabilityGet();
	(void)zdp_frameSend(ZDP_ADDR_BCAST, DEVICE_ANNCE_CLID, pdu, ZDP_DEV_ANNCE_LEN);
}
