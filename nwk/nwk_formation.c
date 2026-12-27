/* SPDX-License-Identifier: Apache-2.0 */
/* Formation and router start (nwk-join.md 6.1, 6.2; router roles): energy
 * and active scan of the requested channels, choice of channel and PAN
 * identifier, MLME-START, and the own addresses after a successful start.
 * Who defines what: see nwk_int.h. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "tl_zb_mac_pib.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

#if ZB_ROUTER_ROLE

/* Channels 11 to 26: bit n of a channel mask is channel n. */
#define NWK_CHANNEL_MASK 0x07fff800ul
#define NWK_CHANNEL_MIN  11
#define NWK_CHANNEL_MAX  26
/* Random PAN identifiers tried before formation gives up. */
#define NWK_PANID_TRIES  64

typedef enum {
	FORM_STAGE_ED,     /* energy scan running */
	FORM_STAGE_ACTIVE, /* active scan running */
	FORM_STAGE_START,  /* MLME-START running (formation or router start) */
} formStage_t;

/* Parameters of the running formation or router start. They must outlast
 * the scan requests, which reuse the buffer. */
typedef struct {
	uint32_t channels;
	uint16_t addr;
	uint16_t panId;
	formStage_t stage;
	uint8_t duration;
	uint8_t channel;
} _attribute_aligned_(4) nwkFormation_t;

static nwkFormation_t form;

/* Sends the confirm of a failed formation; the buffer is reused. */
static void formationFail(zb_buf_t *buf, uint8_t status)
{
	g_zbNwkCtx.state = NLME_STATE_IDLE;
	buf->buf[0] = status;
	ZB_SCHEDULE_TASK(zdo_nlmeFormationCnf, buf);
}

static bool formationScan(zb_buf_t *buf, uint8_t scanType)
{
	return nwk_macScan(buf, form.channels, scanType, form.duration);
}

/* MLME-START of a beaconless PAN on channel; also used to change the PAN ID. */
bool nwk_macStart(zb_buf_t *buf, uint16_t panId, uint8_t channel, bool keepPib)
{
	zb_mac_mlme_start_req_t req __attribute__((aligned(4)));

	memset(&req, 0, sizeof(req));
	req.panId = panId;
	req.logicalChannel = channel;
	req.beaconOrder = 15;
	req.superframeOrder = 15;
	if (keepPib) {
		/* A running PAN only changes what the caller names. */
		req.channelPage = g_zbMacPib.phyPageCur;
		req.beaconOrder = g_zbMacPib.beaconOrder;
		req.superframeOrder = (uint8_t)g_zbMacPib.superframeOrder;
		req.batteryLifeExt = g_zbMacPib.battLifeExt;
	}
#if ZB_COORDINATOR_ROLE
	req.panCoordinator = g_zbNwkCtx.state != NLME_STATE_ROUTER_START;
#endif
	memcpy(buf->buf, &req, sizeof(req));
	return zb_MacStartRequest(buf) == ZB_RET_OK;
}

/* TRUE when a PAN with this identifier was heard on the channel. */
static bool panIdInUse(uint8_t channel, uint16_t panId)
{
	zb_addition_neighbor_entry_t *a;
	uint8_t i;

	for (i = 0; (a = zb_AdditionNeighborEntryGetFromIdx(i)) != NULL; i++) {
		if (a->logicChannel == channel && a->panId == panId) {
			return true;
		}
	}
	return false;
}

/* The NIB identifier when it is free on the channel, else a random free one
 * (nwk-join.md 6.1). FALSE when none was found. */
static bool panIdChoose(uint8_t channel, uint16_t *panId)
{
	uint16_t cand;
	uint8_t i;

	if (NIB_PAN_ID() != 0xffff && !panIdInUse(channel, NIB_PAN_ID())) {
		*panId = NIB_PAN_ID();
		return true;
	}
	for (i = 0; i < NWK_PANID_TRIES; i++) {
		cand = (uint16_t)zb_random();
		if (cand != 0xffff && !panIdInUse(channel, cand)) {
			*panId = cand;
			return true;
		}
	}
	return false;
}

/* Fewest PANs, then least energy (nwk-join.md 6.1). */
static uint8_t channelChoose(void)
{
	uint8_t ch;
	uint8_t best = 0;
	uint8_t bestCount = 0;
	uint8_t bestEnergy = 0;
	uint8_t count;
	uint8_t energy;
	bool found = false;

	for (ch = NWK_CHANNEL_MIN; ch <= NWK_CHANNEL_MAX; ch++) {
		if (!(form.channels & ((uint32_t)1 << ch))) {
			continue;
		}
		count = g_zbNwkCtx.formationInfo.channel_pan_count[ch - NWK_CHANNEL_MIN];
		energy = g_zbNwkCtx.formationInfo.energy_detect[ch - NWK_CHANNEL_MIN];
		if (!found || count < bestCount || (count == bestCount && energy < bestEnergy)) {
			found = true;
			best = ch;
			bestCount = count;
			bestEnergy = energy;
		}
	}
	return best;
}

/* ---- NLME-NETWORK-FORMATION (nwk-join.md 6.1) ---------------------------- */

void zb_NwkNlmeNetworkFormationRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_nwkFormation_req_t req __attribute__((aligned(4)));
	uint32_t channels;
	uint16_t addr;
	uint8_t status = NWK_STATUS_SUCCESS;

	nwk_load(&req, buf->buf, sizeof(req));
	channels = req.scanChannels & NWK_CHANNEL_MASK;
	addr = req.distributedNetwork ? req.distributedNwkAddr : 0x0000;

	if (g_zbNwkCtx.state != NLME_STATE_IDLE || g_zbNwkCtx.joined) {
		status = NWK_STATUS_INVALID_REQUEST;
	} else if (req.distributedNetwork && !ZBI_IS_UNICAST(addr)) {
		status = NWK_STATUS_INVALID_REQUEST;
	} else if (channels == 0) {
		status = NWK_STATUS_INVALID_PARAMETER;
	} else {
		memset(&form, 0, sizeof(form));
		form.channels = channels;
		form.duration = req.scanDuration;
		form.addr = addr;
		memset(&g_zbNwkCtx.formationInfo, 0, sizeof(g_zbNwkCtx.formationInfo));
		g_zbNwkCtx.state = NLME_STATE_FORMATION;

		if ((channels & (channels - 1)) != 0) {
			form.stage = FORM_STAGE_ED;
		} else {
			form.stage = FORM_STAGE_ACTIVE;
		}
		/* The scan confirm continues the formation (nwk_formationScanCnf). */
		if (formationScan(buf, (form.stage == FORM_STAGE_ED) ? ED_SCAN : ACTIVE_SCAN)) {
			return;
		}
		/* Not started: the state goes back to idle below. */
		status = NWK_STATUS_STARTUP_FAILURE;
		g_zbNwkCtx.state = NLME_STATE_IDLE;
	}
	/* A refused request leaves a running formation alone. */
	buf->buf[0] = status;
	ZB_SCHEDULE_TASK(zdo_nlmeFormationCnf, buf);
}

void nwk_formationScanCnf(zb_buf_t *buf)
{
	/* Only the leading fields and the energy list are valid in this buffer
	 * (mac.md 10); the panDescList of the union is never read. */
	zb_mac_mlme_scan_conf_t *conf = (zb_mac_mlme_scan_conf_t *)buf->buf;
	uint8_t status = conf->status;
	uint8_t ch;
	uint8_t k = 0;
	uint16_t panId;

	if (form.stage == FORM_STAGE_ED) {
		if (status != MAC_SUCCESS) {
			formationFail(buf, status);
			return;
		}
		for (ch = NWK_CHANNEL_MIN; ch <= NWK_CHANNEL_MAX && k < conf->resultListSize;
		     ch++) {
			if (form.channels & ((uint32_t)1 << ch)) {
				g_zbNwkCtx.formationInfo.energy_detect[ch - NWK_CHANNEL_MIN] =
					conf->resultList.energyDetectList[k];
				k++;
			}
		}
		form.stage = FORM_STAGE_ACTIVE;
		if (!formationScan(buf, ACTIVE_SCAN)) {
			formationFail(buf, NWK_STATUS_STARTUP_FAILURE);
		}
		return;
	}

	/* Active scan: no beacon is a good result (nwk-join.md 6.1). */
	if (status != MAC_SUCCESS && status != MAC_STA_NO_BEACON) {
		formationFail(buf, status);
		return;
	}
	form.channel = channelChoose();
	if (!panIdChoose(form.channel, &panId)) {
		formationFail(buf, NWK_STATUS_STARTUP_FAILURE);
		return;
	}
	form.panId = panId;
	form.stage = FORM_STAGE_START;
	/* The MAC refuses to start without a short address (mac.md 12). */
	g_zbMacPib.shortAddress = form.addr;
	if (!nwk_macStart(buf, form.panId, form.channel, FALSE)) {
		g_zbMacPib.shortAddress = MAC_SHORT_ADDR_BROADCAST;
		formationFail(buf, NWK_STATUS_STARTUP_FAILURE);
	}
}

/* ---- NLME-START-ROUTER (nwk-join.md 6.2) -------------------------------- */

void zb_NwkNlmeStartRouterRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	uint8_t status = NWK_STATUS_SUCCESS;

	if (g_zbNwkCtx.state != NLME_STATE_IDLE || !ZBI_IS_UNICAST(NIB_NETWORK_ADDRESS())) {
		status = NWK_STATUS_INVALID_REQUEST;
	} else {
		/* Current channel and PAN; not a PAN coordinator, no beacons. */
		memset(&form, 0, sizeof(form));
		form.stage = FORM_STAGE_START;
		form.addr = NIB_NETWORK_ADDRESS();
		form.panId = NIB_PAN_ID();
		form.channel = g_zbMacPib.phyChannelCur;
		g_zbNwkCtx.state = NLME_STATE_ROUTER_START;

		if (nwk_macStart(buf, form.panId, form.channel, FALSE)) {
			return;
		}
		g_zbNwkCtx.state = NLME_STATE_IDLE;
		status = NWK_STATUS_STARTUP_FAILURE;
	}
	buf->buf[0] = status;
	ZB_SCHEDULE_TASK(zdo_nlmeStartRouterCnf, buf);
}

/* ---- MAC start confirm (formation and router start) ---------------------- */

void nwk_formationStartCnf(zb_buf_t *buf)
{
	mac_mlme_startCnf_t cnf __attribute__((aligned(4)));
	bool formation = (g_zbNwkCtx.state == NLME_STATE_FORMATION);
	uint16_t ref = 0;

	nwk_load(&cnf, buf->buf, sizeof(cnf));
	g_zbNwkCtx.state = NLME_STATE_IDLE;

	if (cnf.status == MAC_SUCCESS) {
		g_zbNIB.panId = form.panId;
		g_zbMacPib.panId = form.panId;
		g_zbNIB.nwkAddr = form.addr;
		g_zbMacPib.shortAddress = form.addr;
		g_zbMacPib.rxOnWhenIdle = 1;
		if (ZB_EXTPANID_IS_ZERO(g_zbNIB.extPANId)) {
			ZB_EXTPANID_COPY(g_zbNIB.extPANId, NIB_IEEE_ADDRESS());
		}
		if (formation) {
			g_zbNIB.depth = 0;
		}
		zb_NwkAddrMapAdd(form.addr, NIB_IEEE_ADDRESS(), &ref);
		nwk_beaconPayloadUpdate();
	} else if (formation) {
		g_zbMacPib.shortAddress = MAC_SHORT_ADDR_BROADCAST;
	}
	buf->buf[0] = cnf.status;
	if (formation) {
		ZB_SCHEDULE_TASK(zdo_nlmeFormationCnf, buf);
	} else {
		ZB_SCHEDULE_TASK(zdo_nlmeStartRouterCnf, buf);
	}
}

#endif /* ZB_ROUTER_ROLE */
