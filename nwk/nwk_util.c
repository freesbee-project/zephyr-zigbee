/* SPDX-License-Identifier: Apache-2.0 */
/* Small steps that many NWK modules repeat; kept once to save flash. */
#include "zbi.h"
#include "zb_buffer.h"
#include "nwk_int.h"

/* Here and not beside the table: a call costs less than reading the unaligned
 * pointer at every step of a walk. */
zb_normal_neighbor_entry_t *nwk_nbNext(const zb_normal_neighbor_entry_t *e)
{
	return e ? e->activeNext : g_zb_neighborTbl.activeHead;
}

void nwk_timerStop(ev_timer_event_t *t)
{
	if (ev_timer_exist(t)) {
		ev_unon_timer(t);
	}
}

void nwk_timerStart(ev_timer_event_t *t, ev_timer_callback_t cb, uint32_t ms)
{
	nwk_timerStop(t);
	t->cb = cb;
	ev_on_timer(t, ms);
}

bool nwk_macScan(zb_buf_t *buf, uint32_t channels, uint8_t type, uint8_t duration)
{
	zb_mac_mlme_scan_req_t req;

	memset(&req, 0, sizeof(req));
	req.scanChannels = channels;
	req.scanType = type;
	req.scanDuration = duration;
	memcpy(buf->buf, &req, sizeof(req));
	return zb_MacScanRequest(buf) == ZB_RET_OK;
}

uint16_t nwk_nbShort(const zb_normal_neighbor_entry_t *e)
{
	return zb_shortAddrByIdx(e->addrmapIdx);
}

void nwk_nbExt(const zb_normal_neighbor_entry_t *e, uint8_t *ext)
{
	zb_ExtAddrByIdx(e->addrmapIdx, ext);
}

zb_normal_neighbor_entry_t *nwk_edChildGet(uint16_t shortAddr)
{
	zb_normal_neighbor_entry_t *c = nwk_childGet(shortAddr);

	return (c != NULL && c->deviceType == NWK_DEVICE_TYPE_ED) ? c : NULL;
}

void nwk_cmdClear(nwkCmd_t *cmd, uint8_t cmdId)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->cmdId = cmdId;
}

bool nwk_cmdNew(nwk_frame_t *f, uint16_t dst, uint8_t radius, const uint8_t *dstIeee, const nwkCmd_t *cmd,
		uint8_t handle)
{
	nwk_hdr_t h;

	nwk_cmdHdrInit(&h, dst, radius, dstIeee);
	return nwk_cmdFrame(f, &h, cmd, handle);
}

bool nwk_statusFrame(nwk_frame_t *f, nwk_hdr_t *h, uint8_t code, uint16_t addr)
{
	nwkCmd_t cmd;

	nwk_cmdClear(&cmd, NWK_CMD_NETWORK_STATUS);
	cmd.nwkStatus.statusCode = code;
	cmd.nwkStatus.dstAddr = addr;
	return nwk_cmdFrame(f, h, &cmd, NWK_INTERNAL_NETWORK_STATUS_CMD_HANDLE);
}

bool nwk_keyUsable(void)
{
	const uint8_t *key;
	uint8_t i;

	if (ss_ib.securityLevel == 0) {
		return FALSE;
	}
	/* The active index has two bits, the table has SECUR_N_SECUR_MATERIAL
	 * entries. */
	if (ss_ib.activeSecureMaterialIndex >= SECUR_N_SECUR_MATERIAL) {
		return FALSE;
	}
	key = ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex].key;
	/* An all-zero slot is empty (ss.md 4.1). */
	for (i = 0; i < sizeof(ss_ib.nwkSecurMaterialSet[0].key); i++) {
		if (key[i] != 0) {
			return TRUE;
		}
	}
	return FALSE;
}
