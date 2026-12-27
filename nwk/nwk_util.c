/* SPDX-License-Identifier: Apache-2.0 */
/* Small steps that many NWK modules repeat; kept once to save flash. */
#include "zbi.h"
#include "zb_buffer.h"
#include "nwk_int.h"

/* Here and not beside the table: a call costs less than reading the unaligned
 * pointer at every step of a walk. */
tl_zb_normal_neighbor_entry_t *nwk_nbNext(const tl_zb_normal_neighbor_entry_t *e)
{
	return e ? e->activeNext : g_zb_neighborTbl.activeHead;
}

void nwk_timerStop(ev_timer_event_t *t)
{
	if (ev_timer_exist(t)) {
		ev_unon_timer(t);
	}
}

void nwk_timerStart(ev_timer_event_t *t, ev_timer_callback_t cb, u32 ms)
{
	nwk_timerStop(t);
	t->cb = cb;
	ev_on_timer(t, ms);
}

bool nwk_macScan(zb_buf_t *buf, u32 channels, u8 type, u8 duration)
{
	zb_mac_mlme_scan_req_t req;

	memset(&req, 0, sizeof(req));
	req.scanChannels = channels;
	req.scanType = type;
	req.scanDuration = duration;
	memcpy(buf->buf, &req, sizeof(req));
	return tl_zbMacScanRequest(buf) == ZB_RET_OK;
}

u16 nwk_nbShort(const tl_zb_normal_neighbor_entry_t *e)
{
	return tl_zbshortAddrByIdx(e->addrmapIdx);
}

void nwk_nbExt(const tl_zb_normal_neighbor_entry_t *e, u8 *ext)
{
	tl_zbExtAddrByIdx(e->addrmapIdx, ext);
}

tl_zb_normal_neighbor_entry_t *nwk_edChildGet(u16 shortAddr)
{
	tl_zb_normal_neighbor_entry_t *c = nwk_childGet(shortAddr);

	return (c != NULL && c->deviceType == NWK_DEVICE_TYPE_ED) ? c : NULL;
}

void nwk_cmdClear(nwkCmd_t *cmd, u8 cmdId)
{
	memset(cmd, 0, sizeof(*cmd));
	cmd->cmdId = cmdId;
}

bool nwk_cmdNew(nwk_frame_t *f, u16 dst, u8 radius, const u8 *dstIeee, const nwkCmd_t *cmd,
		u8 handle)
{
	nwk_hdr_t h;

	nwk_cmdHdrInit(&h, dst, radius, dstIeee);
	return nwk_cmdFrame(f, &h, cmd, handle);
}

bool nwk_statusFrame(nwk_frame_t *f, nwk_hdr_t *h, u8 code, u16 addr)
{
	nwkCmd_t cmd;

	nwk_cmdClear(&cmd, NWK_CMD_NETWORK_STATUS);
	cmd.nwkStatus.statusCode = code;
	cmd.nwkStatus.dstAddr = addr;
	return nwk_cmdFrame(f, h, &cmd, NWK_INTERNAL_NETWORK_STATUS_CMD_HANDLE);
}

bool nwk_keyUsable(void)
{
	const u8 *key;
	u8 i;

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
