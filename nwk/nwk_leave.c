/* SPDX-License-Identifier: Apache-2.0 */
/* Leaving (nwk-join.md 8; nwk-frames.md 3.4): NLME-LEAVE.request, leave
 * commands received, and the confirms of the leave commands this device sends.
 *
 * A confirm owed to ZDO needs the device address and the rejoin flag, which
 * the MAC confirm does not carry. They are kept in a small table, keyed by the
 * destination of the command, from the moment the command is handed on until
 * its transmission ends (nwk_leaveDone). */
#include "zbi.h"
#include "ev_buffer.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "tl_zb_mac.h"
#include "nwk_int.h"
#include "nwk_ctx.h"
#include "nwk_nib.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"

/* Leave commands waiting for their transmission to end. */
#define LEAVE_SLOTS 4

typedef struct {
	uint16_t dst;
	uint8_t ext[EXT_ADDR_LEN];
	bool rejoin;
	bool used;
} _attribute_aligned_(4) leaveSlot_t;

/* One event buffer, held while a LEAVE command awaits its confirm. */
#define LEAVE_SIZE (LEAVE_SLOTS * sizeof(leaveSlot_t))

static leaveSlot_t *leaveSlots;

/* Returns the index of the new slot, or -1 when there is none. */
static int leaveSlotPush(uint16_t dst, const uint8_t *ext, bool rejoin)
{
	int i;

	if (leaveSlots == NULL) {
		leaveSlots = (leaveSlot_t *)ev_buf_allocate(LEAVE_SIZE);
		if (leaveSlots == NULL) {
			return -1;
		}
		memset(leaveSlots, 0, LEAVE_SIZE);
	}
	for (i = 0; i < LEAVE_SLOTS; i++) {
		if (!leaveSlots[i].used) {
			leaveSlots[i].dst = dst;
			memcpy(leaveSlots[i].ext, ext, EXT_ADDR_LEN);
			leaveSlots[i].rejoin = rejoin;
			leaveSlots[i].used = TRUE;
			return i;
		}
	}
	return -1;
}

static void leaveSlotDrop(int idx)
{
	int i;

	leaveSlots[idx].used = FALSE;
	for (i = 0; i < LEAVE_SLOTS; i++) {
		if (leaveSlots[i].used) {
			return;
		}
	}
	(void)ev_buf_free((uint8_t *)leaveSlots);
	leaveSlots = NULL;
}

/* Takes the oldest slot for dst; FALSE when there is none. */
static bool leaveSlotPop(uint16_t dst, leaveSlot_t *out)
{
	int i;

	if (leaveSlots == NULL) {
		return FALSE;
	}
	for (i = 0; i < LEAVE_SLOTS; i++) {
		if (leaveSlots[i].used && leaveSlots[i].dst == dst) {
			*out = leaveSlots[i];
			leaveSlotDrop(i);
			return TRUE;
		}
	}
	return FALSE;
}

/* NLME-LEAVE.confirm in buf, which ZDO takes over. hdr.leaveRejoin carries
 * the rejoin flag of the request. */
static void leaveConfirm(zb_buf_t *buf, const uint8_t *ext, uint8_t status, bool rejoin)
{
	nlme_leave_cnf_t cnf;

	memcpy(cnf.deviceAddr, ext, EXT_ADDR_LEN);
	cnf.status = status;
	memcpy(buf->buf, &cnf, sizeof cnf);
	buf->hdr.leaveRejoin = rejoin ? 1 : 0;
	ZB_SCHEDULE_TASK(zdo_nlmeLeaveCnf, buf);
}

/* Leave command with request 0 from this device to the broadcast address
 * (own leave). Remove children is always 0 (nwk-join.md 8.1). Returns the
 * status to report when the command was not sent; NWK_STATUS_SUCCESS when it
 * was, and the confirm follows the transmission. */
static uint8_t leaveOwnStart(bool rejoin)
{
	uint8_t zero[EXT_ADDR_LEN];
	nwkCmd_t cmd;
	nwk_frame_t f;
	int idx;

	memset(zero, 0, sizeof zero);
	idx = leaveSlotPush(NWK_BROADCAST_RX_ON_WHEN_IDLE, zero, rejoin);
	if (idx < 0) {
		return MAC_STA_NO_RESOURCES;
	}
	nwk_cmdClear(&cmd, NWK_CMD_LEAVE);
	cmd.leave.options.request = 0;
	cmd.leave.options.rejoin = rejoin ? 1 : 0;
	cmd.leave.options.removeChildren = 0;

	if (!nwk_cmdNew(&f, NWK_BROADCAST_RX_ON_WHEN_IDLE, 1, NULL, &cmd,
			NWK_INTERNAL_LEAVE_REQ_CMD_HANDLE)) {
		leaveSlotDrop(idx);
		return MAC_STA_NO_RESOURCES;
	}
	/* Radius 1 is never recorded, so this is a single MAC broadcast (an end
	 * device sends it to its parent while joined). */
	nwk_brcSend(&f);
	return NWK_STATUS_SUCCESS;
}

/* Leave command with request 1 to a neighbour, indirect to a sleepy child.
 * Same return values as leaveOwnStart. */
static uint8_t leaveRemoteStart(const uint8_t *devExt, uint16_t dst, bool rejoin, bool removeChildren)
{
	nwkCmd_t cmd;
	nwk_frame_t f;
	int idx;

	idx = leaveSlotPush(dst, devExt, rejoin);
	if (idx < 0) {
		return MAC_STA_NO_RESOURCES;
	}
	nwk_cmdClear(&cmd, NWK_CMD_LEAVE);
	cmd.leave.options.request = 1;
	cmd.leave.options.rejoin = rejoin ? 1 : 0;
	cmd.leave.options.removeChildren = removeChildren ? 1 : 0;

	if (!nwk_cmdNew(&f, dst, 1, devExt, &cmd, NWK_INTERNAL_LEAVE_REQ_CMD_HANDLE)) {
		leaveSlotDrop(idx);
		return MAC_STA_NO_RESOURCES;
	}
	nwk_frameTransmit(&f, dst);
	return NWK_STATUS_SUCCESS;
}

/* ---- NLME-LEAVE.request (nwk-join.md 8.1) ------------------------------ */

void zb_NwkNlmeLeaveRequestHandler(void *arg)
{
	zb_buf_t *buf = (zb_buf_t *)arg;
	nlme_leave_req_t req __attribute__((aligned(4)));
	zb_normal_neighbor_entry_t *e;
	uint8_t zero[EXT_ADDR_LEN];
	uint16_t dst;
	uint8_t st;

	nwk_load(&req, buf->buf, sizeof req);
	memset(zero, 0, sizeof zero);

	if (ZB_IS_64BIT_ADDR_ZERO(req.deviceAddr) ||
	    ZB_64BIT_ADDR_CMP(req.deviceAddr, NIB_IEEE_ADDRESS())) {
		st = leaveOwnStart(req.rejoin);
		if (st == NWK_STATUS_SUCCESS) {
			zb_buf_free(buf);
		} else {
			leaveConfirm(buf, zero, st, req.rejoin);
		}
		return;
	}

	if (!g_zbNwkCtx.joined) {
		leaveConfirm(buf, req.deviceAddr, NWK_STATUS_INVALID_REQUEST, req.rejoin);
		return;
	}
	e = nwk_neTblGetByExtAddr(req.deviceAddr);
	if (e == NULL) {
		leaveConfirm(buf, req.deviceAddr, NWK_STATUS_UNKNOWN_DEVICE, req.rejoin);
		return;
	}
	if (e->relationship == NEIGHBOR_IS_UNAUTH_CHILD) {
		/* Nothing is sent to a child that never authenticated. */
		nwk_neighborPurge(e);
		leaveConfirm(buf, req.deviceAddr, NWK_STATUS_SUCCESS, req.rejoin);
		return;
	}
	dst = nwk_nbShort(e);
	if (!ZBI_IS_UNICAST(dst)) {
		leaveConfirm(buf, req.deviceAddr, NWK_STATUS_UNKNOWN_DEVICE, req.rejoin);
		return;
	}
	st = leaveRemoteStart(req.deviceAddr, dst, req.rejoin, req.removeChildren);
	if (st == NWK_STATUS_SUCCESS) {
		zb_buf_free(buf);
	} else {
		leaveConfirm(buf, req.deviceAddr, st, req.rejoin);
	}
}

/* ---- leave command received (nwk-join.md 8.2) -------------------------- */

void nwk_leaveCmd(nwk_rx_t *rx, const nwkCmd_t *cmd)
{
	zb_normal_neighbor_entry_t *e = NULL;
	bool request = cmd->leave.options.request != 0;
	bool rejoin = cmd->leave.options.rejoin != 0;
	bool removeChildren = cmd->leave.options.removeChildren != 0;
	bool fromParent;
	bool leave;
	uint8_t ext[EXT_ADDR_LEN];
	nlme_leave_ind_t ind;

	if (g_zbNwkCtx.joined) {
		e = nwk_neTblGetByShortAddr(rx->hdr.srcAddr);
	}
	if (e == NULL) {
		zb_buf_free(rx->buf);
		return;
	}
	fromParent = (e->relationship == NEIGHBOR_IS_PARENT);

	if (request) {
		/* A request to everyone, or one without rejoin where the network
		 * does not allow that, is dropped. */
		if (ZB_NWK_IS_ADDRESS_BROADCAST(rx->hdr.dstAddr) ||
		    (!rejoin && !g_zbNIB.leaveReqWithoutRejoinAllowed)) {
			zb_buf_free(rx->buf);
			return;
		}
#if ZB_ED_ROLE
		leave = fromParent;
#elif ZB_COORDINATOR_ROLE
		leave = FALSE;
#else
		leave = g_zbNIB.leaveReqAllowed;
#endif
		if (leave) {
			(void)leaveOwnStart(rejoin);
		}
		zb_buf_free(rx->buf);
		return;
	}

	if (removeChildren && fromParent) {
		(void)leaveOwnStart(rejoin);
		zb_buf_free(rx->buf);
		return;
	}

	/* Indication: ZDO removes the device. An end device whose parent leaves
	 * is told about itself: no address (R22 3.6.1.10.3). */
	nwk_nbExt(e, ext);
#if ZB_ED_ROLE
	if (fromParent) {
		memset(ext, 0, sizeof ext);
	}
#endif
	memcpy(ind.deviceAddr, ext, EXT_ADDR_LEN);
	ind.rejoin = rejoin;
	memcpy(rx->buf->buf, &ind, sizeof ind);
	ZB_SCHEDULE_TASK(zdo_nlmeLeaveInd, rx->buf);
}

/* ---- end of a leave command (nwk-frames.md 5.3) ------------------------ */

void nwk_leaveDone(zb_buf_t *buf, uint8_t handle, uint8_t status, uint16_t nwkDst)
{
	leaveSlot_t s;

	/* The answer to a poll of an unknown device has no confirm. */
	if (handle == NWK_INTERNAL_LEAVE_REQ_CMD_INDIRECT_HANDLE || !leaveSlotPop(nwkDst, &s)) {
		zb_buf_free(buf);
		return;
	}
	leaveConfirm(buf, s.ext, status, s.rejoin);
}
