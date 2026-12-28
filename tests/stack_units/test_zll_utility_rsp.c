/* SOURCES: zcl/zll_commissioning/zcl_zll_commissioning.c
 * ROLE: router
 */
/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Touchlink "get group identifiers" and "get endpoint list" responses: the
 * record count of the frame is not trusted beyond the length of the frame.
 */
#include <string.h>

#include "zcl_include.h"
#include "zll_commissioning/zcl_zll_commissioning_internal.h"
#include "test.h"

/* The stack headers define abs(), which stdlib.h cannot follow. */
void *malloc(size_t size);
void free(void *p);

extern zcl_zllCommission_t g_zllCommission;
/* Declared in no header. */
uint8_t zcl_touchLinkCmdHandler(zclIncoming_t *pInMsg);

/* Globals of the stack that the file refers to. */
uint8_t APS_GROUP_TABLE_SIZE = 8;
uint8_t g_zb_txPowerSet;
const uint16_t zcl_attr_global_clusterRevision = 1;
aps_pib_attributes_t aps_ib;
zb_info_t g_zbInfo;
ss_info_base_t ss_ib;

static int calls;
static uint8_t seen;

uint8_t *ev_buf_allocate(uint16_t size)
{
	return malloc(size);
}

buf_sts_t ev_buf_free(uint8_t *p)
{
	free(p);
	return BUFFER_SUCC;
}

static void utility(uint8_t cmd, void *arg)
{
	calls++;
	seen = (cmd == ZCL_CMD_ZLL_COMMISSIONING_GET_GROUP_IDENTIFIERS_RSP)
		       ? ((zcl_zllUtilityGetGroupIdsResp_t *)arg)->count
		       : ((zcl_zllUtilityGetEpListResp_t *)arg)->count;
}

/* A response that says it has count records and carries len octets; the frame
 * is exactly that long, so a read past it is reported. */
static uint8_t response(uint8_t cmd, uint8_t count, uint16_t len)
{
	static apsdeDataInd_t ind;
	zclIncoming_t in;
	uint8_t *data = malloc(len);
	uint8_t status;

	memset(data, 0, len);
	if (len > 2) {
		data[2] = count;
	}
	memset(&in, 0, sizeof in);
	in.msg = &ind;
	in.hdr.cmd = cmd;
	in.hdr.frmCtrl.bf.dir = ZCL_FRAME_SERVER_CLIENT_DIR;
	in.pData = data;
	in.dataLen = len;
	calls = 0;
	status = zcl_touchLinkCmdHandler(&in);
	free(data);
	return status;
}

static void check(uint8_t cmd, unsigned int rec)
{
	/* Whole frames. */
	CHECK(response(cmd, 0, 3) == ZCL_STA_SUCCESS && calls == 1 && seen == 0);
	CHECK(response(cmd, 2, 3 + 2 * rec) == ZCL_STA_SUCCESS && calls == 1 && seen == 2);
	/* Short of one octet, short of records, short of the fixed fields. */
	CHECK(response(cmd, 2, 2 + 2 * rec) == ZCL_STA_MALFORMED_COMMAND && calls == 0);
	CHECK(response(cmd, 40, 3) == ZCL_STA_MALFORMED_COMMAND && calls == 0);
	CHECK(response(cmd, 0, 2) == ZCL_STA_MALFORMED_COMMAND && calls == 0);
}

int main(void)
{
	static zcl_touchlinkAppCallbacks_t cb;

	cb.utilityAppCallback = utility;
	g_zllCommission.appCb = &cb;

	check(ZCL_CMD_ZLL_COMMISSIONING_GET_GROUP_IDENTIFIERS_RSP, sizeof(zcl_groupInfo));
	check(ZCL_CMD_ZLL_COMMISSIONING_GET_ENDPOINT_LIST_RSP, sizeof(zcl_zllEndpointInfo_t));
	return t_failed != 0;
}
