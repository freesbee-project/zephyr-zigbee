/* SOURCES: zcl/zcl.c
 * ROLE: router
 */
/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * A Configure Reporting command with many records: the buffer the parsed records
 * go into is large enough for all of them.
 */
#include <string.h>

#include "zcl_include.h"
#include "test.h"

#define RECORDS 40

/* The stack headers define abs(), which stdlib.h cannot follow. */
void *malloc(size_t size);
void free(void *p);
/* Declared in no header. */
zclCfgReportCmd_t *zcl_parseInCfgReportCmd(zclIncoming_t *pCmd);

sys_diagnostics_t g_sysDiags;
static size_t asked;

uint8_t *ev_buf_allocate(uint16_t size)
{
	asked = size;
	return malloc(size);
}

int main(void)
{
	/* Direction "received", attribute identifier and timeout. */
	static uint8_t payload[RECORDS * 5];
	zclIncoming_t in;
	zclCfgReportCmd_t *cmd;

	for (int i = 0; i < RECORDS; i++) {
		payload[5 * i] = ZCL_EXPECT_ATTR_REPORTS;
		payload[5 * i + 1] = (uint8_t)i;
		payload[5 * i + 3] = 10;
	}
	memset(&in, 0, sizeof in);
	in.pData = payload;
	in.dataLen = sizeof payload;

	cmd = zcl_parseInCfgReportCmd(&in);
	CHECK(cmd != NULL);
	CHECK(asked >= sizeof(*cmd) + RECORDS * sizeof(zclCfgReportRec_t));
	CHECK(cmd->numAttr == RECORDS && cmd->attrList[RECORDS - 1].attrID == RECORDS - 1);
	free(cmd);
	return t_failed != 0;
}
