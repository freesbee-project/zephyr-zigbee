/* SOURCES:
 * ROLE: router
 */
/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Find and bind, initiator: when the IEEE address request for a target fails or
 * gets no response, the target is given up and the next one is served.
 */
#include <string.h>

#define ARG_UNUSED(x) (void)(x)
/* The functions under test are static. */
#include "bdb/bdb.c"
#include "fake_timer.h"
#include "test.h"

/* The stack headers define abs(), which stdlib.h cannot follow. */
void *malloc(size_t size);
void free(void *p);

/* Globals of the stack that the file refers to; the keys are unused and zero. */
aps_pib_attributes_t aps_ib;
zb_info_t g_zbInfo;
nwk_ctx_t g_zbNwkCtx;
ss_info_base_t ss_ib;
const addrExt_t g_invalid_addr;
const addrExt_t g_zero_addr;
const uint8_t linkKeyDistributedCertification[16];
const uint8_t linkKeyDistributedMaster[16];
const uint8_t tcLinkKeyCentralDefault[16];

void bdb_factoryNewDevCfg(uint8_t touchLinkEn, uint8_t chan) {}
void bdb_outgoingFrameCountUpdate(uint8_t repower) {}
void bdb_routerStart(void) {}
void bdb_scanCfg(uint32_t chanMask, uint8_t duration) {}

static int held;
static int binds;
static int nextPosted;
static zdo_callback ieeeCb;
static uint8_t tsn;

uint8_t *ev_buf_allocate(uint16_t size)
{
	held++;
	return malloc(size);
}

buf_sts_t ev_buf_free(uint8_t *p)
{
	if (p != NULL) {
		held--;
		free(p);
	}
	return BUFFER_SUCC;
}

uint8_t zb_TaskPost(zb_callback_t fn, void *arg)
{
	nextPosted += (fn == bdb_simpleDescReqSend);
	return 0;
}

uint8_t zb_address_ieee_by_short(uint16_t addr, addrExt_t ext)
{
	return 1; /* not known: it has to be asked for */
}

zdo_status_t zb_zdoIeeeAddrReq(uint16_t dst, zdo_ieee_addr_req_t *req, uint8_t *seqNo,
			       zdo_callback cb)
{
	ieeeCb = cb;
	*seqNo = ++tsn;
	return ZDO_SUCCESS;
}

zdo_status_t zb_zdoBindUnbindReq(bool isBinding, zdo_bind_req_t *req, uint8_t *seqNo,
				 zdo_callback cb)
{
	binds++;
	return ZDO_SUCCESS;
}

uint8_t ev_timer_taskCancel(ev_timer_event_t **e)
{
	if (e == NULL || *e == NULL || (*e)->isBusy) {
		return FAILURE;
	}
	ev_unon_timer(*e);
	*e = NULL;
	return SUCCESS;
}

static void expireAll(void)
{
	ev_timer_event_t *e;

	while ((e = t_running()) != NULL) {
		t_expire(e);
	}
}

static void target(void)
{
	static af_simple_descriptor_t desc = {.endpoint = 1};
	static findBindDst_t dst = {.addr = 0x1234, .endpoint = 2};

	g_bdbCtx.simpleDesc = &desc;
	g_bdbAttrs.commissioningGroupId = 0xFFFF;
	g_bdbCtx.matchClusterList = (uint16_t *)ev_buf_allocate(sizeof(uint16_t));
	g_bdbCtx.matchClusterList[0] = 6;
	g_bdbCtx.matchClusterNum = 1;
	nextPosted = 0;
	binds = 0;
	bdb_findingAndBinding(&dst);
}

static void response(uint8_t seq, uint8_t status)
{
	static zdo_ieee_addr_resp_t resp;
	zdo_zdpDataInd_t ind;

	memset(&resp, 0, sizeof resp);
	resp.seq_num = seq;
	resp.status = status;
	memset(&ind, 0, sizeof ind);
	ind.seq_num = seq;
	ind.zpdu = (uint8_t *)&resp;
	ieeeCb(&ind);
}

static void givenUp(void)
{
	CHECK(held == 0 && g_bdbCtx.matchClusterNum == 0 && g_bdbCtx.matchClusterList == NULL);
	CHECK(nextPosted == 1 && binds == 0);
}

int main(void)
{
	/* An error response. */
	target();
	response(tsn, ZDO_DEVICE_NOT_FOUND);
	givenUp();
	expireAll();
	CHECK(nextPosted == 1);

	/* No response. */
	target();
	expireAll();
	givenUp();

	/* A late response of that request must not touch the next target. */
	{
		uint8_t old = tsn;

		target();
		response(old, ZDO_DEVICE_NOT_FOUND);
		CHECK(held == 1 && nextPosted == 0);
	}

	/* The answer for the target in work binds, and no timeout follows. */
	response(tsn, ZDO_SUCCESS);
	CHECK(binds == 1 && held == 0 && nextPosted == 1);
	expireAll();
	CHECK(nextPosted == 1);
	return t_failed != 0;
}
