/* SOURCES: zdo/zdo_leave.c
 * ROLE: ed */
/* A rejoin after a leave that cannot start is tried again and the network data
 * stays; frames are received when it starts, so that its response arrives; a
 * parent failure whose direct join cannot start keeps the polling. */
#include "zbi.h"
#include "zdo_int.h"
#include "zdo_if.h"
#include "drv_nv.h"
#include "test.h"
#include "fake_timer.h"

aps_pib_attributes_t aps_ib;
zb_info_t g_zbInfo;
ss_info_base_t ss_ib;
nwk_ctx_t g_zbNwkCtx;
zb_mac_ctx_t g_zbMacCtx;
zdo_attrCfg_t zdo_cfg_attributes;
zdo_appIndCb_t *zdoAppIndCbLst;
zdo_touchLinkCb_t *zdoTouchLinkCb;
const addrExt_t g_zero_addr;

static int erased, starts, directs;
static nlme_state_t stateAtStart; /* NWK drops all frames while leaving */
static zdo_status_t startSts = ZDO_INVALID_REQUEST;

nv_sts_t nv_resetToFactoryNew(void)
{
	erased++;
	return NV_SUCC;
}

zdo_status_t zdo_nwkRejoinStart(uint32_t scanChannels, uint8_t scanDuration)
{
	(void)scanChannels;
	(void)scanDuration;
	starts++;
	stateAtStart = g_zbNwkCtx.user_state;
	return startSts;
}

zdo_status_t zdo_nwkDirectJoinStart(uint32_t scanChannels, uint8_t scanDuration)
{
	(void)scanChannels;
	(void)scanDuration;
	directs++;
	return startSts;
}

bool bdb_isIdle(void)
{
	return TRUE;
}

int main(void)
{
	static zb_buf_t buf;
	nlme_leave_cnf_t cnf;
	ev_timer_event_t *t;

	g_zbNwkCtx.joined = 1;
	g_zbNIB.extPANId[0] = 1;
	g_zbMacPib.phyChannelCur = 11;

	zdo_cfg_attributes.config_parent_link_retry_threshold = 1;
	zdo_pollStart(500);
	zdo_parentFailure();
	CHECK(directs == 1 && zdo_pollPeriod() == 500);

	memset(&cnf, 0, sizeof cnf);
	memcpy(buf.buf, &cnf, sizeof cnf);
	buf.hdr.leaveRejoin = 1;
	zdo_nlmeLeaveCnf(&buf);
	t = t_running();
	CHECK(t != NULL);
	if (t == NULL) {
		return 1;
	}
	t_expire(t);
	CHECK(starts == 1 && erased == 0 && t_running() == t);
	CHECK(stateAtStart == NLME_IDLE);
	/* A join of the application that is under way keeps its state. */
	g_zbNwkCtx.user_state = NLME_JOINING;
	startSts = ZDO_SUCCESS;
	t_expire(t);
	CHECK(starts == 2 && erased == 0 && t_running() == NULL);
	CHECK(stateAtStart == NLME_JOINING);

	/* The rejoin starts at once. */
	g_zbNwkCtx.user_state = NLME_IDLE;
	g_zbNwkCtx.joined = 1;
	buf.hdr.leaveRejoin = 1;
	zdo_nlmeLeaveCnf(&buf);
	CHECK(g_zbNwkCtx.user_state == NLME_LEAVING);
	t_expire(t_running());
	CHECK(starts == 3 && stateAtStart == NLME_IDLE && t_running() == NULL);

	/* No timer in the pool for the end of the membership: the tick starts
	 * it, and the rejoin goes on. */
	t_poolFull = 1;
	g_zbNwkCtx.joined = 1;
	buf.hdr.leaveRejoin = 1;
	zdo_nlmeLeaveCnf(&buf);
	CHECK(t_running() == NULL);
	zdo_leaveSecondTick();
	CHECK(t_running() == NULL);
	t_poolFull = 0;
	zdo_leaveSecondTick();
	CHECK(t_running() != NULL);
	t_expire(t_running());
	CHECK(starts == 4);
	return t_failed != 0;
}
