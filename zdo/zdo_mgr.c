/* SPDX-License-Identifier: Apache-2.0 */
/* Network manager: formation, router start, discovery, association join,
 * rejoin (single and with back off), direct join, the energy scan of
 * Mgmt_NWK_Update, the start confirm to the application and the NWK
 * confirms and indications that belong to these procedures (zdo.md 4).
 *
 * One procedure runs at a time (proc). A NWK request stays in flight until
 * its confirm arrives, whether or not its procedure still waits for it; a
 * confirm without a waiting procedure only releases its buffer. */
#include "zbi.h"
#include "zb_buffer.h"
#include "zb_task_queue.h"
#include "ev_timer.h"
#include "zdo_int.h"

#define MGR_ORDER_NON_BEACON   15 /* beacon and superframe order */
#define MGR_MAX_SCAN_DURATION  14 /* exponent 0..14 */
#define MGR_ADDR_ROUTERS_COORD 0xfffcu
#define MGR_JITTER_MS          1000u /* rejoin start jitter is 0..999 ms */
#define MGR_POLL_FIRST_MS      500u  /* first ED poll after a join */
#define MGR_TICK_MS            1000u
#define MGR_RETRY_MS           10u /* a missing buffer or a refused request */

/* Procedure in progress (zdo.md 4.1). */
typedef enum {
	PROC_NONE,
	PROC_FORM,         /* NLME-NETWORK-FORMATION */
	PROC_ROUTER,       /* NLME-START-ROUTER alone */
	PROC_ASSOC,        /* NLME-JOIN, association */
	PROC_ASSOC_ROUTER, /* NLME-START-ROUTER after an association */
	PROC_REJOIN,       /* single rejoin */
	PROC_DIRECT,       /* direct join */
	PROC_BACKOFF,      /* rejoin with back off */
	PROC_KEYWAIT       /* joined, waiting for the network key */
} mgr_proc_t;

/* NWK requests not yet confirmed. */
#define INFL_DISC   BIT(0)
#define INFL_JOIN   BIT(1)
#define INFL_FORM   BIT(2)
#define INFL_ROUTER BIT(3)

#if ZB_ROUTER_ROLE
static bool routerPost(void);
#endif

static uint8_t proc;           /* mgr_proc_t */
static uint8_t inFlight;       /* INFL_* */
static bool procRejoined; /* the start is a rejoin or direct join */
static bool tcRejoin;     /* a Trust Center rejoin runs */

/* The one manager timer: procedures exclude each other. A callback stops it
 * first and returns -1: whether it runs again is then up to tmStart(). */
static ev_timer_event_t *mgrTmr;

static struct {
	uint32_t chans;
	nwkDiscoveryUserCb_t cb;
	uint16_t spacing; /* ms between scans */
	bool active;
	uint8_t dur;
	uint8_t left; /* scans not yet started */
} _attribute_aligned_(4) disc;

static struct {
	uint32_t mask;
	uint32_t n;      /* backoff multiplier */
	uint16_t period; /* seconds between the attempts of a fast phase */
	uint8_t dur;
	uint8_t fastLeft;   /* attempts left in the fast phase */
	uint8_t k;          /* backoffs done in the current cycle */
	uint8_t lastStatus; /* status of the last attempt */
	bool endPending;
	bool waiting; /* in a backoff wait: the manager takes other requests */
} _attribute_aligned_(4) rb;

/* The timer of the back off, apart from mgrTmr: a discovery runs on that one
 * during a wait. */
static ev_timer_event_t *rbTmr;
/* The callback the pool had no timer for. A pointer, so that the tick does not
 * link the back off into images that never use it. */
static ev_timer_callback_t rbOwed;

/* ---- helpers ------------------------------------------------------------ */

static bool busy(void)
{
	return (proc != PROC_NONE && !(proc == PROC_BACKOFF && rb.waiting)) || inFlight != 0 ||
	       disc.active;
}

static bool isZeroExt(const uint8_t *a)
{
	uint8_t i;

	for (i = 0; i < sizeof(extPANId_t); i++) {
		if (a[i] != 0) {
			return FALSE;
		}
	}
	return TRUE;
}

/* The extended PAN id of a join or rejoin: aps_use_ext_panid if non-zero,
 * else the NIB value; NULL when both are zero. */
static const uint8_t *rejoinExtPan(void)
{
	if (!isZeroExt(aps_ib.aps_use_ext_panid)) {
		return aps_ib.aps_use_ext_panid;
	}
	if (!isZeroExt(g_zbNIB.extPANId)) {
		return g_zbNIB.extPANId;
	}
	return NULL;
}

static void tmStop(void)
{
	zbi_timerStop(&mgrTmr);
}

static void tmStart(ev_timer_callback_t cb, uint32_t ms)
{
	zbi_timerStart(&mgrTmr, cb, ms);
}

static void rbStop(void)
{
	zbi_timerStop(&rbTmr);
	rbOwed = NULL;
	rb.endPending = FALSE;
	rb.waiting = FALSE;
}

static void rbArm(ev_timer_callback_t cb, uint32_t ms)
{
	rbOwed = zbi_timerStart(&rbTmr, cb, ms) ? NULL : cb;
}

/* A request is accepted: it ends a back off that waits. */
static void procSet(uint8_t p)
{
	rbStop();
	proc = p;
}

/* Hand an NLME request to NWK. The buffer stays the caller's on FALSE. */
static bool nwkPost(zb_buf_t *buf, uint8_t primitive)
{
	return zb_PrimitivePost(ZB_Q_HIGH2NWK, primitive, buf) == ZB_RET_OK;
}

#if ZB_ROUTER_ROLE
/* The one status octet of a router-role confirm. */
static uint8_t cnfStatus(void *buf)
{
	return ((zb_buf_t *)buf)->buf[0];
}
#endif

/* ---- start confirm ----------------------------------------------------- */

static void startDone(uint8_t status);

/* Network key wait ends without the key (zdo.md 4.8). */
static int keyCb(void *data)
{
	(void)data;
	tmStop();
	if (proc == PROC_KEYWAIT) {
		zb_NwkAddrMapInit();
		zb_NeighborTableInit();
		startDone(ZDO_NOT_AUTHORIZED);
	}
	return -1;
}

/* The result of a start procedure (zdo.md 4.8). Ends the procedure: exactly
 * one call of the application callback. */
static void startDone(uint8_t status)
{
	zdo_start_device_confirm_t cnf;
	bool factoryNew = is_device_factory_new() != 0;
	bool rejoined = procRejoined;
	/* The back off reports success only (zbapi.md). */
	bool silent = proc == PROC_BACKOFF && status != ZDO_SUCCESS;

	if (!disc.active) {
		tmStop();
	}
	rbStop();
	/* A failed Trust Center rejoin leaves the device as it was, so that a
	 * later secured rejoin does not wait for a key. */
	if (tcRejoin && status != ZDO_SUCCESS) {
		aps_ib.aps_authenticated = 1;
	}
	tcRejoin = FALSE;
	proc = PROC_NONE;
	procRejoined = FALSE;

	ZB_SET_USER_STATE(NLME_IDLE);
	zb_AdditionNeighborReset();

	memset(&cnf, 0, sizeof cnf);
	cnf.status = status;
	if (status == ZDO_SUCCESS) {
		cnf.channel_num = g_zbMacPib.phyChannelCur;
		cnf.pan_id = g_zbNIB.panId;
		cnf.short_addr = g_zbNIB.nwkAddr;
		g_zbNwkCtx.joined = 1;
		g_zbNwkCtx.is_factory_new = 0;
#if ZB_ED_ROLE
		aps_ib.aps_authenticated = 1;
		aps_ib.aps_use_insecure_join = 0;
		zdo_devAnnounce();
#elif ZB_COORDINATOR_ROLE
		g_zbNwkCtx.is_tc = 1;
		if (ZB_IEEE_ADDR_IS_ZERO(ss_ib.trust_center_address)) {
			memcpy(ss_ib.trust_center_address, NIB_IEEE_ADDRESS(),
			       sizeof ss_ib.trust_center_address);
		}
		zb_NwkLinkStatusStart();
#else
		aps_ib.aps_authenticated = 1;
		aps_ib.aps_use_insecure_join = 0;
		if (factoryNew || rejoined) {
			zdo_devAnnounce();
		}
		zb_NwkLinkStatusStart();
#endif
	} else {
		g_zbNwkCtx.joined = 0;
		g_zbNwkCtx.joined_pro = 0;
		if (factoryNew) {
			memset(ss_ib.trust_center_address, 0, sizeof ss_ib.trust_center_address);
		}
#if ZB_ED_ROLE
		zdo_pollStop();
		keepaliveMsgSendStop();
#else
		zb_NwkLinkStatusStop();
#endif
	}
	(void)rejoined;

	if (!silent && zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpStartDevCnfCb != NULL) {
		zdoAppIndCbLst->zdpStartDevCnfCb(&cnf);
	}
}

/* Key wait or completion after a join (zdo.md 4.8). */
static void authOrDone(void)
{
	if (!aps_ib.aps_authenticated && ss_ib.securityLevel != 0) {
		proc = PROC_KEYWAIT;
		tmStart(keyCb, TRANSPORT_NETWORK_KEY_WAIT_TIME);
		return;
	}
	startDone(ZDO_SUCCESS);
}

/* A join succeeded. assoc: association (a router then starts its router
 * function first); direct: direct join (complete at once). */
static void joinOk(bool assoc, bool direct)
{
	procRejoined = !assoc;
#if ZB_ED_ROLE
	/* The key is fetched by polling while the device does not yet count as
	 * joined (zdo.md 4.8). */
	if (!direct && !g_zbMacPib.rxOnWhenIdle) {
		zdo_pollStart(MGR_POLL_FIRST_MS);
	}
#endif
	if (direct) {
		startDone(ZDO_SUCCESS);
		return;
	}
#if ZB_ROUTER_ROLE
	if (assoc) {
		/* A router function is started after an association (zdo.md 4.8). */
		proc = PROC_ASSOC_ROUTER;
		if (!routerPost()) {
			startDone(ZDO_INSUFFICIENT_SPACE);
		}
		return;
	}
#endif
	authOrDone();
}

/* ---- NLME-JOIN requests ------------------------------------------------- */

static bool joinPost(uint8_t method, uint32_t chans, uint8_t dur, const uint8_t *extPan, bool secure)
{
	nlme_join_req_t req;

	if (extPan == NULL) {
		return FALSE;
	}
	memset(&req, 0, sizeof req);
	memcpy(req.extPANId, extPan, sizeof req.extPANId);
	req.scanChannels = chans;
	req.rejoinNwk = method;
	req.scanDuration = dur;
	*(uint8_t *)&g_zbNIB.capabilityInfo = af_nodeMacCapabilityGet();
	req.capabilityInfo = g_zbNIB.capabilityInfo;
	req.securityEnabled = secure;
	if (zbi_nwkRequest(NWK_NLME_JOIN_REQ, &req, sizeof req) != ZDO_SUCCESS) {
		return FALSE;
	}
	inFlight |= INFL_JOIN;
	return TRUE;
}

/* ---- discovery ---------------------------------------------------------- */

static int discTimerCb(void *data);

/* Start the next scan. FALSE: no buffer or refused; retry later. */
static bool discTry(void)
{
	nlme_nwkDisc_req_t req;

	memset(&req, 0, sizeof req);
	req.scanChannels = disc.chans;
	req.scanDuration = disc.dur;
	if (zbi_nwkRequest(NWK_NLME_NWK_DISCOVERY_REQ, &req, sizeof req) != ZDO_SUCCESS) {
		return FALSE;
	}
	inFlight |= INFL_DISC;
	disc.left--;
	return TRUE;
}

static void discFinish(void)
{
	nwkDiscoveryUserCb_t cb = disc.cb;

	disc.active = FALSE;
	disc.cb = NULL;
	if (cb != NULL) {
		cb();
	}
}

static int discTimerCb(void *data)
{
	(void)data;
	tmStop();
	if (disc.active && !discTry()) {
		tmStart(discTimerCb, MGR_RETRY_MS);
	}
	return -1;
}

void zdo_nlmeDiscoveryCnf(void *buf)
{
	inFlight &= ~INFL_DISC;
	zb_buf_free(buf);
	if (!disc.active) {
		return; /* stopped: the scan result is not wanted */
	}
	if (disc.left > 0) {
		tmStart(discTimerCb, disc.spacing);
		return;
	}
	discFinish();
}

zdo_status_t zdo_nwkDiscoveryStart(nlme_nwkDisc_req_t *pReq, nwkDiscoveryUserCb_t cb)
{
	uint32_t chans;

	if (pReq == NULL || busy()) {
		return ZDO_INVALID_REQUEST;
	}
	chans = pReq->scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	if (chans == 0 || pReq->scanDuration > MGR_MAX_SCAN_DURATION) {
		return ZDO_INVALID_REQUEST;
	}
	if (zdo_cfg_attributes.config_nwk_scan_attempts == 0 ||
	    zdo_cfg_attributes.config_nwk_time_btwn_scans == 0 || cb == NULL) {
		return ZDO_NOT_PERMITTED;
	}

	zb_AdditionNeighborReset();
	disc.active = TRUE;
	disc.chans = chans;
	disc.dur = pReq->scanDuration;
	disc.left = zdo_cfg_attributes.config_nwk_scan_attempts;
	disc.spacing = zdo_cfg_attributes.config_nwk_time_btwn_scans;
	disc.cb = cb;
	if (!discTry()) {
		disc.active = FALSE;
		disc.cb = NULL;
		return ZDO_INSUFFICIENT_SPACE;
	}
	return ZDO_SUCCESS;
}

/* Cancels the pending repeats and forgets the callback. A scan in progress
 * ends without notification. */
void zdo_nwkDiscoveryStop(void)
{
	if (disc.active) {
		tmStop();
	}
	disc.active = FALSE;
	disc.cb = NULL;
}

/* ---- ED scan of Mgmt_NWK_Update ----------------------------------------- */

/* The scans of Mgmt_NWK_Update are run by zdp_mgmt.c, which is called first:
 * it takes the confirm when the scan is its own. */
void zdo_nlmeEdScanCnf(void *buf)
{
	if (!zdo_nwkUpdateScanCnf(buf)) {
		zb_buf_free((zb_buf_t *)buf);
	}
}

/* ---- formation and router start (R C) ----------------------------------- */

#if ZB_COORDINATOR_ROLE
/* Many-to-one route discovery of a concentrator after a successful start;
 * consumes buf. */
static void concentratorDiscover(zb_buf_t *buf)
{
	nlme_routeDisc_req_t req;

	if (!g_zbNIB.isConcentrator) {
		zb_buf_free(buf);
		return;
	}
	memset(&req, 0, sizeof req);
	req.dstAddr = MGR_ADDR_ROUTERS_COORD;
	req.dstAddrMode = ZB_ADDR_16BIT_DEV_OR_BROADCAST;
	req.radius = g_zbNIB.concentratorRadius;
#if defined(NWK_ROUTE_RECORD_TABLE_NUM) && (NWK_ROUTE_RECORD_TABLE_NUM == 0)
	req.noRouteCache = TRUE;
#else
	req.noRouteCache = FALSE;
#endif
	memcpy(buf->buf, &req, sizeof req);
	if (!nwkPost(buf, NWK_NLME_ROUTE_DISCOVERY_REQ)) {
		zb_buf_free(buf);
	}
}
#endif

#if ZB_ROUTER_ROLE
/* NLME-START-ROUTER request for the router function (R C). */
static bool routerPost(void)
{
	nlme_startRouter_req_t req;

	memset(&req, 0, sizeof req);
	req.beaconOrder = MGR_ORDER_NON_BEACON;
	req.superframeOrder = MGR_ORDER_NON_BEACON;
	if (zbi_nwkRequest(NWK_NLME_START_ROUTER_REQ, &req, sizeof req) != ZDO_SUCCESS) {
		return FALSE;
	}
	inFlight |= INFL_ROUTER;
	return TRUE;
}

void zdo_nlmeFormationCnf(void *buf)
{
	zb_buf_t *b = buf;
	uint8_t status = cnfStatus(buf);

	inFlight &= ~INFL_FORM;
	if (proc != PROC_FORM) {
		zb_buf_free(b);
		return;
	}
#if ZB_COORDINATOR_ROLE
	if (status == ZDO_SUCCESS) {
		concentratorDiscover(b);
	} else {
		zb_buf_free(b);
	}
#else
	zb_buf_free(b);
#endif
	startDone(status);
}

void zdo_nlmeStartRouterCnf(void *buf)
{
	zb_buf_t *b = buf;
	uint8_t status = cnfStatus(buf);

	inFlight &= ~INFL_ROUTER;
	if (proc == PROC_ROUTER) {
#if ZB_COORDINATOR_ROLE
		if (status == ZDO_SUCCESS) {
			concentratorDiscover(b);
		} else {
			zb_buf_free(b);
		}
#else
		zb_buf_free(b);
#endif
		startDone(status);
		return;
	}
	zb_buf_free(b);
	if (proc == PROC_ASSOC_ROUTER) {
		if (status == ZDO_SUCCESS) {
			authOrDone();
		} else {
			startDone(status);
		}
	}
}
#endif /* ZB_ROUTER_ROLE */

zdo_status_t zdo_nwkFormationStart(uint32_t scanChannels, uint8_t scanDuration)
{
#if ZB_ROUTER_ROLE
	zb_buf_t *buf;
	nlme_nwkFormation_req_t req;
	uint32_t chans = scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	uint16_t addr = 0;
	bool distributed;

	if (busy() || chans == 0 || scanDuration > MGR_MAX_SCAN_DURATION) {
		return ZDO_INVALID_REQUEST;
	}
#if ZB_COORDINATOR_ROLE
	distributed = FALSE;
#else
	distributed = TRUE;
	addr = g_zbNIB.nwkAddr;
	if (addr == ZBI_ADDR_UNASSIGNED) {
		addr = (uint16_t)(1u + zb_random() % 0xfff6u); /* 1 .. 0xfff6 */
	} else if (addr == 0 || !ZBI_IS_UNICAST(addr)) {
		return ZDO_NOT_SUPPORTED;
	}
#endif
	buf = zb_buf_allocate();
	if (buf == NULL) {
		return ZDO_INSUFFICIENT_SPACE;
	}
	if (!isZeroExt(aps_ib.aps_use_ext_panid)) {
		memcpy(g_zbNIB.extPANId, aps_ib.aps_use_ext_panid, sizeof g_zbNIB.extPANId);
	}
	*(uint8_t *)&g_zbNIB.capabilityInfo = af_nodeMacCapabilityGet();
	zb_AdditionNeighborReset();

	memset(&req, 0, sizeof req);
	req.scanChannels = chans;
	req.distributedNwkAddr = addr;
	req.distributedNetwork = distributed;
	req.scanDuration = scanDuration;
	req.beaconOrder = MGR_ORDER_NON_BEACON;
	req.superframeOrder = MGR_ORDER_NON_BEACON;
	memcpy(buf->buf, &req, sizeof req);
	inFlight |= INFL_FORM;
	if (!nwkPost(buf, NWK_NLME_NWK_FORMATION_REQ)) {
		inFlight &= ~INFL_FORM;
		zb_buf_free(buf);
		return ZDO_INSUFFICIENT_SPACE;
	}
	procSet(PROC_FORM);
	procRejoined = FALSE;
	return ZDO_SUCCESS;
#else
	(void)scanChannels;
	(void)scanDuration;
	return ZDO_NOT_SUPPORTED;
#endif
}

zdo_status_t zdo_nwkRouterStart(void)
{
#if ZB_ROUTER_ROLE
	if (busy()) {
		return ZDO_INVALID_REQUEST;
	}
	if (!routerPost()) {
		return ZDO_INSUFFICIENT_SPACE;
	}
	procSet(PROC_ROUTER);
	procRejoined = FALSE;
	return ZDO_SUCCESS;
#else
	return ZDO_NOT_SUPPORTED;
#endif
}

/* ---- joins -------------------------------------------------------------- */

void zdo_nlmeJoinCnf(void *buf)
{
	zb_buf_t *b = buf;
	nlme_join_cnf_t cnf;

	memcpy(&cnf, b->buf, sizeof cnf);
	zb_buf_free(b);
	inFlight &= ~INFL_JOIN;

	if (proc != PROC_ASSOC && proc != PROC_REJOIN && proc != PROC_DIRECT &&
	    proc != PROC_BACKOFF) {
		return; /* stopped or aborted: nothing waits for it */
	}
	if (cnf.status == ZDO_SUCCESS) {
		if (proc == PROC_BACKOFF) {
			rbStop();
		}
		joinOk(proc == PROC_ASSOC, proc == PROC_DIRECT);
	} else if (proc == PROC_BACKOFF) {
		rb.lastStatus = cnf.status;
		if (rb.endPending) {
			startDone(cnf.status);
		}
	} else {
		startDone(proc == PROC_DIRECT ? ZDO_NETWORK_LOST : cnf.status);
	}
}

zdo_status_t zdo_nwkAssocJoinStart(void)
{
	bool wasJoined = g_zbNwkCtx.joined;

	if (busy()) {
		return ZDO_INVALID_REQUEST;
	}
	/* NWK refuses an association while joined: the device counts as not
	 * joined from here on. */
	g_zbNwkCtx.joined = 0;
	if (!joinPost(NLME_REJOIN_METHOD_ASSOCIATION, 0, 0, aps_ib.aps_use_ext_panid, FALSE)) {
		g_zbNwkCtx.joined = wasJoined;
		return ZDO_INSUFFICIENT_SPACE;
	}
	procSet(PROC_ASSOC);
	procRejoined = FALSE;
	return ZDO_SUCCESS;
}

zdo_status_t zdo_nwkRejoinStart(uint32_t scanChannels, uint8_t scanDuration)
{
	uint32_t chans = scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	bool wasJoined = g_zbNwkCtx.joined;
	const uint8_t *extPan;

	if (busy() || chans == 0 || scanDuration > MGR_MAX_SCAN_DURATION) {
		return ZDO_INVALID_REQUEST;
	}
	extPan = rejoinExtPan();
	if (extPan == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	g_zbNwkCtx.joined = 0;
	if (!joinPost(NLME_REJOIN_METHOD_REJOIN, chans, scanDuration, extPan,
		      !aps_ib.aps_use_insecure_join)) {
		g_zbNwkCtx.joined = wasJoined;
		return ZDO_INSUFFICIENT_SPACE;
	}
	procSet(PROC_REJOIN);
	procRejoined = TRUE;
	return ZDO_SUCCESS;
}

zdo_status_t zdo_nwkDirectJoinStart(uint32_t scanChannels, uint8_t scanDuration)
{
	uint32_t chans = scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	bool wasJoined = g_zbNwkCtx.joined;
	const uint8_t *extPan;

	if (busy() || chans == 0 || scanDuration > MGR_MAX_SCAN_DURATION) {
		return ZDO_INVALID_REQUEST;
	}
	extPan = rejoinExtPan();
	if (extPan == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	g_zbNwkCtx.joined = 0;
	if (!joinPost(NLME_REJOIN_METHOD_DIRECT, chans, scanDuration, extPan,
		      !aps_ib.aps_use_insecure_join)) {
		g_zbNwkCtx.joined = wasJoined;
		return ZDO_INSUFFICIENT_SPACE;
	}
	procSet(PROC_DIRECT);
	procRejoined = TRUE;
	return ZDO_SUCCESS;
}

/* ---- rejoin with back off (zdo.md 4.6) ---------------------------------- */

static int rbBackoffCb(void *data);
static int rbAttemptCb(void *data);
static int rbPhaseCb(void *data);
static void rbPhaseEnd(void);

/* Ends the procedure with the status of its last attempt, after the attempt
 * in flight if there is one. */
static void rbEnd(void)
{
	if (inFlight & INFL_JOIN) {
		rb.endPending = TRUE;
		return;
	}
	startDone(rb.lastStatus);
}

/* One attempt of the fast phase. A due attempt while the previous join is
 * still in flight is counted but not sent. */
static void rbAttempt(void)
{
	if (!(inFlight & (INFL_JOIN | INFL_DISC)) && !disc.active) {
		(void)joinPost(NLME_REJOIN_METHOD_REJOIN, rb.mask, rb.dur, rejoinExtPan(),
			       !aps_ib.aps_use_insecure_join);
	}
	rb.fastLeft--;
	if (rb.fastLeft > 0) {
		rbArm(rbAttemptCb, (uint32_t)rb.period * 1000u);
		return;
	}
	if (rb.period == 0) {
		/* One attempt only: the backoff wait starts at once. */
		rbPhaseEnd();
		return;
	}
	rbArm(rbPhaseCb, (uint32_t)rb.period * 1000u);
}

/* End of a fast phase: the backoff wait or the end of the procedure. */
static void rbPhaseEnd(void)
{
	uint32_t base = zdo_af_get_rejoin_backoff_time();
	uint32_t wait;
	uint32_t iteration = zdo_af_get_rejoin_backoff_iteration();

	if (base == 0) {
		rbEnd();
		return;
	}
	wait = rb.n * base;
	if (wait > zdo_af_get_max_rejoin_backoff_time()) {
		wait = zdo_af_get_max_rejoin_backoff_time();
	}
	rb.k++;
	if (iteration != 0 && rb.k >= iteration) {
		rb.k = 0;
		rb.n = 1;
	} else if (rb.n < 0xffffu) {
		rb.n++;
	}
	rb.waiting = TRUE;
	rbArm(rbBackoffCb, wait * 1000u);
}

static void rbFastStart(void)
{
	uint8_t times = zdo_af_get_rejoin_times();

	rb.fastLeft = (times == 0) ? 1 : times;
	rb.period = zdo_af_get_rejoin_duration();
	if (rb.period == 0) {
		rb.fastLeft = 1;
	}
	rb.waiting = FALSE;
	rbAttempt();
}

static int rbAttemptCb(void *data)
{
	(void)data;
	zbi_timerStop(&rbTmr);
	rbAttempt();
	return -1;
}

static int rbPhaseCb(void *data)
{
	(void)data;
	zbi_timerStop(&rbTmr);
	rbPhaseEnd();
	return -1;
}

static int rbBackoffCb(void *data)
{
	(void)data;
	zbi_timerStop(&rbTmr);
	rbFastStart();
	return -1;
}

zdo_status_t zdo_nwkRejoinWithBackOff(uint32_t scanChannels, uint8_t scanDuration)
{
	uint32_t chans = scanChannels & ZB_TRANSCEIVER_ALL_CHANNELS_MASK;
	uint32_t jitter;

	if (proc == PROC_BACKOFF || busy() || chans == 0 || scanDuration > MGR_MAX_SCAN_DURATION) {
		return ZDO_INVALID_REQUEST;
	}
	if (rejoinExtPan() == NULL || zdo_af_get_rejoin_times() == 0) {
		return ZDO_INVALID_REQUEST;
	}
	rb.mask = chans;
	rb.dur = scanDuration;
	rb.n = 1;
	rb.k = 0;
	rb.lastStatus = ZDO_NETWORK_LOST;
	rbStop();

	g_zbNwkCtx.joined = 0;
	proc = PROC_BACKOFF;
	procRejoined = TRUE;

	jitter = zb_random() % MGR_JITTER_MS;
	if (jitter == 0) {
		rbFastStart();
	} else {
		rbArm(rbBackoffCb, jitter);
	}
	return ZDO_SUCCESS;
}

/* Cancels the procedure and its timers; no report. */
void zdo_nwkRejoinWithBackOffStop(void)
{
	if (proc != PROC_BACKOFF) {
		return;
	}
	rbStop();
	proc = PROC_NONE;
	procRejoined = FALSE;
}

/* ---- direct join accept (R C) ------------------------------------------- */

zdo_status_t zdo_nwkDirectJoinAccept(nlme_directJoin_req_t *pReq)
{
#if ZB_ROUTER_ROLE
	if (pReq == NULL) {
		return ZDO_INVALID_REQUEST;
	}
	return zbi_nwkRequest(NWK_NLME_DIRECT_JOIN_REQ, pReq, sizeof *pReq);
#else
	(void)pReq;
	return ZDO_NOT_SUPPORTED;
#endif
}

/* ---- security and reset ------------------------------------------------- */

/* The network key was accepted (zdo.md 4.8). */
void zdo_ssAuthDone(void)
{
	aps_ib.aps_authenticated = 1;
	if (proc == PROC_KEYWAIT) {
		startDone(ZDO_SUCCESS);
	}
}

/* The network key was rotated and not adopted (ss.md 8.1): Trust Center
 * rejoin, which is a rejoin without network security after which the key is
 * waited for again (R22 4.6.3.3). */
void zdo_ssRejoinNeeded(void)
{
	bool insecure = aps_ib.aps_use_insecure_join;
	bool authenticated = aps_ib.aps_authenticated;

	aps_ib.aps_use_insecure_join = TRUE;
	aps_ib.aps_authenticated = 0;
	if (zdo_nwkRejoinStart(ZB_TRANSCEIVER_ALL_CHANNELS_MASK,
			       zdo_cfg_attributes.config_nwk_scan_duration) == ZDO_SUCCESS) {
		tcRejoin = TRUE;
	} else {
		aps_ib.aps_authenticated = authenticated;
	}
	/* The request carries the choice: NWK does not read the setting. */
	aps_ib.aps_use_insecure_join = insecure;
}

/* Cancels every procedure and timer (leave, reset, start-up). No report
 * is made for a cancelled procedure. Requests already in flight are
 * still confirmed to this module and released there. */
void zdo_mgrAbort(void)
{
	tmStop();
	disc.active = FALSE;
	disc.cb = NULL;
	proc = PROC_NONE;
	procRejoined = FALSE;
	rbStop();
	tcRejoin = FALSE;
}

void zdo_nlmeResetCnf(void *buf)
{
	zb_buf_t *b = buf;

	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdpResetCnfCb != NULL) {
		zdoAppIndCbLst->zdpResetCnfCb((nlme_reset_cnf_t *)b->buf);
	}
	zb_buf_free(b);
}

#if ZB_ROUTER_ROLE
/* A child joined or rejoined: record its address pair, then tell security
 * (zdo.md 4.9). A full address map drops the indication. */
void zdo_nlmeJoinInd(void *buf)
{
	zb_buf_t *b = buf;
	nlme_join_ind_t ind;
	ss_joinInfo_t info;
	uint16_t ref = 0;

	memcpy(&ind, b->buf, sizeof ind);
	zb_buf_free(b);
	if (zb_NwkAddrMapAdd(ind.nwkAddr, ind.extAddr, &ref) != NWK_STATUS_SUCCESS) {
		return;
	}
	memcpy(info.extAddr, ind.extAddr, sizeof info.extAddr);
	info.shortAddr = ind.nwkAddr;
	info.capability = *(uint8_t *)&ind.capabilityInfo;
	info.method = ind.rejoinNwk;
	info.secureRejoin = ind.secureRejoin;
	ss_deviceJoined(&info);
}
#endif /* ZB_ROUTER_ROLE */

/* ---- one-second tick ---------------------------------------------------- */

/* A wait whose timer the pool refused is started again (again in a second if
 * it is refused once more). */
void zdo_secondTick(void)
{
	if (proc == PROC_KEYWAIT && mgrTmr == NULL) {
		tmStart(keyCb, TRANSPORT_NETWORK_KEY_WAIT_TIME);
	}
	if (disc.active && mgrTmr == NULL && !(inFlight & INFL_DISC)) {
		(void)discTimerCb(NULL);
	}
	if (rbOwed != NULL) {
		rbArm(rbOwed, MGR_TICK_MS);
	}
	zdo_leaveSecondTick();
#if ZB_COORDINATOR_ROLE
	zdp_edbSecondTick();
#endif
}

/* ---- queries ------------------------------------------------------------ */

bool zdo_ifZdoNwkManagerIdle(void)
{
	return !busy();
}

bool zdo_authWaitActive(void)
{
	return proc == PROC_KEYWAIT;
}

bool zdo_rejoinBackoffActive(void)
{
	return rbTmr != NULL || rbOwed != NULL;
}

bool zdo_discoveryActive(void)
{
	return disc.active;
}
