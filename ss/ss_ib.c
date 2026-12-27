/* SPDX-License-Identifier: Apache-2.0 */
/* The security information base, its keys and counters (ss.md 1, 2, 3, 4):
 * ss_ib, the keys under negotiation, the mode, the network keys, the link key
 * pairs with their incoming counters in RAM, and the outgoing frame counter.
 * Frame protection that uses them is in ss_frame.c.
 *
 * The open SDK defines tcLinkKeyCentralDefault, linkKeyDistributedCertification
 * and touchLinkKeyCertification: they are used here as extern only. The master
 * keys are supplied by the build (ss.md 1.1); without a value the key is zero
 * and the build prints a note. No key constant is written in this file. */

#include "ss_int.h"
#include "ev.h"
#include "ev_timer.h"
#include "security_service.h"
#include "drv_nv.h"
#include "zbi_nv.h"
#include "nwk_addr_map.h"
#include "nwk_ctx.h"
#include "aps_api.h"
#include "zb_af.h"
#include "zdo_api.h"

#define SS_TIMEOUT_PERIOD_MS      5000
#define SS_FRAMECOUNT_MAX         0xFFFFFFFFul
#define SS_FRAMECOUNT_SAVE_MARGIN 64 /* save this far before the 1024 bound */

#ifndef SS_UPDATE_FRAMECOUNT_THRES
#define SS_UPDATE_FRAMECOUNT_THRES 1024
#endif

#define KP_IDX_NUM ((uint16_t)MODULE_IDX_NUM(NV_MODULE_KEYPAIR))

/* ---- helpers ----------------------------------------------------------- */

static bool ssAddrEq(const uint8_t *a, const uint8_t *b)
{
	return memcmp(a, b, EXT_ADDR_LEN) == 0;
}

bool ss_shortByExt(const uint8_t *ext, uint16_t *shortAddr)
{
	uint16_t i, n = (uint16_t)zb_addressTableNumGet();

	for (i = 0; i < n; i++) {
		const zb_addr_map_entry_t *e = zb_NwkAddrMapEntryGet(i);

		if (e != NULL && e->used && ZB_IEEE_ADDR_CMP(e->extAddr, ext)) {
			*shortAddr = e->shortAddr;
			return TRUE;
		}
	}
	return FALSE;
}

bool ss_allEq(const uint8_t *p, uint8_t v, uint8_t n)
{
	while (n-- != 0) {
		if (*p++ != v) {
			return FALSE;
		}
	}
	return TRUE;
}

/* A TC address that is zero is unknown, all 0xFF means distributed. */
static bool ssTcKnown(void)
{
	return !ss_allEq(ss_ib.trust_center_address, 0, EXT_ADDR_LEN) &&
	       !ss_allEq(ss_ib.trust_center_address, 0xFF, EXT_ADDR_LEN);
}

/* Largest number of pairs: the address map bounds them (ss.md 4.2). */
static uint16_t ssPairBound(void)
{
	return (ZB_NWK_ADDR_MAP_SIZE < ZB_NWK_ADDR_MAP_NUM) ? ZB_NWK_ADDR_MAP_SIZE
								  : ZB_NWK_ADDR_MAP_NUM;
}

/* ---- master keys (ss.md 1.1) ------------------------------------------- */

#ifdef SS_LINKKEY_DISTRIBUTED_MASTER
const uint8_t linkKeyDistributedMaster[CCM_KEY_SIZE] = SS_LINKKEY_DISTRIBUTED_MASTER;
#else
#pragma message                                                                                    \
	"ss: linkKeyDistributedMaster not supplied by the build; distributed joining is unavailable"
const uint8_t linkKeyDistributedMaster[CCM_KEY_SIZE] = {0};
#endif

#ifdef SS_TOUCHLINK_KEY_MASTER
const uint8_t touchLinkKeyMaster[CCM_KEY_SIZE] = SS_TOUCHLINK_KEY_MASTER;
#else
#pragma message "ss: touchLinkKeyMaster not supplied by the build; touchlink is unavailable"
const uint8_t touchLinkKeyMaster[CCM_KEY_SIZE] = {0};
#endif

/* ---- static data ------------------------------------------------------- */

#if ZB_COORDINATOR_ROLE
ss_tc_keyPair_t g_ssTcKeyPair[SS_TC_KEY_PAIR_CACHE_NUM];
#else
ss_dev_keyPair_t g_ssDevKeyPair;
#endif

ss_info_base_t ss_ib = {
	.keyPairSetNew =
#if ZB_COORDINATOR_ROLE
		(uint8_t *)g_ssTcKeyPair,
#else
		(uint8_t *)&g_ssDevKeyPair,
#endif
	.tcLinkKey = (uint8_t *)tcLinkKeyCentralDefault,
	.distributeLinkKey = (uint8_t *)linkKeyDistributedMaster,
	.touchLinkKey = (uint8_t *)touchLinkKeyMaster,
};

/* Set by ss_pubLinkKeySelect (ss.md 3.3). */
static ss_pubLinkKeyOpt_e ssPubLinkKs = LINKKEY_MASTER_KEY_EN;

#if ZB_COORDINATOR_ROLE
/* A frame counter, the own or a received one, passed 0x80000000: the
 * application is told once per start (ss.md 6.2). Cleared by ss_zdoInit. */
static bool ssTcCntNotified;
#endif

#if ZB_COORDINATOR_ROLE
/* The incoming counters of unique pairs are kept with the address records
 * (ss.md 4.2, nwk_addr_map.c). A counter is remembered for a device without a
 * record only by ss_pairCounterSet, for a frame it sent. */
#define pairCtrAdd(addr, counter) (void)nwk_pairCtrSet((addr), (counter), FALSE)
#define pairCtrForget(addr)       nwk_pairCtrForget(addr)
#define pairCtrReset()            nwk_pairCtrReset()
#else
/* A router and an end device keep no counters in RAM: the freshness check uses
 * the value of the NV record (ss.md 4.2). */
#define pairCtrForget(addr) ((void)0)
#define pairCtrReset()      ((void)0)
#endif

/* ---- key pair records in NV (ss.md 4.2) -------------------------------- */

/* Octet 26 of a stored pair is not looked at: existing builds write 0 there for
 * a pair added before the device joins (ss.md 2.3). Removal invalidates the NV
 * item.
 *
 * Steps to the next valid record from position (*sect, *idx). On TRUE the
 * record is in rec and the position is just after it: the record's index is
 * *idx - 1 in sector *sect. */
static bool kpNext(uint8_t *sect, uint16_t *idx, ss_dev_pair_set_t *rec)
{
	uint8_t first, end;

	zbi_nvSectors(NV_MODULE_KEYPAIR, NV_ITEM_SS_KEY_PAIR, sizeof *rec, &first, &end);
	if (*sect < first) {
		*sect = first;
		*idx = 0;
	}
	for (; *sect < end; (*sect)++, *idx = 0) {
		for (; *idx < KP_IDX_NUM; (*idx)++) {
			if (nv_flashReadByIndex(NV_MODULE_KEYPAIR, NV_ITEM_SS_KEY_PAIR, *sect, *idx,
						sizeof *rec, (uint8_t *)rec) == NV_SUCC) {
				(*idx)++;
				return TRUE;
			}
		}
	}
	return FALSE;
}

#if ZB_COORDINATOR_ROLE
/* Position of the first valid record of addr with the given type. */
static bool kpPosOf(const uint8_t *addr, uint8_t wantType, uint8_t *sect, uint16_t *idx, ss_dev_pair_set_t *rec)
{
	uint8_t s = 0;
	uint16_t i = 0;

	while (kpNext(&s, &i, rec)) {
		if (ssAddrEq(rec->device_address, addr) && rec->apsLinkKeyType == wantType) {
			*sect = s;
			*idx = (uint16_t)(i - 1);
			return TRUE;
		}
	}
	return FALSE;
}
#endif

static void ssNvPairsClear(void)
{
	uint8_t s = 0;
	uint16_t i = 0;
	ss_dev_pair_set_t rec;

	while (kpNext(&s, &i, &rec)) {
		nv_itemDeleteByIndex(NV_MODULE_KEYPAIR, NV_ITEM_SS_KEY_PAIR, s, (uint16_t)(i - 1));
	}
}

/* ---- initialisation and mode (ss.md 3) --------------------------------- */

void ss_zdoInit(bool enSecurity)
{
	uint32_t frameCnt = 0;
	bool restored = FALSE;

	/* Negotiated keys and their timers do not outlive a run. */
#if ZB_COORDINATOR_ROLE
	memset(g_ssTcKeyPair, 0, sizeof g_ssTcKeyPair);
#else
	ss_pendingKeyDrop();
#endif
	pairCtrReset();
#if ZB_COORDINATOR_ROLE
	ssTcCntNotified = FALSE;
#endif

	/* On a network means a warm start: `joined` is set later, by the
	 * start-up that follows (nwk.md 4, bdb.md). */
	if (!is_device_factory_new() && zdo_ssInfoInit() == NV_SUCC) {
		restored = TRUE;
	}

	ss_ib.ssTimeoutPeriod = SS_TIMEOUT_PERIOD_MS;
	if (nv_nwkFrameCountFromFlash(&frameCnt) != NV_SUCC) {
		frameCnt = 0;
	}
	ss_ib.outgoingFrameCounter = frameCnt;
	ss_ib.prevOutgoingFrameCounter = frameCnt;

	if (restored) {
		uint16_t ref;

		ss_devKeyPairInfoGet();
		if (ssTcKnown()) {
			zb_NwkAddrMapAdd(0x0000, ss_ib.trust_center_address, &ref);
		}
		aps_ib.aps_authenticated = 1;
	} else if (enSecurity) {
		ssNvPairsClear();
		ss_ib.devKeyPairNum = 0;
		ss_ib.securityLevel = 5;
		ss_ib.secureAllFresh = 1;
		ss_ib.preConfiguredKeyType = SS_PRECONFIGURED_NOKEY;
	} else {
		ss_ib.securityLevel = 0;
	}

#if ZB_COORDINATOR_ROLE
	ss_ib.tcPolicy.allowJoins = TRUE;
	ss_ib.tcPolicy.allowRejoins = (af_nodeDescStackRevisionGet() <= 20);
#endif
}

void ss_networkForget(void)
{
	memset(ss_ib.nwkSecurMaterialSet, 0, sizeof ss_ib.nwkSecurMaterialSet);
	ss_ib.activeSecureMaterialIndex = 0;
	ss_ib.activeKeySeqNum = 0;
	ss_ib.preConfiguredKeyType = SS_PRECONFIGURED_NOKEY;
	memset(ss_ib.trust_center_address, 0, EXT_ADDR_LEN);
#if ZB_COORDINATOR_ROLE
	memset(g_ssTcKeyPair, 0, sizeof g_ssTcKeyPair);
#else
	ss_pendingKeyDrop();
#endif
	/* The records may have been erased or kept. While some exist, their
	 * counters in RAM stay, so that no old frame is accepted again. */
	if (ss_devKeyPairInfoGet() == 0) {
		pairCtrReset();
	}
}

void ss_securityModeSet(ss_securityMode_e m)
{
	if (aps_ib.aps_authenticated && ssTcKnown()) {
		/* Caller error (ss.md 3.2): reported, and the mode is kept. */
		ZB_EXCEPTION_POST(SYS_EXCEPTTION_ZB_SS_KEY_INDEX);
		return;
	}
	bool distributed = (m == SS_SEMODE_DISTRIBUTED);

	memset(ss_ib.trust_center_address, distributed ? 0xFF : 0, EXT_ADDR_LEN);
	ss_ib.tcPolicy.updateTCLKrequired = !distributed;
}

bool ss_securityModeIsDistributed(void)
{
	return ss_allEq(ss_ib.trust_center_address, 0xFF, EXT_ADDR_LEN);
}

void ss_pubLinkKeySelect(ss_pubLinkKeyOpt_e ks)
{
	ssPubLinkKs = ks;
}

/* The public keys a joining device may try, LINKKEY_* bits (ss.md 3.3). */
uint8_t ss_pubLinkKeyMask(void)
{
	return (uint8_t)ssPubLinkKs;
}

/* ---- network keys (ss.md 4.1) ----------------------------------------- */

void ss_nwkKeyStore(uint8_t *nwkKey)
{
	ss_material_set_t *m = &ss_ib.nwkSecurMaterialSet[0];

	memcpy(m->key, nwkKey, CCM_KEY_SIZE);
	m->keySeqNum = 0;
	m->keyType = SS_STANDARD_NETWORK_KEY;
	memset(&ss_ib.nwkSecurMaterialSet[1], 0, sizeof(ss_material_set_t));
	ss_ib.activeSecureMaterialIndex = 0;
	ss_ib.activeKeySeqNum = 0;
}

void ss_nwkKeyPut(const uint8_t *key, uint8_t seq)
{
	uint8_t idx = ss_ib.activeSecureMaterialIndex;
	ss_material_set_t *m = &ss_ib.nwkSecurMaterialSet[idx];

	/* The active slot when it is free or has this number, else the other one. */
	if (m->keySeqNum != seq && !ss_allEq(m->key, 0, CCM_KEY_SIZE)) {
		idx ^= 1;
		m = &ss_ib.nwkSecurMaterialSet[idx];
	}
	memcpy(m->key, key, CCM_KEY_SIZE);
	m->keySeqNum = seq;
	m->keyType = SS_STANDARD_NETWORK_KEY;
	if (idx == ss_ib.activeSecureMaterialIndex) {
		ss_ib.activeKeySeqNum = seq;
	}
}

void ss_nwkKeyActivate(uint8_t seq)
{
	uint8_t alt = ss_ib.activeSecureMaterialIndex ^ 1;

	if (ss_ib.activeKeySeqNum != seq && ss_ib.nwkSecurMaterialSet[alt].keySeqNum == seq) {
		ss_nwkKeySwitch();
	}
}

void ss_nwkKeyGenerate(uint8_t *nwkKey)
{
	uint8_t i;

	for (i = 0; i < CCM_KEY_SIZE; i += 2) {
		zbi_put16(nwkKey + i, zb_random());
	}
	ss_nwkKeyStore(nwkKey);
}

bool ss_keyPreconfigured(void)
{
	return !ss_allEq(ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex].key, 0,
			 CCM_KEY_SIZE);
}

/* Switches to the alternate network key (ss.md 8.9, 6.2). The neighbours'
 * expected counters are tied to the key sequence number they were set under
 * (ss_nwkUnsecure), so they read as 0 after the switch without a walk. */
void ss_nwkKeySwitch(void)
{
	uint8_t alt = ss_ib.activeSecureMaterialIndex ^ 1;

	if (ss_allEq(ss_ib.nwkSecurMaterialSet[alt].key, 0, CCM_KEY_SIZE)) {
		return;
	}
	ss_ib.activeSecureMaterialIndex = alt;
	ss_ib.activeKeySeqNum = ss_ib.nwkSecurMaterialSet[alt].keySeqNum;
	if (nv_nwkFrameCountSaveToFlash(ss_ib.outgoingFrameCounter) == NV_SUCC) {
		ss_ib.prevOutgoingFrameCounter = ss_ib.outgoingFrameCounter;
	}
	zdo_ssInfoSaveToFlash();
}

/* ---- link key pairs (ss.md 4.2) --------------------------------------- */

/* Preference of ss.md 4.2: verified unique, unverified unique, then any
 * global key. Rank 0 is best; -1 is no match. */
static int kpRank(const ss_dev_pair_set_t *r, const uint8_t *addr)
{
	if (r->apsLinkKeyType == SS_UNIQUE_LINK_KEY) {
		if (!ssAddrEq(r->device_address, addr)) {
			return -1;
		}
		if (r->keyAttr == SS_VERIFIED_KEY) {
			return 0;
		}
		if (r->keyAttr == SS_UNVERIFIED_KEY) {
			return 1;
		}
		return -1;
	}
	return 2;
}

uint8_t ss_devKeyPairFind(addrExt_t extAddr, ss_dev_pair_set_t *keyPair)
{
	ss_dev_pair_set_t rec;
	uint8_t s = 0;
	uint16_t i = 0;
	int bestRank = -1;
	addrExt_t addr;

	/* extAddr may point into *keyPair. */
	memcpy(addr, extAddr, EXT_ADDR_LEN);

	while (kpNext(&s, &i, &rec)) {
		int r = kpRank(&rec, addr);

		if (r >= 0 && (bestRank < 0 || r < bestRank)) {
			bestRank = r;
			*keyPair = rec;
			if (r == 0) {
				break;
			}
		}
	}
	if (bestRank < 0) {
		return NV_ITEM_NOT_FOUND;
	}
#if ZB_COORDINATOR_ROLE
	if (keyPair->apsLinkKeyType == SS_UNIQUE_LINK_KEY) {
		keyPair->incomingFrameCounter = ss_pairCounterGet(addr);
	}
#endif
	return NV_SUCC;
}

uint8_t ss_devKeyPairDelete(addrExt_t extAddr)
{
	ss_dev_pair_set_t rec;
	uint8_t s = 0;
	uint16_t i = 0;

	while (kpNext(&s, &i, &rec)) {
		if (ssAddrEq(rec.device_address, extAddr)) {
			uint8_t sts = nv_itemDeleteByIndex(NV_MODULE_KEYPAIR, NV_ITEM_SS_KEY_PAIR, s,
						      (uint16_t)(i - 1));

			if (sts == NV_SUCC) {
				if (ss_ib.devKeyPairNum > 0) {
					ss_ib.devKeyPairNum--;
				}
				pairCtrForget(extAddr);
			}
			return sts;
		}
	}
	return NV_ITEM_NOT_FOUND;
}

static bool kpStore(const ss_dev_pair_set_t *keyPair)
{
	ss_dev_pair_set_t rec = *keyPair;
#if ZB_COORDINATOR_ROLE
	bool counted = rec.apsLinkKeyType == SS_UNIQUE_LINK_KEY;
	bool had;
	uint32_t old = 0;
#endif

	rec.used = 1;
	/* Beyond the bound the pair is not saved, so that every stored pair has
	 * a counter that can be tracked (ss.md 4.2). */
	if (ss_ib.devKeyPairNum >= ssPairBound()) {
		return FALSE;
	}
#if ZB_COORDINATOR_ROLE
	/* The place of the counter first: the address map also holds devices
	 * without a pair and may be full before the bound is reached. */
	had = counted && nwk_pairCtrGet(rec.device_address, &old);
	if (counted && !nwk_pairCtrSet(rec.device_address, rec.incomingFrameCounter, TRUE)) {
		return FALSE;
	}
#endif
	if (nv_flashWriteNew(0, NV_MODULE_KEYPAIR, NV_ITEM_SS_KEY_PAIR, sizeof rec, (uint8_t *)&rec) !=
	    NV_SUCC) {
#if ZB_COORDINATOR_ROLE
		if (had) {
			(void)nwk_pairCtrSet(rec.device_address, old, FALSE);
		} else if (counted) {
			nwk_pairCtrForget(rec.device_address);
		}
#endif
		return FALSE;
	}
	ss_ib.devKeyPairNum++;
	return TRUE;
}

void ss_devKeyPairSave(ss_dev_pair_set_t *keyPair)
{
	(void)kpStore(keyPair);
}

#if ZB_COORDINATOR_ROLE
bool ss_devKeyPairStore(const ss_dev_pair_set_t *keyPair)
{
	return kpStore(keyPair);
}
#endif

uint16_t ss_devKeyPairInfoGet(void)
{
	ss_dev_pair_set_t rec;
	uint8_t s = 0;
	uint16_t i = 0;
	uint16_t n = 0;

	while (kpNext(&s, &i, &rec)) {
		n++;
	}
	ss_ib.devKeyPairNum = n;
	return n;
}

uint16_t ss_nodeMacAddrFromdevKeyPair(uint16_t start_idx, uint8_t num, uint8_t *validNum, addrExt_t *nodeMacAddrList)
{
	ss_dev_pair_set_t rec;
	uint8_t s = 0;
	uint16_t i = 0;
	uint16_t total = 0;

	*validNum = 0;
	while (kpNext(&s, &i, &rec)) {
		if (total >= start_idx && *validNum < num) {
			memcpy(nodeMacAddrList[*validNum], rec.device_address, EXT_ADDR_LEN);
			(*validNum)++;
		}
		total++;
	}
	return total;
}

/* Incoming counter of the unique pair of addr: RAM value, or the value of the
 * stored record when the pair is not yet tracked. */
#if ZB_COORDINATOR_ROLE
uint32_t ss_pairCounterGet(const uint8_t *addr)
{
	ss_dev_pair_set_t rec;
	uint8_t s;
	uint16_t i;
	uint32_t counter;

	if (nwk_pairCtrGet(addr, &counter)) {
		return counter;
	}
	if (kpPosOf(addr, SS_UNIQUE_LINK_KEY, &s, &i, &rec)) {
		pairCtrAdd(addr, rec.incomingFrameCounter);
		return rec.incomingFrameCounter;
	}
	return 0;
}

bool ss_pairCounterSet(const uint8_t *addr, uint32_t value)
{
	return nwk_pairCtrSet(addr, value, TRUE);
}
#endif

/* Key for an outgoing frame to partner (ss.md 6.3). */
bool ss_linkKeyFor(const uint8_t *partner, uint8_t *key, bool *unique)
{
	ss_dev_pair_set_t pair;
	const uint8_t *src;
#if !ZB_COORDINATOR_ROLE
	ss_dev_pair_set_t *pend;
#endif

	if (ss_allEq(partner, 0, EXT_ADDR_LEN) || ss_allEq(partner, 0xFF, EXT_ADDR_LEN)) {
		return FALSE;
	}
	*unique = TRUE;
#if !ZB_COORDINATOR_ROLE
	pend = ss_pendingKey(partner);
	if (pend != NULL) {
		src = pend->linkKey;
	} else
#endif
		if (ss_devKeyPairFind((uint8_t *)partner, &pair) == NV_SUCC &&
		    ssAddrEq(pair.device_address, partner)) {
		src = pair.linkKey;
		*unique = (pair.apsLinkKeyType == SS_UNIQUE_LINK_KEY);
	} else {
		*unique = FALSE;
		if (ss_securityModeIsDistributed()) {
			src = ss_ib.distributeLinkKey;
		} else {
#if ZB_COORDINATOR_ROLE
			/* A unique TC link key means a device without a pair
			 * cannot be addressed. */
			if (ss_ib.tcLinkKeyType == SS_UNIQUE_LINK_KEY) {
				return FALSE;
			}
#endif
			src = ss_ib.tcLinkKey;
		}
	}
	memcpy(key, src, CCM_KEY_SIZE);
	return TRUE;
}

/* ---- keys under negotiation (ss.md 2.4) -------------------------------- */

ss_dev_pair_set_t *ss_pendingKey(const uint8_t *addr)
{
#if ZB_COORDINATOR_ROLE
	uint8_t i;

	for (i = 0; i < SS_TC_KEY_PAIR_CACHE_NUM; i++) {
		if (g_ssTcKeyPair[i].keyPair.used &&
		    ssAddrEq(g_ssTcKeyPair[i].keyPair.device_address, addr)) {
			return &g_ssTcKeyPair[i].keyPair;
		}
	}
	return NULL;
#else
	if (g_ssDevKeyPair.keyPair.used && ssAddrEq(g_ssDevKeyPair.keyPair.device_address, addr)) {
		return &g_ssDevKeyPair.keyPair;
	}
	return NULL;
#endif
}

#if !ZB_COORDINATOR_ROLE
ev_timer_event_t *ss_devKeyTimer; /* wait for Confirm-Key (ss.md 8.1) */

void ss_pendingKeyDrop(void)
{
	zbi_timerStop(&ss_devKeyTimer);
	memset(&g_ssDevKeyPair, 0, sizeof g_ssDevKeyPair);
}
#endif

/* ---- outgoing frame counter (ss.md 4.3) -------------------------------- */

#if ZB_COORDINATOR_ROLE
/* A key change does not lower a counter that is already there, the own or a
 * device's: asking again would renew the key without end. */
void ss_tcFrameCntReached(void)
{
	if (ssTcCntNotified) {
		return;
	}
	ssTcCntNotified = TRUE;
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->ssTcFrameCntReachedCb != NULL) {
		zdoAppIndCbLst->ssTcFrameCntReachedCb();
	}
}
#endif

bool ss_frameCounterTake(uint32_t *counter)
{
	if (ss_ib.outgoingFrameCounter == SS_FRAMECOUNT_MAX) {
		return FALSE;
	}
	*counter = ss_ib.outgoingFrameCounter++;
#if ZB_COORDINATOR_ROLE
	if (*counter > 0x80000000ul) {
		ss_tcFrameCntReached();
	}
#endif
	return TRUE;
}

uint32_t ss_outgoingFrameCntGet(void)
{
	return ss_ib.outgoingFrameCounter;
}

/* Saves the counter once it has advanced far enough (ss.md 4.3). The BDB
 * idle state is not visible here, so the save is taken as soon as the
 * advance reaches the bound minus a margin: that is the earlier of the two
 * rules, and it keeps the counter on air below the stored value plus 1024. */
void zdo_ssInfoUpdate(void)
{
	uint32_t cnt = ss_ib.outgoingFrameCounter;
	uint32_t advanced;

	if (!g_zbNwkCtx.joined) {
		return;
	}
	advanced = cnt - ss_ib.prevOutgoingFrameCounter;
	if (advanced == 0 || advanced < SS_UPDATE_FRAMECOUNT_THRES - SS_FRAMECOUNT_SAVE_MARGIN) {
		return;
	}
	if (nv_nwkFrameCountSaveToFlash(cnt) == NV_SUCC) {
		ss_ib.prevOutgoingFrameCounter = cnt;
	}
}
