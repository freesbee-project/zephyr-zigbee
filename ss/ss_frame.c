/* SPDX-License-Identifier: Apache-2.0 */
/* NWK and APS frame security (ss.md 6): the auxiliary header, the nonce, CCM*
 * in place, and the freshness rules of a neighbour (NWK) and of a unique pair
 * (APS). The keys and the counters are in ss_ib.c.
 *
 * In a transmitted auxiliary header the security level is 0; before any
 * cryptographic use it is 5 on both sides, and the header is authenticated
 * with that value (ss.md 6.1). */

#include "ss_int.h"
#include "security_service.h"
#include "aps_api.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"
#include "zdo_api.h"

#define SS_LEVEL               5
#define SS_SC_KEYID_SHIFT      3
#define SS_SC_KEYID_MASK       0x03
#define SS_SC_EXT              0x20
#define SS_NONCE_LEN           13
#define SS_APS_AUX_MIN         5
#define SS_FRAMECOUNT_MAX      0xFFFFFFFFul
#define SS_FRAMECOUNT_TC_LIMIT 0x80000000ul

/* Results of one candidate key in apsTry. */
#define APS_TRY_OK      0
#define APS_TRY_MIC     1
#define APS_TRY_COUNTER 2
#define APS_TRY_NOKEY   3

/* ---- helpers ----------------------------------------------------------- */

#if !ZB_COORDINATOR_ROLE
static bool fAddrEq(const uint8_t *a, const uint8_t *b)
{
	return memcmp(a, b, EXT_ADDR_LEN) == 0;
}
#endif

/* Nonce (ss.md 6.1): source IEEE address, frame counter, security control. */
static void nonceBuild(uint8_t *n, const uint8_t *ieee, uint32_t counter, uint8_t sc)
{
	memcpy(n, ieee, EXT_ADDR_LEN);
	zbi_put32(n + EXT_ADDR_LEN, counter);
	n[EXT_ADDR_LEN + 4] = sc;
}

/* Key of an APS frame from the link key (ss.md 5.3). */
static void apsDerive(uint8_t keyId, const uint8_t *base, uint8_t *key)
{
	if (keyId == SS_KEYID_KEY_TRANSPORT) {
		ss_keyedHash(base, SS_HASH_INPUT_TRANSPORT, key);
	} else if (keyId == SS_KEYID_KEY_LOAD) {
		ss_keyedHash(base, SS_HASH_INPUT_LOAD, key);
	} else {
		memcpy(key, base, CCM_KEY_SIZE);
	}
}

/* Newer key: the sequence number exceeds the active one by 1..127 modulo 256
 * (ss.md 6.2). */
static bool nwkKeyNewer(uint8_t seq, uint8_t active)
{
	uint8_t d = (uint8_t)(seq - active);

	return d >= 1 && d <= 127;
}

#if ZB_COORDINATOR_ROLE
/* A counter above 0x80000000 asks the application to renew the key. */
static void tcCounterCheck(uint32_t counter)
{
	if (counter > SS_FRAMECOUNT_TC_LIMIT) {
		ss_tcFrameCntReached();
	}
}
#endif

/* ---- NWK (ss.md 6.2) ---------------------------------------------------- */

/* Finds the network key with sequence number seq; the active key first. An
 * empty slot never matches. */
static bool nwkSlotFor(uint8_t seq, uint8_t *slot)
{
	uint8_t i;
	uint8_t first = ss_ib.activeSecureMaterialIndex;

	for (i = 0; i < SECUR_N_SECUR_MATERIAL; i++) {
		uint8_t idx = (uint8_t)(first ^ i);
		const ss_material_set_t *m = &ss_ib.nwkSecurMaterialSet[idx];

		if (!ss_allEq(m->key, 0, CCM_KEY_SIZE) && m->keySeqNum == seq) {
			*slot = idx;
			return TRUE;
		}
	}
	return FALSE;
}

/* The frame counter expected from a neighbour under a network key that its
 * neighbour entry no longer counts for: a key has its own counter per sender
 * (R22 4.3.1.2), and frames under the previous key are still accepted. One
 * place per neighbour table entry. It names the device and the key by some of
 * their octets, so a place never passes to another device that takes the entry,
 * and nothing has to be cleared when the keys change. */
#define PREV_ADDR_TAG 4 /* the low octets of an address differ per device */
#define PREV_KEY_TAG  2

static struct {
	uint32_t expected; /* 0: nothing kept */
	uint8_t ext[PREV_ADDR_TAG];
	uint8_t key[PREV_KEY_TAG];
} prevCnt[ZB_NEIGHBOR_TABLE_NUM];

static uint32_t prevGet(const zb_normal_neighbor_entry_t *e, const uint8_t *ext, const uint8_t *key)
{
	uint8_t i = (uint8_t)(e - g_zb_neighborTbl.neighborTbl);

	if (memcmp(prevCnt[i].ext, ext, PREV_ADDR_TAG) != 0 ||
	    memcmp(prevCnt[i].key, key, PREV_KEY_TAG) != 0) {
		return 0;
	}
	return prevCnt[i].expected;
}

static void prevSet(const zb_normal_neighbor_entry_t *e, const uint8_t *ext, const uint8_t *key,
		    uint32_t expected)
{
	uint8_t i = (uint8_t)(e - g_zb_neighborTbl.neighborTbl);

	memcpy(prevCnt[i].ext, ext, PREV_ADDR_TAG);
	memcpy(prevCnt[i].key, key, PREV_KEY_TAG);
	prevCnt[i].expected = expected;
}

/* CCM* over [aad][payload][MIC] in place. The nonce carries the own address,
 * and aux, the auxiliary header at the end of aad, is authenticated with
 * level 5 and sent with level 0. */
static bool ccmSeal(uint8_t *key, uint8_t *aux, uint32_t counter, uint8_t *aad, uint8_t aadLen, uint8_t *payload, uint8_t payloadLen)
{
	uint8_t nonce[SS_NONCE_LEN];
	uint8_t *mic = payload + payloadLen;
	uint8_t sc = aux[0];
	uint8_t sts;

	nonceBuild(nonce, g_zbNIB.ieeeAddr, counter, (uint8_t)(sc | SS_LEVEL));
	aux[0] = (uint8_t)(sc | SS_LEVEL);
	sts = aes_ccmAuthTran(SS_MIC_LEN, key, nonce, payload, payloadLen, aad, aadLen, mic);
	if (sts == 0) {
		sts = aes_ccmEncTran(SS_MIC_LEN, key, nonce, payload, payloadLen, aad, aadLen, mic);
	}
	aux[0] = sc;
	return sts == 0;
}

/* Decrypts in place and checks the tag, which DecTran leaves in the MIC. */
static bool ccmOpen(uint8_t *key, uint8_t *nonce, uint8_t *aad, uint8_t aadLen, uint8_t *payload, uint8_t payloadLen)
{
	uint8_t *mic = payload + payloadLen;

	aes_ccmDecTran(SS_MIC_LEN, key, nonce, payload, payloadLen, aad, aadLen, mic);
	return aes_ccmDecAuthTran(SS_MIC_LEN, key, nonce, payload, payloadLen, aad, aadLen, mic) ==
	       0;
}

bool ss_nwkSecure(uint8_t *frame, uint8_t hdrLen, uint8_t payloadLen)
{
	uint8_t *aux = frame + hdrLen;
	uint8_t *payload = aux + SS_NWK_AUX_LEN;
	const ss_material_set_t *m = &ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex];
	uint8_t sc = (uint8_t)((SS_SECUR_NWK_KEY << SS_SC_KEYID_SHIFT) | SS_SC_EXT);
	uint8_t aadLen = (uint8_t)(hdrLen + SS_NWK_AUX_LEN);
	uint32_t counter;

	if (ss_allEq(m->key, 0, CCM_KEY_SIZE)) {
		return FALSE;
	}
	if (!ss_frameCounterTake(&counter)) {
		return FALSE;
	}

	aux[0] = sc;
	zbi_put32(aux + 1, counter);
	memcpy(aux + 5, g_zbNIB.ieeeAddr, EXT_ADDR_LEN);
	aux[13] = m->keySeqNum;

	return ccmSeal((uint8_t *)m->key, aux, counter, frame, aadLen, payload, payloadLen);
}

/* NWK status to ZDO (ss.md 6.2). NWK takes ownership of the buffer it is
 * given: a new one is allocated here, and nothing is sent when none is free. */
static void nwkStatusInd(uint16_t nwkAddr, nwk_statusCode_t code)
{
	zb_buf_t *b = zb_buf_allocate();

	if (b != NULL) {
		zb_NwkNlmeNwkStatusInd(b, nwkAddr, code);
	}
}

bool ss_nwkUnsecure(zb_buf_t *buf, uint8_t *frame, uint8_t hdrLen, uint8_t *len, uint16_t macSrc)
{
	uint8_t total = *len;
	uint8_t *aux = frame + hdrLen;
	uint8_t *payload = aux + SS_NWK_AUX_LEN;
	uint8_t aadLen = (uint8_t)(hdrLen + SS_NWK_AUX_LEN);
	zb_normal_neighbor_entry_t *e;
	uint8_t sc;
	uint8_t keyId;
	uint8_t seq;
	uint8_t slot;
	uint32_t counter;
	uint8_t nonce[SS_NONCE_LEN];
	uint16_t payloadLen;
	const uint8_t *key;
	uint32_t expected = 0;
	bool active;

	if (total < (uint8_t)(aadLen + SS_MIC_LEN)) {
		goto undecryptable;
	}
	sc = aux[0];
	keyId = (uint8_t)((sc >> SS_SC_KEYID_SHIFT) & SS_SC_KEYID_MASK);
	if ((sc & SS_SC_EXT) == 0 || keyId != SS_SECUR_NWK_KEY) {
		goto undecryptable;
	}

	counter = zbi_get32(aux + 1);
	/* The sender is the device the nonce names (R22 4.3.1.2): the MAC
	 * source is outside the MIC and anyone may set it. */
	e = nwk_neTblGetByExtAddr(aux + 5);
	seq = aux[13];

	if (counter == SS_FRAMECOUNT_MAX) {
		goto stale;
	}
	if (!nwkSlotFor(seq, &slot)) {
		ZBI_DIAG(nwkDecryptFailures);
		/* A key that was broadcast and not adopted on purpose is now in
		 * use: rejoin the Trust Center (ss.md 8.1). */
		ss_nwkKeyRotationSeen();
		nwkStatusInd(macSrc, NWK_COMMAND_STATUS_BAD_KEY_SEQUENCE_NUMBER);
		goto drop;
	}

	/* The expected counter belongs to the key it was set under: the entry
	 * holds that of one key, the table that of the previous one. */
	active = (slot == ss_ib.activeSecureMaterialIndex);
	key = ss_ib.nwkSecurMaterialSet[slot].key;
	if (e != NULL) {
		if (e->keySeqNum == seq) {
			expected = e->incomingFrameCnt;
		} else if (!active) {
			expected = prevGet(e, aux + 5, key);
		}
	}
	if (counter < expected) {
		goto stale;
	}

	payloadLen = (uint16_t)(total - aadLen - SS_MIC_LEN);
	nonceBuild(nonce, aux + 5, counter, (uint8_t)(sc | SS_LEVEL));
	aux[0] = (uint8_t)(sc | SS_LEVEL);
	if (!ccmOpen(ss_ib.nwkSecurMaterialSet[slot].key, nonce, frame, aadLen, payload,
		     (uint8_t)payloadLen)) {
		goto undecryptable;
	}

	/* Verified. */
	if (!active) {
		if (!nwkKeyNewer(seq, ss_ib.activeKeySeqNum)) {
			/* Previous key: accepted, its own counter moves. */
			if (e != NULL) {
				e->age = 0;
				if (e->keySeqNum == seq) {
					e->incomingFrameCnt = counter + 1;
				} else {
					prevSet(e, aux + 5, key, counter + 1);
				}
			}
			*len = (uint8_t)(total - SS_MIC_LEN);
			return TRUE;
		}
		ss_nwkKeySwitch();
	}
	if (e != NULL) {
		uint8_t old;

		/* The counter of the key the neighbour leaves is kept. */
		if (e->keySeqNum != seq && e->incomingFrameCnt != 0 &&
		    nwkSlotFor(e->keySeqNum, &old)) {
			prevSet(e, aux + 5, ss_ib.nwkSecurMaterialSet[old].key,
				e->incomingFrameCnt);
		}
		e->incomingFrameCnt = counter + 1;
		e->keySeqNum = seq;
		e->age = 0;
	}
#if ZB_COORDINATOR_ROLE
	tcCounterCheck(counter);
#endif
#if !ZB_ED_ROLE
	if (e != NULL && e->relationship == NEIGHBOR_IS_UNAUTH_CHILD) {
		nwk_neighborAuthenticated(e);
	}
#endif
	*len = (uint8_t)(total - SS_MIC_LEN);
	return TRUE;

stale:
	ZBI_DIAG(nwkFCFailure);
	if (e != NULL) {
		e->frameCounterFailCnt++;
	}
	nwkStatusInd(macSrc, NWK_COMMAND_STATUS_BAD_FRAME_COUNTER);
	goto drop;
undecryptable:
	ZBI_DIAG(nwkDecryptFailures);
drop:
	zb_buf_free(buf);
	return FALSE;
}

/* ---- APS (ss.md 6.3, 6.4) ---------------------------------------------- */

bool ss_apsSecure(uint8_t *apdu, uint8_t hdrLen, uint8_t payloadLen, const uint8_t *dst, uint8_t keyId, bool extNonce)
{
	uint8_t auxLen = SS_APS_AUX_LEN(keyId, extNonce);
	uint8_t *aux = apdu + hdrLen;
	uint8_t *payload = aux + auxLen;
	uint8_t aadLen = (uint8_t)(hdrLen + auxLen);
	uint8_t base[CCM_KEY_SIZE];
	uint8_t key[CCM_KEY_SIZE];
	uint8_t sc;
	uint32_t counter;
	bool unique;

	/* Without a security level no APS security is applied (ss.md 6.3). */
	if (ss_ib.securityLevel == 0) {
		return FALSE;
	}
	if (keyId != SS_KEYID_DATA && keyId != SS_KEYID_KEY_TRANSPORT &&
	    keyId != SS_KEYID_KEY_LOAD) {
		return FALSE;
	}
	if (!ss_linkKeyFor(dst, base, &unique) || ss_allEq(base, 0, CCM_KEY_SIZE)) {
		return FALSE;
	}
	apsDerive(keyId, base, key);
	if (!ss_frameCounterTake(&counter)) {
		return FALSE;
	}

	sc = (uint8_t)((keyId << SS_SC_KEYID_SHIFT) | (extNonce ? SS_SC_EXT : 0));
	aux[0] = sc;
	zbi_put32(aux + 1, counter);
	if (extNonce) {
		memcpy(aux + 5, g_zbNIB.ieeeAddr, EXT_ADDR_LEN);
	}

	/* The nonce always carries the own address, also when it is not sent. */
	return ccmSeal(key, aux, counter, apdu, aadLen, payload, payloadLen);
}

/* A received APS frame while candidate keys are tried. */
typedef struct {
	uint8_t *apdu;
	uint8_t *mic;
	ss_apsSecInfo_t *info;
	uint8_t *len;
	uint8_t *auxLen;
	uint32_t counter;
	uint8_t aadLen;
	uint8_t payloadLen;
	uint8_t al;
	uint8_t sc;
	uint8_t keyId;
	addrExt_t srcExt;
} _attribute_aligned_(4) apsRx_t;

/* One candidate key. On a MIC failure the payload and the tag are returned to
 * their received form, so the next candidate starts from the same ciphertext.
 * On success the results for the caller are written. */
static uint8_t apsTry(const apsRx_t *rx, const uint8_t *base, bool unique, uint32_t expected)
{
	uint8_t key[CCM_KEY_SIZE];
	uint8_t nonce[SS_NONCE_LEN];
	uint8_t *payload = rx->apdu + rx->aadLen;
	ss_apsSecInfo_t *info = rx->info;

	if (ss_allEq(base, 0, CCM_KEY_SIZE)) {
		return APS_TRY_NOKEY;
	}
	if (unique && rx->counter < expected) {
		return APS_TRY_COUNTER;
	}
	apsDerive(rx->keyId, base, key);
	nonceBuild(nonce, rx->srcExt, rx->counter, rx->sc);
	if (!ccmOpen(key, nonce, rx->apdu, rx->aadLen, payload, rx->payloadLen)) {
		/* Undo: encrypting the plain payload with the tag T restores
		 * the received payload and tag U (CCM* is an involution). */
		aes_ccmEncTran(SS_MIC_LEN, key, nonce, payload, rx->payloadLen, rx->apdu,
			       rx->aadLen, rx->mic);
		return APS_TRY_MIC;
	}
	*rx->len = rx->payloadLen;
	*rx->auxLen = rx->al;
	memcpy(info->srcExt, rx->srcExt, EXT_ADDR_LEN);
	info->keyId = rx->keyId;
	info->uniqueKey = unique;
	info->pendingKey = FALSE;
	return APS_TRY_OK;
}

#if !ZB_COORDINATOR_ROLE
/* A public key that verifies becomes the TC link key or the distributed one. */
static bool apsAdopt(const apsRx_t *rx, const uint8_t *key, uint8_t flag)
{
	if (apsTry(rx, key, FALSE, 0) != APS_TRY_OK) {
		return FALSE;
	}
	if (flag == SS_GLB_LK_TC_DEFAULT) {
		ss_ib.tcLinkKey = (uint8_t *)key;
	} else {
		ss_ib.distributeLinkKey = (uint8_t *)key;
	}
	SSIB_GLK_FLAG_SET(flag);
	return TRUE;
}
#endif

bool ss_apsUnsecure(uint8_t *apdu, uint8_t hdrLen, uint8_t *len, uint16_t srcShort, uint8_t *auxLen, ss_apsSecInfo_t *info)
{
	uint8_t total = *len;
	uint8_t *aux = apdu + hdrLen;
	uint8_t sc;
	apsRx_t rx;
	uint16_t idx;
	uint8_t r;
	ss_dev_pair_set_t pair;
	bool havePair;
	bool uniq;
#if !ZB_COORDINATOR_ROLE
	ss_dev_pair_set_t *pend;
	zb_normal_neighbor_entry_t *par;
	addrExt_t parentExt;
#endif

	if (total < (uint8_t)(hdrLen + SS_APS_AUX_MIN + SS_MIC_LEN)) {
		return FALSE;
	}
	sc = aux[0];
	rx.keyId = (uint8_t)((sc >> SS_SC_KEYID_SHIFT) & SS_SC_KEYID_MASK);
	if (rx.keyId == SS_SECUR_NWK_KEY) {
		return FALSE;
	}
	rx.al = SS_APS_AUX_LEN(rx.keyId, (sc & SS_SC_EXT) != 0);
	if (total < (uint8_t)(hdrLen + rx.al + SS_MIC_LEN)) {
		return FALSE;
	}
	rx.counter = zbi_get32(aux + 1);
	if (rx.counter == SS_FRAMECOUNT_MAX) {
		return FALSE;
	}
	if ((sc & SS_SC_EXT) != 0) {
		memcpy(rx.srcExt, aux + 5, EXT_ADDR_LEN);
	} else if (zb_ExtAddrByShortAddr(srcShort, rx.srcExt, &idx) != 0) {
		/* Without the address in the frame the nonce cannot be built. */
		return FALSE;
	}

	rx.apdu = apdu;
	rx.info = info;
	rx.len = len;
	rx.auxLen = auxLen;
	rx.aadLen = (uint8_t)(hdrLen + rx.al);
	rx.mic = apdu + total - SS_MIC_LEN;
	rx.payloadLen = (uint8_t)(total - rx.aadLen - SS_MIC_LEN);
	rx.sc = (uint8_t)(sc | SS_LEVEL);
	aux[0] = rx.sc;

	/* Stored pair, by the preference of ss.md 4.2. */
	havePair = (ss_devKeyPairFind(rx.srcExt, &pair) == NV_SUCC);

#if ZB_COORDINATOR_ROLE
	/* A unique TC link key admits only devices with a unique pair. */
	if (ss_ib.tcLinkKeyType == SS_UNIQUE_LINK_KEY &&
	    !(havePair && pair.apsLinkKeyType == SS_UNIQUE_LINK_KEY)) {
		ZBI_DIAG(apsUnauthorizedKey);
		return FALSE;
	}
#else
	/* Key under negotiation first, then the stored pair. */
	pend = ss_pendingKey(rx.srcExt);
	if (pend != NULL) {
		r = apsTry(&rx, pend->linkKey, TRUE, pend->incomingFrameCounter);
		if (r == APS_TRY_COUNTER) {
			goto replayed;
		}
		if (r == APS_TRY_OK) {
			pend->incomingFrameCounter = rx.counter + 1;
			info->pendingKey = TRUE;
			return TRUE;
		}
	}
#endif

	if (havePair) {
		uniq = pair.apsLinkKeyType == SS_UNIQUE_LINK_KEY;
		r = apsTry(&rx, pair.linkKey, uniq, pair.incomingFrameCounter);
		if (r == APS_TRY_COUNTER) {
			goto replayed;
		}
		if (r == APS_TRY_OK) {
#if ZB_COORDINATOR_ROLE
			/* A frame whose counter cannot be remembered would be
			 * accepted again (ss.md 4.2). */
			if (uniq && !ss_pairCounterSet(rx.srcExt, rx.counter + 1)) {
				goto replayed;
			}
#endif
			return TRUE;
		}
		/* A verified key of this pair is the only one for the source:
		 * no global key is tried after it (R22 4.4.1.2 step 3). */
		if (uniq && pair.keyAttr == SS_VERIFIED_KEY) {
			goto undecryptable;
		}
	}

#if !ZB_COORDINATOR_ROLE
	/* While joining, the distributed link key of a parent that is itself the
	 * securing device, not the coordinator (ss.md 6.4). */
	par = nwk_neTblGetByShortAddr(srcShort);
	if (!aps_ib.aps_authenticated && srcShort != 0x0000 && par != NULL &&
	    par->relationship == NEIGHBOR_IS_PARENT) {
		zb_ExtAddrByIdx(par->addrmapIdx, parentExt);
		if (fAddrEq(parentExt, rx.srcExt)) {
			if (apsTry(&rx, ss_ib.distributeLinkKey, FALSE, 0) == APS_TRY_OK) {
				return TRUE;
			}
		}
	}
#endif

	/* The TC link key. A unique one is refused above on the coordinator. */
#if ZB_COORDINATOR_ROLE
	if (ss_ib.tcLinkKeyType == SS_GLOBAL_LINK_KEY)
#endif
	{
		if (apsTry(&rx, ss_ib.tcLinkKey, FALSE, 0) == APS_TRY_OK) {
			return TRUE;
		}
	}

#if !ZB_COORDINATOR_ROLE
	/* Public link keys of ss.md 3.3: only before authentication, and only
	 * when ss_pubLinkKeySelect permits them. A verified one becomes the TC
	 * link key or the distributed one, and reserved records which. */
	/* Not after a Trust Center rejoin, which also clears the
	 * authentication: the device has its keys then (ss.md 3.3). */
	if (!aps_ib.aps_authenticated && is_device_factory_new()) {
		uint8_t mask = ss_pubLinkKeyMask();
		bool distributed = ss_securityModeIsDistributed();

		if (!distributed && (mask & LINKKEY_MASTER_KEY_EN) &&
		    apsAdopt(&rx, tcLinkKeyCentralDefault, SS_GLB_LK_TC_DEFAULT)) {
			return TRUE;
		}
		/* The mode of the network is learnt from this very key: behind
		 * a parent that is not the coordinator it may be distributed. */
		if ((distributed || srcShort != 0x0000) &&
		    (((mask & LINKKEY_MASTER_KEY_EN) &&
		      apsAdopt(&rx, linkKeyDistributedMaster, SS_GLB_LK_MASTER)) ||
		     ((mask & LINKKEY_CERTIFICATION_KEY_EN) &&
		      apsAdopt(&rx, linkKeyDistributedCertification, SS_GLB_LK_CERTIFICATION)))) {
			return TRUE;
		}
	}
#endif

undecryptable:
	ZBI_DIAG(apsDecryptFailures);
	return FALSE;
replayed:
	ZBI_DIAG(apsFCFailure);
	return FALSE;
}
