/* SPDX-License-Identifier: Apache-2.0 */
/* CCM* with L=2 and 13-octet nonce (ss.md 5.1; Annex A, B.1.2), the
 * Matyas-Meyer-Oseas hash (ss.md 5.2; B.1.3, B.6) and HMAC over it with a
 * 16-octet key (B.1.4). Only drv_aes_encrypt() is used as the block cipher.
 * No static storage and no heap: every call is reentrant. */

#include "tl_common.h"
#include "zb_common.h"
#include "drv_security.h"
#include "ss_hash.h"

#define CCM_BLOCK     16
#define CCM_NONCE_LEN 13   /* 15 - L */
#define CCM_FLAGS_CTR 0x01 /* Reserved 0, Adata 0, M 0, L-1 = 1 */

typedef struct {
	uint8_t *key;
	uint8_t x[CCM_BLOCK]; /* CBC-MAC value, the next block already mixed in */
	uint8_t fill;
} ccm_mac_t;

/* M is 0 (no authentication field) or an even value 4..16 (A.2.2). */
static bool ccmMicValid(uint8_t M)
{
	return M == 0 || (M >= 4 && M <= 16 && (M & 1) == 0);
}

/* Closes a block, zero-padded if it is partly filled (A.2.1 steps 3, 4). */
static void ccmMacPad(ccm_mac_t *s)
{
	uint8_t t[CCM_BLOCK];

	if (s->fill != 0) {
		drv_aes_encrypt(s->key, s->x, t);
		memcpy(s->x, t, CCM_BLOCK);
		s->fill = 0;
	}
}

static void ccmMacFeed(ccm_mac_t *s, const uint8_t *p, uint16_t n)
{
	while (n-- != 0) {
		s->x[s->fill++] ^= *p++;
		if (s->fill == CCM_BLOCK) {
			ccmMacPad(s);
		}
	}
}

/* Tag T over AuthData built from aStr and the plain mStr (A.2.1, A.2.2).
 * Only the first M octets of mac are meaningful. */
static void ccmMac(uint8_t *key, uint8_t M, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen, uint8_t *mac)
{
	ccm_mac_t s;
	uint8_t b[2];

	s.key = key;
	s.fill = 0;
	memset(s.x, 0, CCM_BLOCK);

	/* B0 = Flags || N || l(m), two octets for l(m). */
	b[0] = (uint8_t)((aStrLen ? 0x40 : 0) | ((M ? (M - 2) / 2 : 0) << 3) | (2 - 1));
	ccmMacFeed(&s, b, 1);
	ccmMacFeed(&s, iv, CCM_NONCE_LEN);
	b[0] = (uint8_t)(mStrLen >> 8);
	b[1] = (uint8_t)mStrLen;
	ccmMacFeed(&s, b, 2);

	/* AddAuthData: L(a) = two octets, then a, padded. */
	if (aStrLen != 0) {
		b[0] = 0;
		b[1] = aStrLen;
		ccmMacFeed(&s, b, 2);
		ccmMacFeed(&s, aStr, aStrLen);
		ccmMacPad(&s);
	}

	/* PlaintextData: m, padded. */
	ccmMacFeed(&s, mStr, mStrLen);
	ccmMacPad(&s);

	memcpy(mac, s.x, CCM_BLOCK);
}

/* Encryption transformation (A.2.3) on mStr in place, with the tag. The same
 * operation decrypts (A.3.1): tag holds T on entry and U after the encryption,
 * U on entry and T after the decryption. */
static void ccmCtr(uint8_t *key, uint8_t M, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *tag)
{
	uint8_t a[CCM_BLOCK];
	uint8_t s[CCM_BLOCK];
	uint8_t *p = tag;
	uint16_t left = M;
	uint16_t ctr = 0;
	uint8_t j;

	a[0] = CCM_FLAGS_CTR;
	memcpy(a + 1, iv, CCM_NONCE_LEN);

	/* S0 masks the tag, S1, S2, ... the message. */
	for (;;) {
		a[14] = (uint8_t)(ctr >> 8);
		a[15] = (uint8_t)ctr;
		drv_aes_encrypt(key, a, s);
		for (j = 0; j < CCM_BLOCK && left != 0; j++, left--) {
			*p++ ^= s[j];
		}
		if (ctr == 0) {
			p = mStr;
			left = mStrLen;
		}
		if (left == 0) {
			break;
		}
		ctr++;
	}
}

uint8_t aes_ccmAuthTran(uint8_t M, uint8_t *key, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen, uint8_t *result)
{
	uint8_t mac[CCM_BLOCK];

	if (!ccmMicValid(M)) {
		return 0xFF;
	}
	ccmMac(key, M, iv, mStr, mStrLen, aStr, aStrLen, mac);
	memcpy(result, mac, M);
	return 0;
}

uint8_t aes_ccmEncTran(uint8_t M, uint8_t *key, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen, uint8_t *result)
{
	if (!ccmMicValid(M)) {
		return 0xFF;
	}
	/* The encryption transformation does not cover aStr. */
	ccmCtr(key, M, iv, mStr, mStrLen, result);
	return 0;
}

#ifdef __tc32__
/* Counter mode is its own inverse: one body under both names. */
uint8_t aes_ccmDecTran(uint8_t micLen, uint8_t *key, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen, uint8_t *mic)
	__attribute__((alias("aes_ccmEncTran")));
#else
uint8_t aes_ccmDecTran(uint8_t micLen, uint8_t *key, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen, uint8_t *mic)
{
	return aes_ccmEncTran(micLen, key, iv, mStr, mStrLen, aStr, aStrLen, mic);
}
#endif

uint8_t aes_ccmDecAuthTran(uint8_t micLen, uint8_t *key, uint8_t *iv, uint8_t *mStr, uint16_t mStrLen, uint8_t *aStr, uint8_t aStrLen,
		      uint8_t *mic)
{
	uint8_t mac[CCM_BLOCK];
	uint8_t diff;
	uint8_t i;

	if (!ccmMicValid(micLen)) {
		return 0xFF;
	}
	ccmMac(key, micLen, iv, mStr, mStrLen, aStr, aStrLen, mac);
	diff = 0;
	for (i = 0; i < micLen; i++) {
		diff |= (uint8_t)(mac[i] ^ mic[i]);
	}
	/* The data is left as it is: callers try further keys, and Green Power
	 * reports the payload as received. */
	return diff != 0 ? 0xFF : 0;
}

/* Matyas-Meyer-Oseas step (B.6): h = E(h, m) ^ m, m one block. */
static void mmoBlock(uint8_t *h, uint8_t *m)
{
	uint8_t t[CCM_BLOCK];
	uint8_t i;

	drv_aes_encrypt(h, m, t);
	for (i = 0; i < CCM_BLOCK; i++) {
		h[i] = t[i] ^ m[i];
	}
}

void ss_mmoHash(uint8_t *data, uint8_t len, uint8_t *result)
{
	/* Padding (B.6 step 1): 0x80, zeros up to 14 mod 16, then the length
	 * of the message in bits as a 16-bit integer. len <= 255 gives one
	 * or two tail blocks. */
	uint8_t tail[2 * CCM_BLOCK];
	uint8_t rem = len;
	uint8_t total;
	uint16_t bits = (uint16_t)((uint16_t)len << 3);

	memset(result, 0, CCM_BLOCK);
	while (rem >= CCM_BLOCK) {
		mmoBlock(result, data);
		data += CCM_BLOCK;
		rem -= CCM_BLOCK;
	}

	total = (rem <= 13) ? CCM_BLOCK : 2 * CCM_BLOCK;
	memset(tail, 0, sizeof(tail));
	memcpy(tail, data, rem);
	tail[rem] = 0x80;
	tail[total - 2] = (uint8_t)(bits >> 8);
	tail[total - 1] = (uint8_t)bits;

	mmoBlock(result, tail);
	if (total == 2 * CCM_BLOCK) {
		mmoBlock(result, tail + CCM_BLOCK);
	}
}

void ss_keyedHash(const uint8_t *key, uint8_t input, uint8_t *out)
{
	/* HMAC (FIPS 198) with block size 16: ipad 0x36, opad 0x5C. out is
	 * written last, so it may overlap key. */
	uint8_t buf[2 * CCM_BLOCK];
	uint8_t i;

	for (i = 0; i < CCM_BLOCK; i++) {
		buf[i] = key[i] ^ 0x36;
	}
	buf[CCM_BLOCK] = input;
	{
		uint8_t inner[CCM_BLOCK];

		ss_mmoHash(buf, CCM_BLOCK + 1, inner);
		memcpy(buf + CCM_BLOCK, inner, CCM_BLOCK);
	}
	for (i = 0; i < CCM_BLOCK; i++) {
		buf[i] ^= 0x36 ^ 0x5C;
	}
	ss_mmoHash(buf, 2 * CCM_BLOCK, out);
}
