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
	u8 *key;
	u8 x[CCM_BLOCK]; /* CBC-MAC value, the next block already mixed in */
	u8 fill;
} ccm_mac_t;

/* M is 0 (no authentication field) or an even value 4..16 (A.2.2). */
static bool ccmMicValid(u8 M)
{
	return M == 0 || (M >= 4 && M <= 16 && (M & 1) == 0);
}

/* Closes a block, zero-padded if it is partly filled (A.2.1 steps 3, 4). */
static void ccmMacPad(ccm_mac_t *s)
{
	u8 t[CCM_BLOCK];

	if (s->fill != 0) {
		drv_aes_encrypt(s->key, s->x, t);
		memcpy(s->x, t, CCM_BLOCK);
		s->fill = 0;
	}
}

static void ccmMacFeed(ccm_mac_t *s, const u8 *p, u16 n)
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
static void ccmMac(u8 *key, u8 M, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen, u8 *mac)
{
	ccm_mac_t s;
	u8 b[2];

	s.key = key;
	s.fill = 0;
	memset(s.x, 0, CCM_BLOCK);

	/* B0 = Flags || N || l(m), two octets for l(m). */
	b[0] = (u8)((aStrLen ? 0x40 : 0) | ((M ? (M - 2) / 2 : 0) << 3) | (2 - 1));
	ccmMacFeed(&s, b, 1);
	ccmMacFeed(&s, iv, CCM_NONCE_LEN);
	b[0] = (u8)(mStrLen >> 8);
	b[1] = (u8)mStrLen;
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
static void ccmCtr(u8 *key, u8 M, u8 *iv, u8 *mStr, u16 mStrLen, u8 *tag)
{
	u8 a[CCM_BLOCK];
	u8 s[CCM_BLOCK];
	u8 *p = tag;
	u16 left = M;
	u16 ctr = 0;
	u8 j;

	a[0] = CCM_FLAGS_CTR;
	memcpy(a + 1, iv, CCM_NONCE_LEN);

	/* S0 masks the tag, S1, S2, ... the message. */
	for (;;) {
		a[14] = (u8)(ctr >> 8);
		a[15] = (u8)ctr;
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

u8 aes_ccmAuthTran(u8 M, u8 *key, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen, u8 *result)
{
	u8 mac[CCM_BLOCK];

	if (!ccmMicValid(M)) {
		return 0xFF;
	}
	ccmMac(key, M, iv, mStr, mStrLen, aStr, aStrLen, mac);
	memcpy(result, mac, M);
	return 0;
}

u8 aes_ccmEncTran(u8 M, u8 *key, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen, u8 *result)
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
u8 aes_ccmDecTran(u8 micLen, u8 *key, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen, u8 *mic)
	__attribute__((alias("aes_ccmEncTran")));
#else
u8 aes_ccmDecTran(u8 micLen, u8 *key, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen, u8 *mic)
{
	return aes_ccmEncTran(micLen, key, iv, mStr, mStrLen, aStr, aStrLen, mic);
}
#endif

u8 aes_ccmDecAuthTran(u8 micLen, u8 *key, u8 *iv, u8 *mStr, u16 mStrLen, u8 *aStr, u8 aStrLen,
		      u8 *mic)
{
	u8 mac[CCM_BLOCK];
	u8 diff;
	u8 i;

	if (!ccmMicValid(micLen)) {
		return 0xFF;
	}
	ccmMac(key, micLen, iv, mStr, mStrLen, aStr, aStrLen, mac);
	diff = 0;
	for (i = 0; i < micLen; i++) {
		diff |= (u8)(mac[i] ^ mic[i]);
	}
	/* The data is left as it is: callers try further keys, and Green Power
	 * reports the payload as received. */
	return diff != 0 ? 0xFF : 0;
}

/* Matyas-Meyer-Oseas step (B.6): h = E(h, m) ^ m, m one block. */
static void mmoBlock(u8 *h, u8 *m)
{
	u8 t[CCM_BLOCK];
	u8 i;

	drv_aes_encrypt(h, m, t);
	for (i = 0; i < CCM_BLOCK; i++) {
		h[i] = t[i] ^ m[i];
	}
}

void ss_mmoHash(u8 *data, u8 len, u8 *result)
{
	/* Padding (B.6 step 1): 0x80, zeros up to 14 mod 16, then the length
	 * of the message in bits as a 16-bit integer. len <= 255 gives one
	 * or two tail blocks. */
	u8 tail[2 * CCM_BLOCK];
	u8 rem = len;
	u8 total;
	u16 bits = (u16)((u16)len << 3);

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
	tail[total - 2] = (u8)(bits >> 8);
	tail[total - 1] = (u8)bits;

	mmoBlock(result, tail);
	if (total == 2 * CCM_BLOCK) {
		mmoBlock(result, tail + CCM_BLOCK);
	}
}

void ss_keyedHash(const u8 *key, u8 input, u8 *out)
{
	/* HMAC (FIPS 198) with block size 16: ipad 0x36, opad 0x5C. out is
	 * written last, so it may overlap key. */
	u8 buf[2 * CCM_BLOCK];
	u8 i;

	for (i = 0; i < CCM_BLOCK; i++) {
		buf[i] = key[i] ^ 0x36;
	}
	buf[CCM_BLOCK] = input;
	{
		u8 inner[CCM_BLOCK];

		ss_mmoHash(buf, CCM_BLOCK + 1, inner);
		memcpy(buf + CCM_BLOCK, inner, CCM_BLOCK);
	}
	for (i = 0; i < CCM_BLOCK; i++) {
		buf[i] ^= 0x36 ^ 0x5C;
	}
	ss_mmoHash(buf, 2 * CCM_BLOCK, out);
}
