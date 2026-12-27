/* SPDX-License-Identifier: Apache-2.0 */
/* Keyed hash of the security service (ss_ccm.c); needs only the basic types. */
#ifndef SS_HASH_H
#define SS_HASH_H

#define SS_HASH_INPUT_TRANSPORT 0x00
#define SS_HASH_INPUT_LOAD      0x02
#define SS_HASH_INPUT_VERIFY    0x03

/* HMAC-MMO of the single octet `input` under key (ss.md 5.3). */
void ss_keyedHash(const uint8_t *key, uint8_t input, uint8_t *out);

#endif /* SS_HASH_H */
