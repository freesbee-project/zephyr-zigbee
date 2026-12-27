/* SPDX-License-Identifier: Apache-2.0 */
/* Security service as seen by NWK, APS and ZDO. */
#ifndef SS_IF_H
#define SS_IF_H

#include "zbi.h"

#define SS_NWK_AUX_LEN 14
#define SS_MIC_LEN     4
#define SS_APS_AUX_MAX 13

/* APS key identifiers (ss.md 6.1). */
#define SS_KEYID_DATA          0
#define SS_KEYID_KEY_TRANSPORT 2
#define SS_KEYID_KEY_LOAD      3

/* ---- NWK frames (ss.md 6.2) -------------------------------------------- */

/* frame: [NWK header, hdrLen][SS_NWK_AUX_LEN free][payload][4 free].
 * Fills the auxiliary header, encrypts, appends the MIC. The security bit of
 * the header is already set by the caller. FALSE: nothing may be sent. */
bool ss_nwkSecure(u8 *frame, u8 hdrLen, u8 payloadLen);

/* frame: a received NWK frame inside buf, hdrLen without the auxiliary
 * header, *len the whole frame. On success the payload is decrypted in place
 * at frame + hdrLen + SS_NWK_AUX_LEN, *len no longer counts the MIC and the
 * neighbour side effects have happened. On FALSE the security service has
 * consumed buf. */
bool ss_nwkUnsecure(zb_buf_t *buf, u8 *frame, u8 hdrLen, u8 *len, u16 macSrc);

/* ---- APS frames (ss.md 6.3, 6.4) --------------------------------------- */

/* Octets the auxiliary header takes. */
#define SS_APS_AUX_LEN(keyId, extNonce) ((u8)(5 + ((extNonce) ? 8 : 0)))

/* apdu: [APS header, hdrLen][aux, SS_APS_AUX_LEN][payload][4 free].
 * dst is the IEEE address of the receiver. FALSE: no usable key. */
bool ss_apsSecure(u8 *apdu, u8 hdrLen, u8 payloadLen, const u8 *dst, u8 keyId, bool extNonce);

typedef struct {
	addrExt_t srcExt; /* source IEEE address used in the nonce */
	u8 keyId;
	bool uniqueKey;  /* a key of this pair only, not a global one */
	bool pendingKey; /* the key under negotiation (ss_pendingKey) */
} ss_apsSecInfo_t;

/* apdu: a received APS frame, hdrLen up to the auxiliary header, *len the
 * whole APDU. srcShort is the NWK source. On success the payload is decrypted
 * in place at apdu + hdrLen + *auxLen, *len is the payload length and info is
 * filled. */
bool ss_apsUnsecure(u8 *apdu, u8 hdrLen, u8 *len, u16 srcShort, u8 *auxLen, ss_apsSecInfo_t *info);

/* ---- APS commands (ss.md 8) -------------------------------------------- */

typedef struct {
	u8 *cmd; /* command identifier first */
	u16 srcAddr;
	u16 dstAddr; /* NWK destination, broadcast possible */
	u16 srcMacAddr;
	u8 len; /* including the identifier */
	bool nwkSecured;
	bool apsSecured;
	ss_apsSecInfo_t sec; /* valid when apsSecured */
} _attribute_aligned_(4) ss_apsCmdInd_t;

/* A command addressed to this device and accepted for its role (aps.md 7.6).
 * buf holds cmd and now belongs to security; ind is only valid in the call. */
void ss_apsCmdHandle(zb_buf_t *buf, const ss_apsCmdInd_t *ind);

/* Final result of a command sent with an internal handle (aps.md 5). */
void ss_apsCmdConfirm(u8 handle, u8 status, u16 dstAddr);

/* ---- reset ------------------------------------------------------------- */

/* The device is no longer on a network (zb_reset): forgets the network keys and
 * the keys under negotiation, and counts the stored pairs again. The outgoing
 * frame counter, the policy and the configured link keys stay. */
void ss_networkForget(void);

/* ---- ZDO --------------------------------------------------------------- */

typedef struct {
	addrExt_t extAddr;
	u16 shortAddr;
	u8 capability;
	u8 method; /* rejoinNwk_method_t */
	bool secureRejoin;
} _attribute_aligned_(4) ss_joinInfo_t;

/* R C: a child joined or rejoined (ss.md 8.3). */
void ss_deviceJoined(const ss_joinInfo_t *info);
/* R: a child left without rejoin and a Trust Center is known (zdo.md 4.10). */
void ss_childLeft(const u8 *extAddr, u16 shortAddr);

#endif /* SS_IF_H */
