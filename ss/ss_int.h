/* SPDX-License-Identifier: Apache-2.0 */
/* Internal to the security service. Files:
 *   ss_ccm.c   CCM*, MMO hash, keyed hash (ss.md 5)
 *   ss_ib.c    ss_ib, mode, network keys, pairs, counters (ss.md 2-4)
 *   ss_frame.c NWK and APS frame security (ss.md 6)
 *   ss_cmd.c   APS commands of a joining or joined device (ss.md 8)
 *   ss_tc.c    admission of devices, TC keys, key update (ss.md 8, 9)
 *
 * Who defines what. ss_ib.c: the counter, pair, pending-key and key-switch
 * functions of this header except ss_nwkKeyRotationSeen, and the SDK symbols
 * of ss.md 1 that concern ss_ib, mode and keys. ss_frame.c: ss_nwkSecure,
 * ss_nwkUnsecure, ss_apsSecure, ss_apsUnsecure of ss_if.h. ss_cmd.c:
 * ss_apsCmdHandle, ss_nwkKeyRotationSeen, the joining-side handlers below and
 * the SDK symbols that send their commands. ss_tc.c: ss_apsCmdConfirm,
 * ss_deviceJoined, ss_childLeft, the handlers below marked ss_tc.c,
 * ss_secondTick and the SDK symbols of the Trust Center. */
#ifndef SS_INT_H
#define SS_INT_H

#include "zbi.h"
#include "ss_if.h"
#include "aps_if.h"
#include "nwk_if.h"
#include "zdo_if.h"
#include "ss_hash.h"

/* The next outgoing frame counter; FALSE when exhausted. */
bool ss_frameCounterTake(uint32_t *counter);
/* Expected incoming counter of the unique pair of addr. */
#if !ZB_COORDINATOR_ROLE
extern ev_timer_event_t *ss_devKeyTimer;
#endif

uint32_t ss_pairCounterGet(const uint8_t *addr);
/* FALSE when there is no room to remember the counter. */
bool ss_pairCounterSet(const uint8_t *addr, uint32_t value);
/* ss_devKeyPairSave, with the answer whether the pair was stored. */
bool ss_devKeyPairStore(const ss_dev_pair_set_t *keyPair);

/* Coordinator: a frame counter passed 0x80000000 (ss.md 6.2). */
void ss_tcFrameCntReached(void);

/* The choice of ss_pubLinkKeySelect (ss.md 3.3). */
uint8_t ss_pubLinkKeyMask(void);

/* The key of the pair or the global key to use with a partner (ss.md 6.3). */
bool ss_linkKeyFor(const uint8_t *partner, uint8_t *key, bool *unique);

/* The key under negotiation with addr, or NULL. */
ss_dev_pair_set_t *ss_pendingKey(const uint8_t *addr);
#if !ZB_COORDINATOR_ROLE
void ss_pendingKeyDrop(void);
#endif

/* Start a network key switch to the alternate key (ss.md 8.9). */
void ss_nwkKeySwitch(void);
/* A frame verified under the alternate, newer key, or named a key that is in
 * neither slot: act on a pending "TC security on key rotation". */
void ss_nwkKeyRotationSeen(void);

/* Protection of a command for ss_cmdSend; the key identifier sits in bits 4..5. */
#define SS_TX_APS       0x01
#define SS_TX_NWK       0x02
#define SS_TX_ACK       0x04
#define SS_TX_CHILD     0x08 /* radius 1, no route discovery */
#define SS_TX_KEYID(id) ((uint8_t)((id) << 4))

/* Hands an APS command to APS. dstExt may be NULL when not APS-secured. */
bool ss_cmdSend(uint16_t dst, const uint8_t *dstExt, const uint8_t *cmd, uint8_t len, uint8_t handle, uint8_t flags);

/* Short address of an extended address from the address map. Unlike
 * zb_ShortAddrByExtAddr this finds an all-zero or all-FF one as well. */
bool ss_shortByExt(const uint8_t *ext, uint16_t *shortAddr);

/* TRUE if all n octets equal v. */
bool ss_allEq(const uint8_t *p, uint8_t v, uint8_t n);

/* ss_cmd.c: command handlers of the joining side. */
void ss_cmdTransportKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdSwitchKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdConfirmKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdRemoveDevice(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdTunnel(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
/* ss_tc.c */
void ss_cmdUpdateDevice(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdRequestKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind);
void ss_cmdVerifyKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind);

#endif /* SS_INT_H */
