/* SPDX-License-Identifier: Apache-2.0 */
/* Admission of devices and the Trust Center side of the APS security
 * commands (ss.md 8.2, 8.3, 8.5, 8.7, 8.8, 8.9, 8.10): Update-Device, the
 * keys under negotiation of the Trust Center (g_ssTcKeyPair), Verify-Key and
 * Confirm-Key, the network key update, the join of a child to a router or to
 * the coordinator (ss.md 8.3), and the requests zb_apsmeTransportKeyReq,
 * zb_apsmeRemoveDevReq, zb_apsmeSwitchKeyReq and zb_tcUpdateNwkKey. Dispatch
 * and the joining side: ss_cmd.c.
 *
 * Ownership: the handlers get the buffer of ss_apsCmdHandle, which frees it.
 * APS copies every command it is given, so the local arrays here need only
 * live for the call. */

#include "ss_int.h"
#include "security_service.h"
#include "zb_buffer.h"
#include "ev_timer.h"
#include "drv_hw.h"
#include "zdo_api.h"
#include "zb_api.h"
#include "nwk.h"
#include "nwk_nib.h"
#include "nwk_addr_map.h"
#include "aps_api.h"

#define SS_CMD_TRANSPORT_KEY 0x05
#define SS_CMD_REMOVE_DEVICE 0x07
#define SS_CMD_SWITCH_KEY    0x09
#define SS_CMD_TUNNEL        0x0E
#define SS_CMD_CONFIRM_KEY   0x10
#define SS_CMD_UPDATE_DEVICE 0x06

#define SS_IEEE_LEN        8
#define SS_UD_LEN          12
#define SS_TK_NWK_LEN      35
#define SS_TK_LINK_LEN     34
#define SS_CK_LEN          11
#define SS_VK_LEN          26
#define SS_SW_LEN_TC       2
#define SS_RM_LEN_TC       9
#define SS_SHORT_BROADCAST 0xffffu
#define SS_SHORT_TC        0x0000u
#define SS_UPDATE_COPY_MS  20

#if ZB_COORDINATOR_ROLE
static bool tcAuthorise(const uint8_t *parentExt, uint8_t *devExt, uint16_t devShort, uint8_t sta);
#endif

#if ZB_ROUTER_ROLE

/* Helpers shared by the router and the coordinator. */

/* The IEEE source field of a Transport-Key: own address, or all 0xFF in a
 * distributed network (ss.md 8.1). */
static void sourceIeee(uint8_t *out)
{
	if (ss_securityModeIsDistributed()) {
		memset(out, 0xff, SS_IEEE_LEN);
	} else {
		memcpy(out, NIB_IEEE_ADDRESS(), SS_IEEE_LEN);
	}
}

/* Transport-Key command (ss.md 8.1). Returns its length. */
static uint8_t buildKey(uint8_t *cmd, uint8_t keyType, const uint8_t *key, uint8_t seq, const uint8_t *dst)
{
	cmd[0] = SS_CMD_TRANSPORT_KEY;
	cmd[1] = keyType;
	memcpy(cmd + 2, key, CCM_KEY_SIZE);
	if (keyType == SS_STANDARD_NETWORK_KEY) {
		cmd[18] = seq;
		memcpy(cmd + 19, dst, SS_IEEE_LEN);
		sourceIeee(cmd + 27);
		return SS_TK_NWK_LEN;
	}
	memcpy(cmd + 18, dst, SS_IEEE_LEN);
	sourceIeee(cmd + 26);
	return SS_TK_LINK_LEN;
}

/* Key identifier of a Transport-Key: key-transport key for a network key,
 * key-load key for a link key (ss.md 5.3, 6.1). */
static uint8_t keyIdFor(uint8_t keyType)
{
	return keyType == SS_STANDARD_NETWORK_KEY ? SS_KEYID_KEY_TRANSPORT : SS_KEYID_KEY_LOAD;
}

/* The network key of the active slot for a Transport-Key; all zero when a
 * network key is pre-configured (ss.md 8.3). */
static uint8_t buildActiveNetworkKey(uint8_t *cmd, const uint8_t *devExt)
{
	uint8_t key[CCM_KEY_SIZE];

	if (ss_ib.preConfiguredKeyType & SS_PRECONFIGURED_NWKKEY) {
		memset(key, 0, sizeof(key));
	} else {
		memcpy(key, ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex].key,
		       CCM_KEY_SIZE);
	}
	return buildKey(cmd, SS_STANDARD_NETWORK_KEY, key, ss_ib.activeKeySeqNum, devExt);
}

/* Command to a device through its parent: Tunnel (ss.md 8.6), with the inner
 * Transport-Key APS-secured with the link key of the device. */
static bool sendKeyViaParent(uint16_t parent, const uint8_t *devExt, const uint8_t *cmd, uint8_t len, uint8_t keyId)
{
	uint8_t apdu[2 + SS_APS_AUX_MAX + SS_TK_NWK_LEN + SS_MIC_LEN];
	uint8_t tun[9 + sizeof(apdu)];
	aps_cmdReq_t inner;
	uint8_t n;

	memset(&inner, 0, sizeof(inner));
	memcpy(inner.dstExt, devExt, SS_IEEE_LEN);
	inner.cmd = cmd;
	inner.len = len;
	inner.handle = APS_CMD_HANDLE_TRANSPORT_KEY;
	inner.apsSecure = TRUE;
	inner.keyId = keyId;
	n = aps_cmdFrameBuild(apdu, &inner);
	if (n == 0) {
		return FALSE;
	}
	tun[0] = SS_CMD_TUNNEL;
	memcpy(tun + 1, devExt, SS_IEEE_LEN);
	memcpy(tun + 9, apdu, n);
	return ss_cmdSend(parent, NULL, tun, (uint8_t)(9 + n), APS_CMD_HANDLE_CMD_TUNNEL, SS_TX_NWK);
}

/* Network key directly to a joining child: radius 1, no route discovery,
 * no NWK security (ss.md 8.3, 8.1). */
static bool sendNetworkKeyDirect(uint16_t dst, const uint8_t *devExt)
{
	uint8_t cmd[SS_TK_NWK_LEN];
	uint8_t len = buildActiveNetworkKey(cmd, devExt);

	return ss_cmdSend(dst, devExt, cmd, len, APS_CMD_HANDLE_TRANSPORT_KEY,
			  SS_TX_APS | SS_TX_CHILD | SS_TX_KEYID(SS_KEYID_KEY_TRANSPORT));
}

/* Update-Device to the TC (ss.md 8.2). A router sends it when a child joins,
 * rejoins or leaves. The second copy of a global key comes 20 ms later. */
#if !ZB_COORDINATOR_ROLE
static ev_timer_event_t *s_updTimer;
static bool s_updPending;
static uint8_t s_updCmd[SS_UD_LEN];

static void updSend(const uint8_t *cmd, uint8_t flags)
{
	ss_cmdSend(SS_SHORT_TC, ss_ib.trust_center_address, cmd, SS_UD_LEN,
		   APS_CMD_HANDLE_UPDATE_DEVICE, flags);
}

#define SS_TX_UPD_SECURED (SS_TX_APS | SS_TX_NWK | SS_TX_KEYID(SS_KEYID_DATA))

static int updSecondRun(void)
{
	updSend(s_updCmd, SS_TX_UPD_SECURED);
	s_updPending = FALSE;
	return -1; /* one copy */
}

static int updSecondCb(void *arg)
{
	(void)arg;
	return zbi_timerNext(&s_updTimer, updSecondRun());
}

static void sendUpdateDevice(const uint8_t *ext, uint16_t shortAddr, uint8_t status)
{
	uint8_t cmd[SS_UD_LEN];

	cmd[0] = SS_CMD_UPDATE_DEVICE;
	memcpy(cmd + 1, ext, SS_IEEE_LEN);
	zbi_put16(cmd + 9, shortAddr);
	cmd[11] = status;

	if (ss_ib.tcLinkKeyType == SS_UNIQUE_LINK_KEY) {
		/* Unique TC link key: APS-secured only. */
		updSend(cmd, SS_TX_UPD_SECURED);
		return;
	}
	/* Global key: one copy without APS security now, one with it after 20 ms.
	 * With aps_updateDevice_holdApsSecurity only the first form. While a second
	 * copy waits, a new one is sent as the first form only. */
	updSend(cmd, SS_TX_NWK);
	if (aps_ib.aps_updateDevice_holdApsSecurity || s_updPending) {
		return;
	}
	memcpy(s_updCmd, cmd, SS_UD_LEN);
	s_updPending = TRUE;
	if (!zbi_timerStart(&s_updTimer, updSecondCb, SS_UPDATE_COPY_MS)) {
		(void)updSecondRun(); /* at once instead */
	}
}
#endif /* !ZB_COORDINATOR_ROLE */

/* Join of a device to this router or to the coordinator (ss.md 8.3). */
void ss_deviceJoined(const ss_joinInfo_t *info)
{
	uint8_t *ext = (uint8_t *)info->extAddr;
	uint16_t shortAddr = info->shortAddr;
	uint8_t sta;

	if (info->secureRejoin) {
		sta = SS_STANDARD_DEV_SECURED_REJOIN;
	} else if (info->method == NLME_REJOIN_METHOD_ASSOCIATION ||
		   info->method == NLME_REJOIN_METHOD_DIRECT) {
		sta = SS_STANDARD_DEV_UNSECURED_JOIN;
	} else if (info->method == NLME_REJOIN_METHOD_REJOIN) {
		sta = SS_STANDARD_DEV_TC_REJOIN;
	} else {
		return;
	}

#if ZB_COORDINATOR_ROLE
	if (sta == SS_STANDARD_DEV_SECURED_REJOIN || ss_securityModeIsDistributed()) {
		return;
	}
	if (tcAuthorise(NIB_IEEE_ADDRESS(), ext, shortAddr, sta) && ss_ib.securityLevel != 0) {
		sendNetworkKeyDirect(shortAddr, ext);
	}
#else
	if (ss_securityModeIsDistributed()) {
		if (sta == SS_STANDARD_DEV_UNSECURED_JOIN && ss_ib.securityLevel != 0) {
			sendNetworkKeyDirect(shortAddr, ext);
		}
		return;
	}
	sendUpdateDevice(ext, shortAddr, sta);
#endif
}

/* A child left without rejoin and the TC is known (ss.md 12, zdo.md 4.10). */
void ss_childLeft(const uint8_t *extAddr, uint16_t shortAddr)
{
#if !ZB_COORDINATOR_ROLE
	if (ss_securityModeIsDistributed() || ZB_IEEE_ADDR_IS_ZERO(ss_ib.trust_center_address)) {
		return;
	}
	sendUpdateDevice(extAddr, shortAddr, SS_DEV_LEFT);
#else
	(void)extAddr;
	(void)shortAddr;
#endif
}

/* Transport-Key sent by a router or the coordinator (ss.md 8.1 "Request"). */
uint8_t zb_apsmeTransportKeyReq(ss_apsmeTransportKeyReq_t *pTransportKeyReq)
{
	uint8_t cmd[SS_TK_NWK_LEN];
	uint8_t len;
	uint8_t keyId;
	bool ok;
	uint16_t dst;
	uint8_t type;

	if (pTransportKeyReq == NULL) {
		return ZDO_NOT_PERMITTED;
	}
	type = pTransportKeyReq->keyType;
	if (type != SS_STANDARD_NETWORK_KEY && type != SS_TC_LINK_KEY) {
		return ZDO_NOT_PERMITTED;
	}
	len = buildKey(cmd, type, pTransportKeyReq->key, pTransportKeyReq->keySeqNum,
		       pTransportKeyReq->dstAddr);
	keyId = keyIdFor(type);

	if (type == SS_STANDARD_NETWORK_KEY &&
	    ss_allEq(pTransportKeyReq->dstAddr, 0, SS_IEEE_LEN)) {
		ok = ss_cmdSend(SS_SHORT_BROADCAST, NULL, cmd, len, APS_CMD_HANDLE_TRANSPORT_KEY,
				SS_TX_NWK);
	} else if (pTransportKeyReq->relayByParent) {
		if (!ss_shortByExt(pTransportKeyReq->partnerAddr, &dst)) {
			return ZDO_NOT_PERMITTED;
		}
		ok = sendKeyViaParent(dst, pTransportKeyReq->dstAddr, cmd, len, keyId);
	} else {
		if (!ss_shortByExt(pTransportKeyReq->dstAddr, &dst)) {
			return ZDO_NOT_PERMITTED;
		}
		ok = ss_cmdSend(dst, pTransportKeyReq->dstAddr, cmd, len,
				APS_CMD_HANDLE_TRANSPORT_KEY,
				(uint8_t)(SS_TX_APS | SS_TX_KEYID(keyId) |
				     (pTransportKeyReq->nwkSecurity != 0 ? SS_TX_NWK : 0)));
	}
	return ok ? ZDO_SUCCESS : ZDO_NOT_PERMITTED;
}

#endif /* ZB_ROUTER_ROLE */

#if ZB_COORDINATOR_ROLE

/* ---- keys under negotiation of the Trust Center (ss.md 2.4, 8.5, 8.7) ---- */

static uint16_t tcLifetime(void)
{
	uint32_t s = ss_ib.ssTimeoutPeriod / 1000u;

	if (s == 0) {
		s = 1;
	}
	return (uint16_t)s;
}

static bool sendNetworkKeyViaParent(uint16_t parent, const uint8_t *devExt)
{
	uint8_t cmd[SS_TK_NWK_LEN];
	uint8_t len = buildActiveNetworkKey(cmd, devExt);

	return sendKeyViaParent(parent, devExt, cmd, len, SS_KEYID_KEY_TRANSPORT);
}

static ss_tc_keyPair_t *tcSlotFind(const uint8_t *addr)
{
	/* The pair is the first member of its slot: the same search as
	 * ss_pendingKey. */
	return (ss_tc_keyPair_t *)ss_pendingKey(addr);
}

static ss_tc_keyPair_t *tcSlotFree(void)
{
	uint8_t i;

	for (i = 0; i < SS_TC_KEY_PAIR_CACHE_NUM; i++) {
		if (!g_ssTcKeyPair[i].keyPair.used) {
			return &g_ssTcKeyPair[i];
		}
	}
	return NULL;
}

/* Authorisation of a joining device (ss.md 8.3). sta is the status of the
 * join: unsecured join or TC rejoin. The network key is sent by the caller. */
static bool tcAuthorise(const uint8_t *parentExt, uint8_t *devExt, uint16_t devShort, uint8_t sta)
{
	ss_dev_pair_set_t pair;
	bool found = ss_devKeyPairFind(devExt, &pair) == NV_SUCC;
	zdo_tc_join_ind_t ind;

	if (sta == SS_STANDARD_DEV_UNSECURED_JOIN) {
		if (!ss_ib.tcPolicy.allowJoins) {
			return FALSE;
		}
	} else if (sta == SS_STANDARD_DEV_TC_REJOIN) {
		if (!ss_ib.tcPolicy.allowRejoins &&
		    (!found || memcmp(pair.linkKey, tcLinkKeyCentralDefault, CCM_KEY_SIZE) == 0)) {
			return FALSE;
		}
	} else {
		return FALSE;
	}

	memcpy(ind.parentIeeeAddr, parentExt, SS_IEEE_LEN);
	memcpy(ind.devIeeeAddr, devExt, SS_IEEE_LEN);
	ind.devShortAddr = devShort;
	ind.sta = sta;
	if (zdoAppIndCbLst != NULL && zdoAppIndCbLst->zdoTcJoinIndCb != NULL &&
	    !zdoAppIndCbLst->zdoTcJoinIndCb(&ind)) {
		return FALSE;
	}

	/* The device was reset: its verified unique pair goes before the key is
	 * sent (ss.md 8.3). */
	if (sta == SS_STANDARD_DEV_UNSECURED_JOIN && found && pair.keyAttr == SS_VERIFIED_KEY &&
	    pair.apsLinkKeyType == SS_UNIQUE_LINK_KEY) {
		ss_devKeyPairDelete(devExt);
	}
	return TRUE;
}

/* Confirm-Key to a device (ss.md 8.8). Success is APS-secured with the new key. */
static void sendConfirmKey(uint16_t dst, uint8_t *devExt, uint8_t status)
{
	uint8_t cmd[SS_CK_LEN];
	uint8_t flags = SS_TX_NWK | SS_TX_ACK | SS_TX_KEYID(SS_KEYID_DATA);

	cmd[0] = SS_CMD_CONFIRM_KEY;
	cmd[1] = status;
	cmd[2] = SS_TC_LINK_KEY;
	memcpy(cmd + 3, devExt, SS_IEEE_LEN);
	if (status == APS_STATUS_SUCCESS) {
		flags |= SS_TX_APS;
	}
	ss_cmdSend(dst, devExt, cmd, SS_CK_LEN, APS_CMD_HANDLE_CONFIRM_KEY, flags);
}

/* Update-Device (ss.md 8.2): the router reports a join, rejoin or leave. */
void ss_cmdUpdateDevice(zb_buf_t *buf, const ss_apsCmdInd_t *ind)
{
	uint8_t *c = ind->cmd;
	uint8_t *dev = c + 1;
	uint16_t devShort = zbi_get16(c + 9);
	uint8_t sta = c[11];
	uint8_t srcExt[SS_IEEE_LEN];
	ss_dev_pair_set_t pair;
	bool found;
	bool uniqueRequired;

	(void)buf;
	if (ind->len < SS_UD_LEN || ss_securityModeIsDistributed()) {
		return;
	}
	/* The sender's address must be known (zero when the map has none). */
	if (zb_address_ieee_by_short(ind->srcAddr, srcExt) != 0 ||
	    ss_allEq(srcExt, 0, SS_IEEE_LEN)) {
		return;
	}
	found = ss_devKeyPairFind(srcExt, &pair) == NV_SUCC;
	uniqueRequired = ss_ib.tcLinkKeyType == SS_UNIQUE_LINK_KEY ||
			 (found && pair.apsLinkKeyType == SS_UNIQUE_LINK_KEY);
	if (uniqueRequired && !ind->apsSecured) {
		return;
	}

	switch (sta) {
	case SS_STANDARD_DEV_SECURED_REJOIN:
		break;
	case SS_STANDARD_DEV_UNSECURED_JOIN:
	case SS_STANDARD_DEV_TC_REJOIN:
		if (tcAuthorise(srcExt, dev, devShort, sta) && ss_ib.securityLevel != 0) {
			sendNetworkKeyViaParent(ind->srcAddr, dev);
		}
		break;
	case SS_DEV_LEFT:
		ss_devKeyPairDelete(dev);
		zdo_ssDeviceLeft(dev, devShort);
		break;
	default:
		break;
	}
}

/* Request-Key (ss.md 8.5): a TC link key for the requester. */
void ss_cmdRequestKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind)
{
	uint8_t *c = ind->cmd;
	uint8_t ext[SS_IEEE_LEN];
	ss_dev_pair_set_t pair;
	ss_tc_keyPair_t *slot;
	uint16_t cap;
	uint8_t cmd[SS_TK_LINK_LEN];

	(void)buf;
	if (ind->len < 2 || !ind->apsSecured || c[1] != SS_KEYREQ_TYPE_TCLK) {
		return;
	}
	if (ss_securityModeIsDistributed() || zb_address_ieee_by_short(ind->srcAddr, ext) != 0 ||
	    ss_allEq(ext, 0, SS_IEEE_LEN)) {
		return;
	}
	/* The owner of the key is the sender, and the auxiliary header names it. */
	if (!ss_allEq(ind->sec.srcExt, 0, SS_IEEE_LEN) && !ZB_IEEE_ADDR_CMP(ind->sec.srcExt, ext)) {
		return;
	}
	switch (ss_ib.tcPolicy.allowTCLKrequest) {
	case 0:
		return;
	case 2:
		if (ss_devKeyPairFind(ext, &pair) != NV_SUCC ||
		    pair.apsLinkKeyType != SS_UNIQUE_LINK_KEY ||
		    !ZB_IEEE_ADDR_CMP(pair.device_address, ext)) {
			return;
		}
		break;
	default:
		break;
	}

	slot = tcSlotFind(ext);
	if (slot == NULL) {
		/* Room for another pair: fewer pairs than address map entries - 1. */
		cap = ZB_NWK_ADDR_MAP_NUM < ZB_NWK_ADDR_MAP_SIZE ? ZB_NWK_ADDR_MAP_NUM
								       : ZB_NWK_ADDR_MAP_SIZE;
		if ((uint32_t)ss_ib.devKeyPairNum + 1u >= cap) {
			return;
		}
		slot = tcSlotFree();
		if (slot == NULL) {
			return;
		}
		memset(&slot->keyPair, 0, sizeof(slot->keyPair));
		memcpy(slot->keyPair.device_address, ext, SS_IEEE_LEN);
		drv_generateRandomData(slot->keyPair.linkKey, CCM_KEY_SIZE);
		slot->keyPair.keyAttr = SS_UNVERIFIED_KEY;
		slot->keyPair.apsLinkKeyType = SS_UNIQUE_LINK_KEY;
		slot->keyPair.used = 1;
	}
	/* A repeated request before expiry gets the same key, with a new lifetime. */
	slot->timeout = tcLifetime();

	/* Secured with the previous link key: the new one is not stored yet. */
	buildKey(cmd, SS_TC_LINK_KEY, slot->keyPair.linkKey, 0, ext);
	ss_cmdSend(ind->srcAddr, ext, cmd, SS_TK_LINK_LEN, APS_CMD_HANDLE_TRANSPORT_KEY,
		   SS_TX_APS | SS_TX_NWK | SS_TX_KEYID(SS_KEYID_KEY_LOAD));
}

/* Verify-Key (ss.md 8.7). */
void ss_cmdVerifyKey(zb_buf_t *buf, const ss_apsCmdInd_t *ind)
{
	uint8_t *c = ind->cmd;
	uint8_t *dev = c + 2;
	uint8_t hash[CCM_KEY_SIZE];
	ss_tc_keyPair_t *slot;
	ss_dev_pair_set_t stored;
	bool haveStored;

	(void)buf;
	if (ind->len < SS_VK_LEN || !ZBI_IS_UNICAST(ind->dstAddr)) {
		return;
	}
	if (c[1] != SS_TC_LINK_KEY || ss_securityModeIsDistributed()) {
		sendConfirmKey(ind->srcAddr, dev, APS_STATUS_NOT_SUPPORTED);
		return;
	}

	slot = tcSlotFind(dev);
	haveStored = ss_devKeyPairFind(dev, &stored) == NV_SUCC &&
		     stored.apsLinkKeyType == SS_UNIQUE_LINK_KEY &&
		     ZB_IEEE_ADDR_CMP(stored.device_address, dev);
	if (slot == NULL && !haveStored) {
		sendConfirmKey(ind->srcAddr, dev, APS_STATUS_SECURITY_FAIL);
		return;
	}

	/* The key under negotiation first. */
	if (slot != NULL) {
		ss_keyedHash(slot->keyPair.linkKey, SS_HASH_INPUT_VERIFY, hash);
		if (memcmp(hash, c + 10, CCM_KEY_SIZE) == 0) {
			ss_dev_pair_set_t kp = slot->keyPair;

			kp.keyAttr = SS_VERIFIED_KEY;
			kp.incomingFrameCounter = 0;
			ss_devKeyPairDelete(dev);
			/* No room for the pair: the device must not take the key
			 * as confirmed. */
			if (!ss_devKeyPairStore(&kp)) {
				sendConfirmKey(ind->srcAddr, dev, APS_STATUS_SECURITY_FAIL);
				return;
			}
			memset(&slot->keyPair, 0, sizeof(slot->keyPair));
			sendConfirmKey(ind->srcAddr, dev, APS_STATUS_SUCCESS);
			return;
		}
	}
	/* Then the stored unique pair. */
	if (haveStored) {
		ss_keyedHash(stored.linkKey, SS_HASH_INPUT_VERIFY, hash);
		if (memcmp(hash, c + 10, CCM_KEY_SIZE) == 0) {
			if (stored.keyAttr != SS_VERIFIED_KEY) {
				stored.keyAttr = SS_VERIFIED_KEY;
				stored.incomingFrameCounter = 0;
				ss_devKeyPairDelete(dev);
				ss_devKeyPairSave(&stored);
			}
			sendConfirmKey(ind->srcAddr, dev, APS_STATUS_SUCCESS);
			return;
		}
	}
	sendConfirmKey(ind->srcAddr, dev, APS_STATUS_SECURITY_FAIL);
}

/* ---- network key update and Switch-Key (ss.md 8.9, 8.10) ---------------- */

enum {
	UPD_IDLE,
	UPD_WAIT_SEND,   /* one second after the request */
	UPD_TK_SENT,     /* Transport-Key of the update awaits its confirm */
	UPD_WAIT_SWITCH, /* three seconds after a broadcast Transport-Key */
	UPD_SWITCH_SENT  /* Switch-Key of the update awaits its confirm */
};

static struct {
	uint8_t state;
	uint8_t countdown;
	bool broadcast;
	uint8_t dst[SS_IEEE_LEN];
} _attribute_aligned_(4) s_upd;

/* A Switch-Key requested by the application awaits its confirm. */
static bool s_appSwitch;
static uint8_t s_appSwitchSeq;

/* Alternate network key slot. */
static ss_material_set_t *altSlot(void)
{
	return &ss_ib.nwkSecurMaterialSet[ss_ib.activeSecureMaterialIndex ^ 1];
}

/* The alternate key is set, has the given sequence number and is newer
 * than the active one (ss.md 6.2, 8.9). */
static bool altMatches(uint8_t seq)
{
	ss_material_set_t *alt = altSlot();

	if (ss_allEq(alt->key, 0, CCM_KEY_SIZE) || alt->keySeqNum != seq) {
		return FALSE;
	}
	return (uint8_t)(seq - ss_ib.activeKeySeqNum) >= 1 && (uint8_t)(seq - ss_ib.activeKeySeqNum) <= 127;
}

static void updSendTransportKey(void)
{
	ss_material_set_t *alt = altSlot();
	uint8_t cmd[SS_TK_NWK_LEN];
	uint8_t len;
	uint16_t dst;
	bool ok;

	if (s_upd.broadcast) {
		uint8_t zero[SS_IEEE_LEN];

		memset(zero, 0, sizeof(zero));
		len = buildKey(cmd, SS_STANDARD_NETWORK_KEY, alt->key, alt->keySeqNum, zero);
		ok = ss_cmdSend(SS_SHORT_BROADCAST, NULL, cmd, len, APS_CMD_HANDLE_NWK_KEY,
				SS_TX_NWK);
	} else {
		if (!ss_shortByExt(s_upd.dst, &dst)) {
			s_upd.state = UPD_IDLE;
			return;
		}
		len = buildKey(cmd, SS_STANDARD_NETWORK_KEY, alt->key, alt->keySeqNum, s_upd.dst);
		ok = ss_cmdSend(dst, s_upd.dst, cmd, len, APS_CMD_HANDLE_NWK_KEY,
				SS_TX_APS | SS_TX_NWK | SS_TX_KEYID(SS_KEYID_KEY_TRANSPORT));
	}
	s_upd.state = ok ? UPD_TK_SENT : UPD_IDLE;
}

static void updSendSwitch(void)
{
	uint8_t cmd[SS_SW_LEN_TC];
	bool ok;

	cmd[0] = SS_CMD_SWITCH_KEY;
	cmd[1] = altSlot()->keySeqNum;
	ok = ss_cmdSend(SS_SHORT_BROADCAST, NULL, cmd, SS_SW_LEN_TC, APS_CMD_HANDLE_SWITCH_KEY,
			SS_TX_NWK);
	s_upd.state = ok ? UPD_SWITCH_SENT : UPD_IDLE;
}

/* Network key update by the TC (ss.md 8.10). The key is stored as the
 * alternate; a repeated call with the same key keeps its sequence number. */
uint8_t zb_tcUpdateNwkKey(ss_tcUpdateNwkKey_t *pTcUpdateNwkKey)
{
	ss_material_set_t *alt;

	if (pTcUpdateNwkKey == NULL || s_upd.state != UPD_IDLE || s_appSwitch ||
	    ss_securityModeIsDistributed() || ss_allEq(pTcUpdateNwkKey->key, 0, CCM_KEY_SIZE)) {
		return ZDO_NOT_PERMITTED;
	}
	alt = altSlot();
	/* The same key keeps its number only while that number is still ahead of
	 * the active one: a key used before gets a new one. */
	if (memcmp(alt->key, pTcUpdateNwkKey->key, CCM_KEY_SIZE) != 0 ||
	    !altMatches(alt->keySeqNum)) {
		memcpy(alt->key, pTcUpdateNwkKey->key, CCM_KEY_SIZE);
		alt->keySeqNum = (uint8_t)(ss_ib.activeKeySeqNum + 1);
		alt->keyType = SS_STANDARD_NETWORK_KEY;
		zdo_ssInfoSaveToFlash();
	}
	s_upd.broadcast = ss_allEq(pTcUpdateNwkKey->dstAddr, 0, SS_IEEE_LEN);
	memcpy(s_upd.dst, pTcUpdateNwkKey->dstAddr, SS_IEEE_LEN);
	s_upd.state = UPD_WAIT_SEND;
	s_upd.countdown = 1;
	return ZDO_SUCCESS;
}

/* Switch-Key requested by the application (ss.md 8.9). */
uint8_t zb_apsmeSwitchKeyReq(ss_apsmeSwitchKeyReq_t *pSwitchKeyReq)
{
	uint8_t cmd[SS_SW_LEN_TC];
	uint16_t dst = SS_SHORT_BROADCAST;
	bool broadcast;

	if (pSwitchKeyReq == NULL || s_upd.state != UPD_IDLE || s_appSwitch) {
		return ZDO_NOT_PERMITTED;
	}
	broadcast = ss_allEq(pSwitchKeyReq->dstAddr, 0xff, SS_IEEE_LEN);
	if (!broadcast && !ss_shortByExt(pSwitchKeyReq->dstAddr, &dst)) {
		return ZDO_NOT_PERMITTED;
	}
	cmd[0] = SS_CMD_SWITCH_KEY;
	cmd[1] = pSwitchKeyReq->keySeqNum;
	if (!ss_cmdSend(dst, NULL, cmd, SS_SW_LEN_TC, APS_CMD_HANDLE_SWITCH_KEY, SS_TX_NWK)) {
		return ZDO_NOT_PERMITTED;
	}
	s_appSwitch = TRUE;
	s_appSwitchSeq = pSwitchKeyReq->keySeqNum;
	return ZDO_SUCCESS;
}

/* Remove-Device to the parent of the target (ss.md 8.4). */
uint8_t zb_apsmeRemoveDevReq(ss_apsmeRemoveDeviceReq_t *pRemoveDevReq)
{
	uint8_t cmd[SS_RM_LEN_TC];
	uint16_t parent;

	if (pRemoveDevReq == NULL || !ss_shortByExt(pRemoveDevReq->parentAddr, &parent)) {
		return ZDO_NOT_PERMITTED;
	}
	cmd[0] = SS_CMD_REMOVE_DEVICE;
	memcpy(cmd + 1, pRemoveDevReq->targetExtAddr, SS_IEEE_LEN);
	return ss_cmdSend(parent, pRemoveDevReq->parentAddr, cmd, SS_RM_LEN_TC,
			  APS_CMD_HANDLE_REMOVE_DEVICE,
			  SS_TX_APS | SS_TX_NWK | SS_TX_KEYID(SS_KEYID_DATA))
		       ? ZDO_SUCCESS
		       : ZDO_NOT_PERMITTED;
}

/* Confirms of commands sent with an internal handle (aps.md 5). */
void ss_apsCmdConfirm(uint8_t handle, uint8_t status, uint16_t dstAddr)
{
	if (handle == APS_CMD_HANDLE_NWK_KEY && s_upd.state == UPD_TK_SENT) {
		if (status == APS_STATUS_SUCCESS && s_upd.broadcast) {
			s_upd.state = UPD_WAIT_SWITCH;
			s_upd.countdown = 3;
		} else {
			s_upd.state = UPD_IDLE;
		}
	} else if (handle == APS_CMD_HANDLE_SWITCH_KEY) {
		if (s_upd.state == UPD_SWITCH_SENT) {
			s_upd.state = UPD_IDLE;
			if (status == APS_STATUS_SUCCESS) {
				ss_nwkKeySwitch();
			}
		} else if (s_appSwitch) {
			s_appSwitch = FALSE;
			if (status == APS_STATUS_SUCCESS && dstAddr == SS_SHORT_BROADCAST &&
			    altMatches(s_appSwitchSeq)) {
				ss_nwkKeySwitch();
			}
		}
	}
}

/* One-second service: lifetimes of the keys under negotiation (ss.md 2.4),
 * and the steps of the network key update (ss.md 8.10). */
void ss_secondTick(void)
{
	uint8_t i;

	for (i = 0; i < SS_TC_KEY_PAIR_CACHE_NUM; i++) {
		ss_tc_keyPair_t *s = &g_ssTcKeyPair[i];

		if (s->keyPair.used && s->timeout > 0) {
			s->timeout--;
			if (s->timeout == 0) {
				memset(&s->keyPair, 0, sizeof(s->keyPair));
			}
		}
	}

	if (s_upd.state == UPD_WAIT_SEND) {
		if (--s_upd.countdown == 0) {
			updSendTransportKey();
		}
	} else if (s_upd.state == UPD_WAIT_SWITCH) {
		if (--s_upd.countdown == 0) {
			updSendSwitch();
		}
	}
}

#endif /* ZB_COORDINATOR_ROLE */

/* Confirm of a command sent with an internal handle (aps.md 5). A device has
 * no update to follow; its Verify-Key failure ends with the key timer. */
#if !ZB_COORDINATOR_ROLE
void ss_apsCmdConfirm(uint8_t handle, uint8_t status, uint16_t dstAddr)
{
	(void)handle;
	(void)status;
	(void)dstAddr;
}
#endif

/* ---- requests that a device or a router cannot use ----------------------- */

#if !ZB_ROUTER_ROLE
uint8_t zb_apsmeTransportKeyReq(ss_apsmeTransportKeyReq_t *pTransportKeyReq)
{
	(void)pTransportKeyReq;
	return ZDO_NOT_SUPPORTED;
}
#endif

#if !ZB_COORDINATOR_ROLE
uint8_t zb_apsmeRemoveDevReq(ss_apsmeRemoveDeviceReq_t *pRemoveDevReq)
{
	(void)pRemoveDevReq;
	return ZDO_NOT_SUPPORTED;
}

uint8_t zb_apsmeSwitchKeyReq(ss_apsmeSwitchKeyReq_t *pSwitchKeyReq)
{
	(void)pSwitchKeyReq;
	return ZDO_NOT_SUPPORTED;
}

uint8_t zb_tcUpdateNwkKey(ss_tcUpdateNwkKey_t *pTcUpdateNwkKey)
{
	(void)pTcUpdateNwkKey;
	return ZDO_NOT_SUPPORTED;
}
#endif
