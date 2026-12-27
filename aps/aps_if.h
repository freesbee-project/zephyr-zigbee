/* SPDX-License-Identifier: Apache-2.0 */
/* What APS offers the security service beyond the SDK headers. */
#ifndef APS_IF_H
#define APS_IF_H

#include "zbi.h"
#include "ss_if.h"

typedef struct {
	const u8 *cmd;    /* command identifier first */
	u16 dstAddr;      /* short, unicast or broadcast */
	addrExt_t dstExt; /* needed when apsSecure; else ignored */
	u8 len;
	u8 handle; /* aps_handle_e */
	bool apsSecure;
	u8 keyId; /* SS_KEYID_* when apsSecure */
	bool nwkSecure;
	bool ackRequest;
	bool noRouteDiscovery;
	u8 radius; /* 0: NWK default */
} _attribute_aligned_(4) aps_cmdReq_t;

/* Build the APS command frame of req into out; returns its length, 0 when it
 * cannot be secured. out holds at least 2 + SS_APS_AUX_MAX + len + 4 octets.
 * Used directly for the inner frame of a Tunnel. */
u8 aps_cmdFrameBuild(u8 *out, const aps_cmdReq_t *req);

/* Send a command. APS takes its own buffer; req and cmd stay the caller's.
 * The result arrives by ss_apsCmdConfirm(handle) for the handles listed in
 * aps.md 5. FALSE: not accepted, no confirm will come. */
bool aps_cmdSend(const aps_cmdReq_t *req);

/* Send an APDU another device built (Tunnel, relayed keys): unchanged,
 * without NWK security, radius 1. */
bool aps_relaySend(u16 dstAddr, const u8 *apdu, u8 len, u8 handle);

/* ZDO got a NWK_addr_rsp (payload from the sequence number): sends what
 * waited for the address. FALSE: nothing waited. */
bool aps_nwkAddrRspReceived(const u8 *zdp, u8 len);

/* Event-buffer form of an indication (aps.md 8.2): ind, the 16-bit ASDU
 * length, then len octets of ASDU, which ind->asdu points to. Sets the length
 * and pointer of ind and copies it in; asdu may be NULL. NULL: no buffer. */
u8 *aps_evInd(aps_data_ind_t *ind, const u8 *asdu, u16 len);

#endif /* APS_IF_H */
