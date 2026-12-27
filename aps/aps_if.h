/* SPDX-License-Identifier: Apache-2.0 */
/* What APS offers the security service beyond the SDK headers. */
#ifndef APS_IF_H
#define APS_IF_H

#include "zbi.h"
#include "ss_if.h"

typedef struct {
	const uint8_t *cmd;    /* command identifier first */
	uint16_t dstAddr;      /* short, unicast or broadcast */
	addrExt_t dstExt; /* needed when apsSecure; else ignored */
	uint8_t len;
	uint8_t handle; /* aps_handle_e */
	bool apsSecure;
	uint8_t keyId; /* SS_KEYID_* when apsSecure */
	bool nwkSecure;
	bool ackRequest;
	bool noRouteDiscovery;
	uint8_t radius; /* 0: NWK default */
} _attribute_aligned_(4) aps_cmdReq_t;

/* Build the APS command frame of req into out; returns its length, 0 when it
 * cannot be secured. out holds at least 2 + SS_APS_AUX_MAX + len + 4 octets.
 * Used directly for the inner frame of a Tunnel. */
uint8_t aps_cmdFrameBuild(uint8_t *out, const aps_cmdReq_t *req);

/* Send a command. APS takes its own buffer; req and cmd stay the caller's.
 * The result arrives by ss_apsCmdConfirm(handle) for the handles listed in
 * aps.md 5. FALSE: not accepted, no confirm will come. */
bool aps_cmdSend(const aps_cmdReq_t *req);

/* Send an APDU another device built (Tunnel, relayed keys): unchanged,
 * without NWK security, radius 1. */
bool aps_relaySend(uint16_t dstAddr, const uint8_t *apdu, uint8_t len, uint8_t handle);

/* ZDO got a NWK_addr_rsp (payload from the sequence number): sends what
 * waited for the address. FALSE: nothing waited. */
bool aps_nwkAddrRspReceived(const uint8_t *zdp, uint8_t len);

/* Event-buffer form of an indication (aps.md 8.2): ind, the 16-bit ASDU
 * length, then len octets of ASDU, which ind->asdu points to. Sets the length
 * and pointer of ind and copies it in; asdu may be NULL. NULL: no buffer. */
uint8_t *aps_evInd(aps_data_ind_t *ind, const uint8_t *asdu, uint16_t len);

#endif /* APS_IF_H */
