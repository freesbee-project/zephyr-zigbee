/* SPDX-License-Identifier: Apache-2.0 */
/* MAC header parsing and building (mac.md 3.1, 3.3), the header size used by
 * the receive interrupt, and the receive filter (mac.md 4.1). tl_zbMacHdrSize
 * and zb_macDataFilter run in interrupt context: they are in RAM and read
 * nothing beyond the length they are given. */
#include "mac_int.h"

/* Lengths in octets. Frame lengths include the check sequence (mac.md 4.1). */
#define MAC_FILTER_MIN_LEN 5 /* acknowledgement */
#define MAC_FILTER_MAX_LEN ZB_PHY_MAX_PACKET_SIZE
#define MAC_ACK_FRAME_LEN  5
#define MAC_PAN_FIELD_LEN  2
#define MAC_ADDR_RESERVED  1 /* address mode 1 is reserved */
#define MAC_BCAST_SHORT    0xFFFFu

/* Octets of an address of the given mode; zero for none and for reserved.
 * Comparisons rather than a switch: a switch may use a table outside RAM. */
static _attribute_ram_code_ u8 addrLen(u8 mode)
{
	if (mode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		return MAC_SHORT_ADDR_FIELD_LEN;
	}
	if (mode == ZB_ADDR_64BIT_DEV) {
		return MAC_EXT_ADDR_FIELD_LEN;
	}
	return 0;
}

/* Equality of two extended addresses, without a library call. */
static _attribute_ram_code_ bool extAddrEqual(const u8 *a, const u8 *b)
{
	u8 i;

	for (i = 0; i < MAC_EXT_ADDR_FIELD_LEN; i++) {
		if (a[i] != b[i]) {
			return FALSE;
		}
	}
	return TRUE;
}

/* Header length from the frame control field (mac.md 2.1). */
_attribute_ram_code_ u8 tl_zbMacHdrSize(u16 frameCtrl)
{
	u8 dstMode = MAC_FCF_DSTMODE(frameCtrl);
	u8 srcMode = MAC_FCF_SRCMODE(frameCtrl);
	u8 n = MAC_MIN_HDR_LEN;

	if (dstMode != ZB_ADDR_NO_ADDR) {
		n += MAC_PAN_FIELD_LEN + addrLen(dstMode);
	}
	if (srcMode != ZB_ADDR_NO_ADDR) {
		if ((frameCtrl & MAC_FCF_COMPRESS) == 0) {
			n += MAC_PAN_FIELD_LEN;
		}
		n += addrLen(srcMode);
	}
	return n;
}

/* Reads an address of the given mode; returns the octet after it. */
static const u8 *readAddr(tl_zb_addr_t *a, const u8 *p, u8 mode)
{
	if (mode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		a->shortAddr = zbi_get16(p);
	} else if (mode == ZB_ADDR_64BIT_DEV) {
		memcpy(a->extAddr, p, MAC_EXT_ADDR_FIELD_LEN);
	}
	return p + addrLen(mode);
}

bool mac_hdrParse(mac_hdr_t *h, const u8 *frame, u8 len)
{
	u16 fcf;
	u8 n;
	u8 dstMode;
	u8 srcMode;
	bool compressed;
	const u8 *p;

	if (len < MAC_MIN_HDR_LEN) {
		return FALSE;
	}
	fcf = zbi_get16(frame);
	dstMode = MAC_FCF_DSTMODE(fcf);
	srcMode = MAC_FCF_SRCMODE(fcf);
	if (dstMode == MAC_ADDR_RESERVED || srcMode == MAC_ADDR_RESERVED) {
		return FALSE;
	}
	n = tl_zbMacHdrSize(fcf);
	if (len < n) {
		return FALSE;
	}

	memset(h, 0, sizeof(*h));
	h->fcf = fcf;
	h->seq = frame[2];
	h->dstMode = dstMode;
	h->srcMode = srcMode;
	h->len = n;

	compressed = (fcf & MAC_FCF_COMPRESS) != 0;
	p = frame + MAC_MIN_HDR_LEN;
	if (dstMode != ZB_ADDR_NO_ADDR) {
		h->dstPan = zbi_get16(p);
		p = readAddr(&h->dst, p + MAC_PAN_FIELD_LEN, dstMode);
	}
	if (srcMode != ZB_ADDR_NO_ADDR) {
		if (compressed) {
			h->srcPan = h->dstPan;
		} else {
			h->srcPan = zbi_get16(p);
			p += MAC_PAN_FIELD_LEN;
		}
		readAddr(&h->src, p, srcMode);
	}
	if (dstMode == ZB_ADDR_NO_ADDR) {
		h->dstPan = h->srcPan;
	}
	return TRUE;
}

u8 mac_hdrWrite(u8 *out, u16 fcf, u8 seq, u16 dstPan, u16 srcPan, const addr_t *dst)
{
	u8 dstMode = MAC_FCF_DSTMODE(fcf);
	u8 srcMode = MAC_FCF_SRCMODE(fcf);
	u8 *p = zbi_put16(out, fcf);

	*p++ = seq;
	if (dstMode != ZB_ADDR_NO_ADDR) {
		p = zbi_put16(p, dstPan);
		if (dstMode == ZB_ADDR_64BIT_DEV) {
			memcpy(p, dst->addr.extAddr, MAC_EXT_ADDR_FIELD_LEN);
			p += MAC_EXT_ADDR_FIELD_LEN;
		} else {
			p = zbi_put16(p, dst == NULL ? MAC_BCAST_SHORT : dst->addr.shortAddr);
		}
	}
	if (srcMode != ZB_ADDR_NO_ADDR) {
		if ((fcf & MAC_FCF_COMPRESS) == 0) {
			p = zbi_put16(p, srcPan);
		}
		if (srcMode == ZB_ADDR_64BIT_DEV) {
			memcpy(p, g_zbMacPib.extAddress, MAC_EXT_ADDR_FIELD_LEN);
			p += MAC_EXT_ADDR_FIELD_LEN;
		} else {
			p = zbi_put16(p, g_zbMacPib.shortAddress);
		}
	}
	return (u8)(p - out);
}

/* zbi_get16 for the filter, which runs in the radio interrupt from RAM. */
static inline u16 filterGet16(const u8 *p)
{
	return (u16)(p[0] | ((u16)p[1] << 8));
}

/* Receive filter, mac.md 4.1, row by row. Returns the address of the source
 * address field, or NULL. */
_attribute_ram_code_ u8 *zb_macDataFilter(u8 *macPld, u8 len, u8 *needDrop, u8 *ackPkt)
{
	u16 fcf;
	u8 type;
	u8 dstMode;
	u8 srcMode;
	u8 *p;
	u8 *dstPanField = NULL;
	u8 *dstAddrField = NULL;
	u8 *srcPanField = NULL;
	u8 *srcAddrField = NULL;

	/* Length impossible. Nothing is read before this check. */
	if (len < MAC_FILTER_MIN_LEN || len > MAC_FILTER_MAX_LEN) {
		g_sysDiags.phyLengthError++;
		goto drop;
	}

	fcf = filterGet16(macPld);
	type = MAC_FCF_TYPE(fcf);

	/* Acknowledgement: only the one awaited, 5 octets long. */
	if (type == MAC_FRAME_TYPE_ACK) {
		if (len == MAC_ACK_FRAME_LEN && mac_txAckAwaited()) {
			*ackPkt = 1;
			return NULL;
		}
		goto drop;
	}

	if (type > MAC_FRAME_TYPE_COMMAND || (fcf & MAC_FCF_SEC) != 0 ||
	    MAC_FCF_VERSION(fcf) >= 2) {
		goto drop;
	}

	dstMode = MAC_FCF_DSTMODE(fcf);
	srcMode = MAC_FCF_SRCMODE(fcf);
	if (dstMode == MAC_ADDR_RESERVED || srcMode == MAC_ADDR_RESERVED) {
		goto drop;
	}

	/* The header announced by the frame control field, plus the check
	 * sequence, must fit in len. From here on every field lies inside len. */
	if (len < tl_zbMacHdrSize(fcf) + MAC_FCS_FIELD_LEN) {
		goto drop;
	}

	/* Field positions: see mac.md 3.1. */
	p = macPld + MAC_MIN_HDR_LEN;
	if (dstMode != ZB_ADDR_NO_ADDR) {
		dstPanField = p;
		p += MAC_PAN_FIELD_LEN;
		dstAddrField = p;
		p += addrLen(dstMode);
	}
	if (srcMode != ZB_ADDR_NO_ADDR && (fcf & MAC_FCF_COMPRESS) == 0) {
		srcPanField = p;
		p += MAC_PAN_FIELD_LEN;
	}
	if (srcMode != ZB_ADDR_NO_ADDR) {
		srcAddrField = p;
	}

	/* Beacon: no destination, a source, and the low frame control octet 0. */
	if (type == MAC_FRAME_TYPE_BEACON) {
		if (macPld[0] != 0 || dstMode != ZB_ADDR_NO_ADDR || srcMode == ZB_ADDR_NO_ADDR) {
			goto drop;
		}
		return srcAddrField;
	}

	/* Data or command without a destination address. */
	if (dstMode == ZB_ADDR_NO_ADDR) {
#if ZB_COORDINATOR_ROLE
		if (g_zbMacPib.panId != MAC_INVALID_PANID && srcPanField != NULL &&
		    filterGet16(srcPanField) == g_zbMacPib.panId) {
			return srcAddrField;
		}
#else
		(void)srcPanField;
#endif
		goto drop;
	}

	/* Destination PAN: 0xFFFF or ours. */
	{
		u16 dstPan = filterGet16(dstPanField);

		if (dstPan != MAC_BCAST_SHORT && dstPan != g_zbMacPib.panId) {
			goto drop;
		}
	}

	/* Destination address: 0xFFFF or ours, or our extended address. */
	if (dstMode == ZB_ADDR_16BIT_DEV_OR_BROADCAST) {
		u16 dst = filterGet16(dstAddrField);

		if (dst != MAC_BCAST_SHORT && dst != g_zbMacPib.shortAddress) {
			goto drop;
		}
	} else if (!extAddrEqual(dstAddrField, g_zbMacPib.extAddress)) {
		goto drop;
	}

	return srcAddrField;
drop:
	*needDrop = 1;
	return NULL;
}
