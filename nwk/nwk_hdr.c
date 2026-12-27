/* SPDX-License-Identifier: Apache-2.0 */
/* NWK header: parse and build (nwk-frames.md 1, R22 3.3.1).
 *
 * Multi-octet fields are little-endian. The frame control, multicast control
 * and command options are packed and unpacked from their bit positions, not
 * by the layout of the bit-field structures. */
#include "nwk_int.h"

/* Octets of the fixed part after the frame control: destination, source,
 * radius and sequence number. */
#define NWK_HDR_FIXED_LEN 6

static uint16_t frameCtrlPack(const nwkFrameCtrl_t *c)
{
	return (uint16_t)(c->frameType | (c->protocolVer << 2) | (c->discRoute << 6) |
		     (c->multicastFlg << 8) | (c->security << 9) | (c->srcRoute << 10) |
		     (c->dstIEEEAddr << 11) | (c->srcIEEEAddr << 12) | (c->endDevInitiator << 13) |
		     ((uint16_t)c->reserved << 14)); /* int may be 16 bits */
}

static void frameCtrlUnpack(nwkFrameCtrl_t *c, uint16_t v)
{
	c->frameType = v & 0x03;
	c->protocolVer = (v >> 2) & 0x0f;
	c->discRoute = (v >> 6) & 0x03;
	c->multicastFlg = (v >> 8) & 0x01;
	c->security = (v >> 9) & 0x01;
	c->srcRoute = (v >> 10) & 0x01;
	c->dstIEEEAddr = (v >> 11) & 0x01;
	c->srcIEEEAddr = (v >> 12) & 0x01;
	c->endDevInitiator = (v >> 13) & 0x01;
	c->reserved = (v >> 14) & 0x03;
}

static uint8_t mcastPack(const nwkMcastCtrl_t *m)
{
	return (uint8_t)(m->multicastMode | (m->nonmemberRadius << 2) | (m->maxNonmemberRadius << 5));
}

static void mcastUnpack(nwkMcastCtrl_t *m, uint8_t v)
{
	m->multicastMode = v & 0x03;
	m->nonmemberRadius = (v >> 2) & 0x07;
	m->maxNonmemberRadius = (v >> 5) & 0x07;
}

uint8_t getNwkHdrSize(nwk_hdr_t *pNwkHdr)
{
	const nwkFrameCtrl_t *c = &pNwkHdr->frameControl;
	unsigned int n;

	/* An inter-PAN frame has the frame control only. */
	if (c->frameType == FRAME_TYPE_INTERPAN) {
		return 2;
	}
	n = 2 + NWK_HDR_FIXED_LEN;
	if (c->dstIEEEAddr) {
		n += sizeof(extAddr_t);
	}
	if (c->srcIEEEAddr) {
		n += sizeof(extAddr_t);
	}
	if (c->multicastFlg) {
		n += 1;
	}
	if (c->srcRoute) {
		n += 2 + 2u * pNwkHdr->srcRouteSubframe.relayCnt;
	}
	if (c->security) {
		n += SS_NWK_AUX_LEN;
	}
	/* A frame is at most NWK_MAX_FRAME octets long; a larger header is
	 * not one. 0 reports it. */
	if (n > NWK_MAX_FRAME) {
		return 0;
	}
	return (uint8_t)n;
}

/* The frame is not checked for length here: nwkHdrParse has no length
 * argument. The caller must make sure that the frame holds at least the
 * header it describes (nwk-frames.md 1.2). The result is 0 when the header
 * would be longer than NWK_MAX_FRAME, and then nothing else is trusted. */
uint8_t nwkHdrParse(nwk_hdr_t *pNwkHdr, uint8_t *msdu)
{
	const nwkFrameCtrl_t *c;
	uint8_t *p = msdu;
	unsigned int n;

	frameCtrlUnpack(&pNwkHdr->frameControl, zbi_get16(p));
	p += 2;
	c = &pNwkHdr->frameControl;
	if (c->frameType == FRAME_TYPE_INTERPAN) {
		pNwkHdr->frameHdrLen = 2;
		return 2;
	}

	pNwkHdr->dstAddr = zbi_get16(p);
	pNwkHdr->srcAddr = zbi_get16(p + 2);
	pNwkHdr->radius = p[4];
	pNwkHdr->seqNum = p[5];
	p += NWK_HDR_FIXED_LEN;

	if (c->dstIEEEAddr) {
		memcpy(pNwkHdr->dstIeeeAddr, p, sizeof(extAddr_t));
		p += sizeof(extAddr_t);
	}
	if (c->srcIEEEAddr) {
		memcpy(pNwkHdr->srcIeeeAddr, p, sizeof(extAddr_t));
		p += sizeof(extAddr_t);
	}
	if (c->multicastFlg) {
		mcastUnpack(&pNwkHdr->mcastControl, p[0]);
		p += 1;
	}
	if (c->srcRoute) {
		pNwkHdr->srcRouteSubframe.relayCnt = p[0];
		pNwkHdr->srcRouteSubframe.relayIdx = p[1];
		pNwkHdr->srcRouteSubframe.relayList = p + 2;
		p += 2 + 2u * p[0];
	}
	if (c->security) {
		p += SS_NWK_AUX_LEN;
	}

	n = (unsigned int)(p - msdu);
	if (n > NWK_MAX_FRAME) {
		pNwkHdr->frameHdrLen = 0;
		return 0;
	}
	pNwkHdr->frameHdrLen = (uint8_t)n;
	return (uint8_t)n;
}

/* Writes the header as it is, without the auxiliary header. Absent fields are
 * not read from the structure. */
uint8_t *nwkHdrBuilder(uint8_t *buf, nwk_hdr_t *pNwkHdr)
{
	const nwkFrameCtrl_t *c = &pNwkHdr->frameControl;
	uint8_t *p = buf;

	p = zbi_put16(p, frameCtrlPack(c));
	if (c->frameType == FRAME_TYPE_INTERPAN) {
		return p;
	}

	p = zbi_put16(p, pNwkHdr->dstAddr);
	p = zbi_put16(p, pNwkHdr->srcAddr);
	*p++ = pNwkHdr->radius;
	*p++ = pNwkHdr->seqNum;

	if (c->dstIEEEAddr) {
		memcpy(p, pNwkHdr->dstIeeeAddr, sizeof(extAddr_t));
		p += sizeof(extAddr_t);
	}
	if (c->srcIEEEAddr) {
		memcpy(p, pNwkHdr->srcIeeeAddr, sizeof(extAddr_t));
		p += sizeof(extAddr_t);
	}
	if (c->multicastFlg) {
		*p++ = mcastPack(&pNwkHdr->mcastControl);
	}
	if (c->srcRoute) {
		*p++ = pNwkHdr->srcRouteSubframe.relayCnt;
		*p++ = pNwkHdr->srcRouteSubframe.relayIdx;
		if (pNwkHdr->srcRouteSubframe.relayCnt != 0) {
			memcpy(p, pNwkHdr->srcRouteSubframe.relayList,
			       2u * pNwkHdr->srcRouteSubframe.relayCnt);
		}
		p += 2u * pNwkHdr->srcRouteSubframe.relayCnt;
	}
	return p;
}
