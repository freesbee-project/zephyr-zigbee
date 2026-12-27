/* SPDX-License-Identifier: Apache-2.0 */
/* Green Power security (gp.md 8): CCM* over a received GPDF and the protection
 * of a GPD key with the Trust Center link key. The block cipher and CCM*
 * transformations are those of ss_ccm.c (aes_ccm*). Keys are always
 * arguments; no key constant is defined here. Roles R and C only.
 *
 * Who defines what: gpCcmStar and gpdKeyWithTCLK. */
#include "zbi.h"
#include "gp_sec.h"

#if ZB_ROUTER_ROLE

#define GP_SEC_MIC_LEN   4
#define GP_NONCE_LEN     13
#define GP_HDR_MAX       10   /* frame control, extension, SrcID, counter */
#define GP_L2_ASDU_MAX   116  /* no GPDF carries more */
#define GP_SEC_CTRL      0x05 /* security control of a received frame */
#define GP_SEC_CTRL_IEEE 0xC5 /* security control of a key sent to a GPD */

/* Source address octets of the nonce: SrcID twice, or the IEEE address. */
static void gpSrcAddr8(uint8_t appId, gpdId_t gpdId, uint8_t *src8)
{
	if (appId == GP_APP_ID_SRC_ID) {
		zbi_put32(src8, gpdId.srcId);
		zbi_put32(src8 + 4, gpdId.srcId);
	} else {
		memcpy(src8, gpdId.gpdIeeeAddr, 8);
	}
}

static void gpNonceBuild(uint8_t *nonce, const uint8_t *src8, const uint8_t *ctr4, uint8_t ctrl)
{
	memcpy(nonce, src8, 8);
	memcpy(nonce + 8, ctr4, 4);
	nonce[12] = ctrl;
}

/* The low four octets of the GPD identifier: SrcID, or of the IEEE address. */
static void gpLow4(uint8_t appId, gpdId_t gpdId, uint8_t *out)
{
	if (appId == GP_APP_ID_SRC_ID) {
		zbi_put32(out, gpdId.srcId);
	} else {
		memcpy(out, gpdId.gpdIeeeAddr, 4);
	}
}

static uint8_t gpFcOctet(gp_nwkHdrFrameCtrl_t fc)
{
	uint8_t v;

	memcpy(&v, &fc, sizeof v);
	return v;
}

static uint8_t gpExtOctet(gp_extNwkFrameCtrl_t ext)
{
	uint8_t v;

	memcpy(&v, &ext, sizeof v);
	return v;
}

/* Verifies and, for level 3, decrypts a received GPDF. mic is the MIC of the
 * frame as received. On failure the payload is left as received. */
uint8_t gpCcmStar(uint8_t appId, gpdId_t gpdId, uint8_t gpdfSecKey, uint8_t gpdfSecLevel, uint8_t endpoint,
	     uint32_t secFrameCounter, uint8_t gpdAsduLen, uint8_t *gpdAsdu, bool autoComm, bool rxAfterTx,
	     uint32_t mic, uint8_t *pKey)
{
	gp_nwkHdrFrameCtrl_t fc;
	gp_extNwkFrameCtrl_t ext;
	uint8_t hdr[GP_HDR_MAX];
	uint8_t hl = 0;
	uint8_t nonce[GP_NONCE_LEN];
	uint8_t src8[8];
	uint8_t ctr[4];
	uint8_t micBuf[GP_SEC_MIC_LEN];

	if (gpdfSecLevel == GP_SEC_LEVEL_NO_SECURITY) {
		return SUCCESS;
	}
	if (gpdfSecLevel != GP_SEC_LEVEL_4BFC_4BMIC &&
	    gpdfSecLevel != GP_SEC_LEVEL_4BFC_4BMIC_ENCRYPTION) {
		return FAILURE;
	}
	if ((appId != GP_APP_ID_SRC_ID && appId != GP_APP_ID_GPD) || gpdAsdu == NULL ||
	    gpdAsduLen == 0) {
		return FAILURE;
	}

	/* Authenticated header: a data frame with extension, direction 0. */
	fc = gpNwkHdrFrameCtrlBuild(GP_NWK_FRAME_TYPE_DATA, autoComm, appId, gpdfSecLevel,
				    gpdfSecKey, rxAfterTx, FALSE, &ext);
	hdr[hl++] = gpFcOctet(fc);
	hdr[hl++] = gpExtOctet(ext);
	if (appId == GP_APP_ID_SRC_ID) {
		zbi_put32(hdr + hl, gpdId.srcId);
		hl += 4;
	} else {
		hdr[hl++] = endpoint;
	}
	zbi_put32(hdr + hl, secFrameCounter);
	hl += 4;

	gpSrcAddr8(appId, gpdId, src8);
	zbi_put32(ctr, secFrameCounter);
	gpNonceBuild(nonce, src8, ctr, GP_SEC_CTRL);
	zbi_put32(micBuf, mic);

	if (gpdfSecLevel == GP_SEC_LEVEL_4BFC_4BMIC) {
		/* Authentication only: the payload belongs to the authenticated
		 * octets and there is no message. The MIC is sent encrypted. */
		uint8_t a[GP_HDR_MAX + GP_L2_ASDU_MAX];
		uint8_t none = 0;

		if (gpdAsduLen > GP_L2_ASDU_MAX) {
			return FAILURE;
		}
		memcpy(a, hdr, hl);
		memcpy(a + hl, gpdAsdu, gpdAsduLen);
		aes_ccmDecTran(GP_SEC_MIC_LEN, pKey, nonce, &none, 0, NULL, 0, micBuf);
		return (aes_ccmDecAuthTran(GP_SEC_MIC_LEN, pKey, nonce, &none, 0, a,
					   (uint8_t)(hl + gpdAsduLen), micBuf) == 0)
			       ? SUCCESS
			       : FAILURE;
	}

	/* Level 3: decrypt (the MIC field becomes the tag), then verify over the
	 * plaintext. */
	aes_ccmDecTran(GP_SEC_MIC_LEN, pKey, nonce, gpdAsdu, gpdAsduLen, NULL, 0, micBuf);
	if (aes_ccmDecAuthTran(GP_SEC_MIC_LEN, pKey, nonce, gpdAsdu, gpdAsduLen, hdr, hl, micBuf) !=
	    0) {
		/* Encrypting again with the same nonce restores the payload. */
		aes_ccmEncTran(GP_SEC_MIC_LEN, pKey, nonce, gpdAsdu, gpdAsduLen, NULL, 0, micBuf);
		return FAILURE;
	}
	return SUCCESS;
}

/* Protects a GPD key (16 octets) with the Trust Center link key, in place.
 * enOrDecrypt TRUE: the key goes to the GPD and mic is output; FALSE: the key
 * comes from the GPD, mic is its input and is verified (gp.md 8). */
uint8_t gpdKeyWithTCLK(uint8_t appId, gpdId_t gpdId, uint8_t dataLen, uint8_t *pData, uint32_t frameCounter, uint8_t *mic,
		  uint8_t *pKey, bool enOrDecrypt)
{
	uint8_t aStr[4];
	uint8_t nonce[GP_NONCE_LEN];
	uint8_t src8[8];
	uint8_t ctr[4];

	if ((appId != GP_APP_ID_SRC_ID && appId != GP_APP_ID_GPD) || pData == NULL || mic == NULL) {
		return FAILURE;
	}
	gpLow4(appId, gpdId, aStr);
	gpSrcAddr8(appId, gpdId, src8);

	if (enOrDecrypt) {
		if (appId == GP_APP_ID_SRC_ID) {
			/* Octets 0-3 zero, 4-7 the SrcID. */
			memset(src8, 0, 4);
			zbi_put32(src8 + 4, gpdId.srcId);
			zbi_put32(ctr, frameCounter);
			gpNonceBuild(nonce, src8, ctr, GP_SEC_CTRL);
		} else {
			memcpy(src8, gpdId.gpdIeeeAddr, 8);
			zbi_put32(ctr, frameCounter);
			gpNonceBuild(nonce, src8, ctr, GP_SEC_CTRL_IEEE);
		}
		aes_ccmAuthTran(GP_SEC_MIC_LEN, pKey, nonce, pData, dataLen, aStr, sizeof aStr,
				mic);
		aes_ccmEncTran(GP_SEC_MIC_LEN, pKey, nonce, pData, dataLen, aStr, sizeof aStr, mic);
		return SUCCESS;
	}

	/* Decrypt: the frame counter is the four octets of the GPD identifier. */
	gpNonceBuild(nonce, src8, aStr, GP_SEC_CTRL);
	aes_ccmDecTran(GP_SEC_MIC_LEN, pKey, nonce, pData, dataLen, NULL, 0, mic);
	if (aes_ccmDecAuthTran(GP_SEC_MIC_LEN, pKey, nonce, pData, dataLen, aStr, sizeof aStr,
			       mic) != 0) {
		/* Encrypting again with the same nonce restores the key as received. */
		aes_ccmEncTran(GP_SEC_MIC_LEN, pKey, nonce, pData, dataLen, NULL, 0, ctr);
		return FAILURE;
	}
	return SUCCESS;
}

#endif /* ZB_ROUTER_ROLE */
