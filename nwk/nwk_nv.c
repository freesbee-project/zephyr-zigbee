/* SPDX-License-Identifier: Apache-2.0 */
/* Persistent NWK records in NV_MODULE_ADDRESS_TABLE (nwk-tables.md 4): the
 * neighbour records of the parent and of end device children, the end device
 * timeouts (router role) and the binding records of addresses, plus the restore
 * of the neighbour table at start-up. Who defines what: see nwk_int.h.
 *
 * Records are found by index. Each record is looked up by reading every index
 * of both sectors; an index without a valid record gives a status other than
 * NV_SUCC. Writes append a record (single FALSE); a record that is replaced or
 * removed is deleted by its index before the new one is written, so no index
 * is used after a write. */
#include "zbi.h"
#include "nwk_int.h"
#include "nwk_neighbor.h"
#include "nwk_addr_map.h"
#include "drv_nv.h"
#include "zbi_nv.h"
#include "ev_buffer.h"

#define NV_MOD     NV_MODULE_ADDRESS_TABLE
#define NV_IDX_NUM ((u16)MODULE_IDX_NUM(NV_MODULE_ADDRESS_TABLE))

/* Record sizes (nwk-tables.md 4.1 to 4.3). */
#define NB_REC_LEN   12 /* neighbour: short, extended, depth, flags */
#define ED_REC_LEN   12 /* end device timeout: timeout, extended */
#define BIND_REC_LEN 10 /* binding: mask, extended */
#define NB_REC_MAX   12

/* Neighbour record, octet 11. */
#define NB_FLAG_RX       0x01
#define NB_DEVTYPE_SHIFT 1
#define NB_REL_SHIFT     4
/* Bit 7 carries nothing: existing builds write 0, and it is ignored on read. */
#define NB_FLAGS_MASK    0x7F

typedef bool (*nvMatch_t)(const u8 *rec, const void *key);

/* ---- record layout ------------------------------------------------------ */

static void nbPack(u8 *r, u16 shortAddr, const u8 *ext, u8 depth, u8 rxIdle, u8 devType, u8 rel)
{
	zbi_put16(r, shortAddr);
	memcpy(r + 2, ext, EXT_ADDR_LEN);
	r[10] = depth;
	r[11] = (u8)((rxIdle ? NB_FLAG_RX : 0) | ((devType & 0x07) << NB_DEVTYPE_SHIFT) |
		     ((rel & 0x07) << NB_REL_SHIFT));
}

/* Record of a neighbour table entry; rel is the relationship to store. */
static void nbFromEntry(const tl_zb_normal_neighbor_entry_t *e, u8 rel, u8 *rec)
{
	addrExt_t ext;
	u16 shortAddr = nwk_nbShort(e);

	nwk_nbExt(e, ext);
	nbPack(rec, shortAddr, ext, e->depth, e->rxOnWhileIdle, e->deviceType, rel);
}

/* ---- matchers: each gets a record read from NV and the key ------------- */

static u8 nbRel(const u8 *rec)
{
	return (rec[11] >> NB_REL_SHIFT) & 0x07;
}

static bool mNbIdentical(const u8 *rec, const void *key)
{
	const u8 *k = (const u8 *)key;

	return memcmp(rec, k, NB_REC_LEN - 1) == 0 && ((rec[11] ^ k[11]) & NB_FLAGS_MASK) == 0;
}

/* Shares the extended or the short address with the key record. */
static bool mNbShares(const u8 *rec, const void *key)
{
	const u8 *k = (const u8 *)key;

	return zbi_get16(rec) == zbi_get16(k) || ZB_IEEE_ADDR_CMP(rec + 2, k + 2);
}

static bool mNbParent(const u8 *rec, const void *key)
{
	(void)key;
	return nbRel(rec) == NEIGHBOR_IS_PARENT;
}

static bool mNbOtherParent(const u8 *rec, const void *key)
{
	return mNbParent(rec, NULL) && !mNbIdentical(rec, key);
}

/* Key: zb_addrForNeighbor_t (extended address and relationship). */
static bool mNbExtRel(const u8 *rec, const void *key)
{
	const zb_addrForNeighbor_t *k = (const zb_addrForNeighbor_t *)key;

	return ZB_IEEE_ADDR_CMP(rec + 2, k->extAddr) && nbRel(rec) == k->relationship;
}

static bool mEdExt(const u8 *rec, const void *key)
{
	return ZB_IEEE_ADDR_CMP(rec + 4, key);
}

static bool mBdExt(const u8 *rec, const void *key)
{
	return ZB_IEEE_ADDR_CMP(rec + 2, key);
}

/* ---- NV access ---------------------------------------------------------- */

/* First valid record of item for which match holds. */
static bool nvFind(u8 item, u16 len, nvMatch_t match, const void *key, u8 *rec, u8 *sect, u16 *idx)
{
	u8 s;
	u8 end;
	u16 i;

	zbi_nvSectors(NV_MOD, item, len, &s, &end);
	for (; s < end; s++) {
		for (i = 0; i < NV_IDX_NUM; i++) {
			if (nv_flashReadByIndex(NV_MOD, item, s, i, len, rec) == NV_SUCC &&
			    match(rec, key)) {
				*sect = s;
				*idx = i;
				return true;
			}
		}
	}
	return false;
}

/* Deletes every matching record. A failed delete stops, so the loop ends. */
static void nvDeleteWhere(u8 item, u16 len, nvMatch_t match, const void *key)
{
	u8 rec[NB_REC_MAX];
	u8 sect;
	u16 idx;

	while (nvFind(item, len, match, key, rec, &sect, &idx)) {
		if (nv_itemDeleteByIndex(NV_MOD, item, sect, idx) != NV_SUCC) {
			return;
		}
	}
}

static nv_sts_t nvWrite(u8 item, const u8 *rec, u16 len)
{
	u8 buf[NB_REC_MAX];

	memcpy(buf, rec, len);
	return nv_flashWriteNew(0, NV_MOD, item, len, buf);
}

/* Stores one neighbour record unless an identical one exists. Records that
 * share an address with it are removed first. TRUE when the record is in NV. */
static bool nwkRecordStore(const u8 *rec)
{
	u8 tmp[NB_REC_MAX];
	u8 sect;
	u16 idx;

	if (ZB_IEEE_ADDR_IS_ZERO(rec + 2) || ZB_IEEE_ADDR_IS_INVALID(rec + 2)) {
		return false;
	}
	if (nvFind(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, mNbIdentical, rec, tmp, &sect, &idx)) {
		return true;
	}
	nvDeleteWhere(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, mNbShares, rec);
	return nvWrite(NV_ITEM_ADDRESS_FOR_NEIGHBOR, rec, NB_REC_LEN) == NV_SUCC;
}

/* ---- end device timeout default ---------------------------------------- */

/* Seconds of endDevTimeoutDefault; an invalid enum takes the NWK default. */
static u32 edTimeoutDefault(void)
{
	u8 e = g_zbNIB.endDevTimeoutDefault;

	if (e > REQTIMEOUTENUM_16384_MINUTES) {
		e = NWK_ENDDEV_TIMEOUT_DEFAULT;
	}
	return (u32)REQUESTED_TIMEOUT_VALUE_GET(e);
}

/* ---- restore (nwk-tables.md 4.4) ---------------------------------------- */

/* One neighbour record: validated, then re-created in the address map and the
 * neighbour table. Only the first valid parent record is used. */
static bool nbRestoreOne(const u8 *rec, const void *arg)
{
	bool *parentDone = (bool *)arg;
	tl_zb_normal_neighbor_entry_t e;
	u16 shortAddr = zbi_get16(rec);
	addrExt_t ext;
	u8 depth = rec[10];
	u8 devType = (rec[11] >> NB_DEVTYPE_SHIFT) & 0x07;
	u8 rel = nbRel(rec);
	u16 ref = 0;
	u16 idx = 0;
	bool existed;

	memcpy(ext, rec + 2, EXT_ADDR_LEN);
	if (depth > NWK_MAX_DEPTH) {
		return false;
	}
	if (ZB_IEEE_ADDR_IS_ZERO(ext) || ZB_IEEE_ADDR_IS_INVALID(ext)) {
		return false;
	}
	if (rel == NEIGHBOR_IS_PARENT) {
		if (*parentDone || !ZBI_IS_UNICAST(shortAddr) ||
		    (devType != NWK_DEVICE_TYPE_COORDINATOR && devType != NWK_DEVICE_TYPE_ROUTER)) {
			return false;
		}
	} else if (rel == NEIGHBOR_IS_CHILD) {
		if (devType != NWK_DEVICE_TYPE_ED || shortAddr == 0 || !ZBI_IS_UNICAST(shortAddr)) {
			return false;
		}
	} else {
		return false;
	}

	existed = tl_idxByExtAddr(&idx, ext) == 0;
	if (tl_zbNwkAddrMapAdd(shortAddr, ext, &ref) != NWK_STATUS_SUCCESS) {
		return false;
	}

	memset(&e, 0, sizeof(e));
	e.addrmapIdx = ref;
	e.relationship = rel;
	e.deviceType = devType;
	e.rxOnWhileIdle = rec[11] & NB_FLAG_RX;
	e.depth = depth;
	if (rel == NEIGHBOR_IS_CHILD) {
		e.devTimeout = edTimeoutDefault();
		e.timeoutCnt = e.devTimeout;
	}
	if (tl_zbNeighborTableUpdate(&e, 0) == NULL) {
		if (!existed) {
			tl_zbNwkAddrMapDelete(ref);
		}
		return false;
	}
	if (rel == NEIGHBOR_IS_PARENT) {
		*parentDone = true;
	}
	return false;
}

#if ZB_ROUTER_ROLE
static bool edTimeoutRestoreOne(const u8 *rec, const void *key)
{
	u32 t = zbi_get32(rec);
	tl_zb_normal_neighbor_entry_t *e;

	if (t == 0 || t > (u32)REQUESTED_TIMEOUT_VALUE_GET(REQTIMEOUTENUM_16384_MINUTES) ||
	    ZB_IEEE_ADDR_IS_ZERO(rec + 4) || ZB_IEEE_ADDR_IS_INVALID(rec + 4)) {
		return false;
	}
	e = nwk_neTblGetByExtAddr((u8 *)rec + 4);
	if (e != NULL && e->relationship == NEIGHBOR_IS_CHILD &&
	    e->deviceType == NWK_DEVICE_TYPE_ED) {
		e->devTimeout = t;
		e->timeoutCnt = t;
	}
	return false;
}
#endif

static void nvVisit(u8 item, u16 len, nvMatch_t visit, const void *arg)
{
	u8 rec[NB_REC_MAX];
	u8 sect;
	u16 idx;

	(void)nvFind(item, len, visit, arg, rec, &sect, &idx);
}

void nwk_nvRestore(void)
{
	bool parentDone = false;

	nvVisit(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, nbRestoreOne, &parentDone);
#if ZB_ROUTER_ROLE
	nvVisit(NV_ITEM_ED_TIMEOUT, ED_REC_LEN, edTimeoutRestoreOne, NULL);
#endif
}

/* ---- neighbour records -------------------------------------------------- */

void nwk_neighborStore(const tl_zb_normal_neighbor_entry_t *e)
{
	u8 rec[NB_REC_MAX];

	if (e->relationship == NEIGHBOR_IS_PARENT) {
		nbFromEntry(e, NEIGHBOR_IS_PARENT, rec);
	} else if (e->relationship == NEIGHBOR_IS_CHILD && e->deviceType == NWK_DEVICE_TYPE_ED) {
		nbFromEntry(e, NEIGHBOR_IS_CHILD, rec);
	} else {
		/* Routers are not stored. */
		return;
	}
	nwkRecordStore(rec);
}

void nwk_nodeAddrInfoStore(void *arg)
{
	zb_addrForNeighbor_t *a = (zb_addrForNeighbor_t *)arg;
	u8 rec[NB_REC_MAX];

	nbPack(rec, a->shortAddr, a->extAddr, a->depth, a->rxOnWhileIdle, a->deviceType,
	       a->relationship);
	ev_buf_free(arg);
	nwkRecordStore(rec);
}

s32 nwk_nodeAddrInfoDelete(zb_addrForNeighbor_t *pAddrNv)
{
	u8 rec[NB_REC_MAX];
	u8 sect;
	u16 idx;
	s32 ret = NV_ITEM_NOT_FOUND;

	if (nvFind(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, mNbExtRel, pAddrNv, rec, &sect,
		   &idx) &&
	    nv_itemDeleteByIndex(NV_MOD, NV_ITEM_ADDRESS_FOR_NEIGHBOR, sect, idx) == NV_SUCC) {
		ret = 0;
	}
#if ZB_ROUTER_ROLE
	if (pAddrNv->deviceType == NWK_DEVICE_TYPE_ED) {
		nvDeleteWhere(NV_ITEM_ED_TIMEOUT, ED_REC_LEN, mEdExt, pAddrNv->extAddr);
	}
#endif
	return ret;
}

s32 nwk_parentNodeInfoStore(void)
{
	tl_zb_normal_neighbor_entry_t *p = nwk_parentGet();
	u8 rec[NB_REC_MAX];

	if (p != NULL) {
		nbFromEntry(p, NEIGHBOR_IS_PARENT, rec);
		/* The old parent is removed only once the new one is stored. */
		if (nwkRecordStore(rec)) {
			nvDeleteWhere(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, mNbOtherParent,
				      rec);
		}
	} else {
		nvDeleteWhere(NV_ITEM_ADDRESS_FOR_NEIGHBOR, NB_REC_LEN, mNbParent, NULL);
	}
	/* -1 lets it serve as a one-shot timer callback. */
	return -1;
}

/* ---- end device timeout records ---------------------------------------- */

void nwk_edTimeoutStore(const u8 *extAddr, u32 timeout)
{
	u8 rec[NB_REC_MAX];
	u8 cur[NB_REC_MAX];
	u8 sect;
	u16 idx;

	if (ZB_IEEE_ADDR_IS_ZERO(extAddr) || ZB_IEEE_ADDR_IS_INVALID(extAddr)) {
		return;
	}
	if (nvFind(NV_ITEM_ED_TIMEOUT, ED_REC_LEN, mEdExt, extAddr, cur, &sect, &idx) &&
	    zbi_get32(cur) == timeout) {
		return;
	}
	nvDeleteWhere(NV_ITEM_ED_TIMEOUT, ED_REC_LEN, mEdExt, extAddr);
	zbi_put32(rec, timeout);
	memcpy(rec + 4, extAddr, EXT_ADDR_LEN);
	nvWrite(NV_ITEM_ED_TIMEOUT, rec, ED_REC_LEN);
}

/* ---- binding records --------------------------------------------------- */

s32 nwk_bindAddrInfoUpdate(zb_addrForBind_t *pAddrNv)
{
	u8 rec[NB_REC_MAX];
	u8 sect;
	u16 idx;
	bool found;
	nv_sts_t sts = NV_SUCC;

	found = nvFind(NV_ITEM_ADDRESS_FOR_BIND, BIND_REC_LEN, mBdExt, pAddrNv->dstExtAddr, rec,
		       &sect, &idx);
	if (found) {
		if (zbi_get16(rec) == pAddrNv->mask_dstTable) {
			return 0;
		}
		sts = nv_itemDeleteByIndex(NV_MOD, NV_ITEM_ADDRESS_FOR_BIND, sect, idx);
		if (sts != NV_SUCC) {
			return sts;
		}
	}
	if (pAddrNv->mask_dstTable != 0) {
		zbi_put16(rec, pAddrNv->mask_dstTable);
		memcpy(rec + 2, pAddrNv->dstExtAddr, EXT_ADDR_LEN);
		sts = nvWrite(NV_ITEM_ADDRESS_FOR_BIND, rec, BIND_REC_LEN);
		if (sts != NV_SUCC) {
			return sts;
		}
	}
	/* Observed: a new address is written and reported as not found. */
	return found ? 0 : NV_ITEM_NOT_FOUND;
}

s32 nwk_bindAddrInfoDelete(zb_addrForBind_t *pAddrNv)
{
	u8 rec[NB_REC_MAX];
	u8 sect;
	u16 idx;

	if (nvFind(NV_ITEM_ADDRESS_FOR_BIND, BIND_REC_LEN, mBdExt, pAddrNv->dstExtAddr, rec, &sect,
		   &idx) &&
	    nv_itemDeleteByIndex(NV_MOD, NV_ITEM_ADDRESS_FOR_BIND, sect, idx) == NV_SUCC) {
		return 0;
	}
	return NV_ITEM_NOT_FOUND;
}
