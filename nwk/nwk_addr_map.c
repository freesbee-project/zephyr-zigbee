/* SPDX-License-Identifier: Apache-2.0 */
/* Address map (nwk-tables.md 3): pairs of short and extended address that the
 * neighbour, binding and APS tables refer to by index. The storage is
 * g_nwkAddrMap; entries in use are on the active list, free ones on the free
 * list. Indices are positions in g_nwkAddrMap.addrMap and stay valid until the
 * entry is deleted. */
#include "nwk_int.h"

/* "No index" result of the searches below. */
#define AM_NONE 0xFFFFu
/* Results of the functions that return 0 on success and 0xFF otherwise. */
#define AM_OK   0x00u
#define AM_FAIL 0xFFu

#if ZB_COORDINATOR_ROLE
/* The incoming APS counter of the unique link key of a record's device
 * (ss.md 4.2). While a record has a counter it is not released: a deletion is
 * put off until the counter is forgotten, and so is the release of a record
 * made only to hold one. */
static uint32_t pairCnt[ZB_NWK_ADDR_MAP_NUM];
static uint8_t pairUsed[(ZB_NWK_ADDR_MAP_NUM + 7) / 8];
static uint8_t pairHeld[(ZB_NWK_ADDR_MAP_NUM + 7) / 8]; /* release is put off */

static bool amBit(const uint8_t *map, uint16_t i)
{
	return (map[i >> 3] >> (i & 7)) & 1;
}

static void amBitSet(uint8_t *map, uint16_t i)
{
	map[i >> 3] |= (uint8_t)(1 << (i & 7));
}

static void amBitClear(uint8_t *map, uint16_t i)
{
	map[i >> 3] &= (uint8_t) ~(1 << (i & 7));
}
#endif

/* Entries that may be used: the run-time size, bounded by the storage. */
static uint16_t amSize(void)
{
	uint16_t n = ZB_NWK_ADDR_MAP_SIZE;

	if (n > ZB_NWK_ADDR_MAP_NUM) {
		n = ZB_NWK_ADDR_MAP_NUM;
	}
	return n;
}

/* An index below the size whose entry is in use. */
static bool amIdxOk(uint16_t idx)
{
	return idx < amSize() && g_nwkAddrMap.addrMap[idx].used;
}

/* An all-zero extended address means unknown (nwk-tables.md 3). */
static bool amExtKnown(const uint8_t *ext)
{
	return !ZB_IS_64BIT_ADDR_ZERO(ext);
}

/* A short address that names one assigned unicast device. */
static bool amShortIsReal(uint16_t shortAddr)
{
	return ZBI_IS_UNICAST(shortAddr) && shortAddr != ZBI_ADDR_UNASSIGNED;
}

/* Broadcast addresses are never searched for. */
static bool amShortSearchable(uint16_t shortAddr)
{
	return !ZB_NWK_IS_ADDRESS_BROADCAST(shortAddr);
}

/* What amFind looks for. */
#define AM_BY_EXT   0 /* extended address ext; none for an all-zero one */
#define AM_BY_SHORT 1 /* short address, any entry */
#define AM_KNOWN    2 /* short address, extended address known */
#define AM_UNKNOWN  3 /* short address, extended address unknown */

/* Index of the first used entry that matches, or AM_NONE. */
static uint16_t amFind(uint8_t mode, const uint8_t *ext, uint16_t shortAddr)
{
	uint16_t i, n = amSize();

	if (mode == AM_BY_EXT ? !amExtKnown(ext)
			      : mode == AM_BY_SHORT && !amShortSearchable(shortAddr)) {
		return AM_NONE;
	}
	for (i = 0; i < n; i++) {
		const zb_addr_map_entry_t *e = &g_nwkAddrMap.addrMap[i];

		if (!e->used) {
			continue;
		}
		if (mode == AM_BY_EXT) {
			if (ZB_64BIT_ADDR_CMP(e->extAddr, ext)) {
				return i;
			}
		} else if (e->shortAddr == shortAddr &&
			   (mode == AM_BY_SHORT || amExtKnown(e->extAddr) == (mode == AM_KNOWN))) {
			return i;
		}
	}
	return AM_NONE;
}

#define amFindExt(ext)   amFind(AM_BY_EXT, (ext), 0)
#define amFindShort(a)   amFind(AM_BY_SHORT, NULL, (a))
#define amFindKnown(a)   amFind(AM_KNOWN, NULL, (a))
#define amFindUnknown(a) amFind(AM_UNKNOWN, NULL, (a))

static void amSetRef(uint16_t *ref, uint16_t value)
{
	if (ref) {
		*ref = value;
	}
}

/* Takes a place that is not in use; NULL when there is none. */
static zb_addr_map_entry_t *amAlloc(void)
{
	zb_addr_map_entry_t *e = g_nwkAddrMap.addrMap;
	uint16_t n = amSize();

	while (n != 0 && e->used) {
		e++;
		n--;
	}
	if (n == 0) {
		return NULL;
	}
#if ZB_COORDINATOR_ROLE
	/* A place taken anew starts without a counter. */
	amBitClear(pairUsed, (uint16_t)(e - g_nwkAddrMap.addrMap));
	amBitClear(pairHeld, (uint16_t)(e - g_nwkAddrMap.addrMap));
#endif
	e->used = 1;
	e->bind = 0;
	e->aps_dup_cnt = 0;
	e->aps_dup_clock = 0;
	e->activeNext = g_nwkAddrMap.activeHead;
	g_nwkAddrMap.activeHead = e;
	g_nwkAddrMap.validNum++;
	return e;
}

/* A link of the list. A packed SDK type places it at a multiple of 4 only. */
typedef zb_addr_map_entry_t *amLink_t __attribute__((aligned(4)));

/* Return a used entry to the free list, with its bind mark. */
static void amRelease(zb_addr_map_entry_t *e)
{
	amLink_t *pp = &g_nwkAddrMap.activeHead;

	while (*pp && *pp != e) {
		pp = &(*pp)->activeNext;
	}
	if (*pp == e) {
		*pp = e->activeNext;
	}
	memset(e, 0, sizeof(*e));
	g_nwkAddrMap.validNum--;
}

/* Another entry that holds shortAddr is stale (nwk-tables.md 3). A bound one
 * stays, without its short address, so that APS resolves it again; any other
 * goes together with the neighbour entry that refers to it. */
static void amDropStale(uint16_t keep, uint16_t shortAddr)
{
	uint16_t i, n = amSize();

	for (i = 0; i < n; i++) {
		zb_addr_map_entry_t *e = &g_nwkAddrMap.addrMap[i];

		if (i == keep || !e->used || e->shortAddr != shortAddr) {
			continue;
		}
		if (e->bind) {
			e->shortAddr = ZB_UNKNOWN_SHORT_ADDR;
			continue;
		}
		/* Removes the address entry too, unless it is bound. */
		zb_nwkNeighborDeleteByAddrmapIdx(i);
		zb_NwkAddrMapDelete(i);
	}
}

void zb_NwkAddrMapInit(void)
{
#if ZB_COORDINATOR_ROLE
	uint16_t i;

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		zb_addr_map_entry_t *e = &g_nwkAddrMap.addrMap[i];

		/* A record with a counter stays, for its extended address. */
		if (amBit(pairUsed, i)) {
			amBitSet(pairHeld, i);
			e->shortAddr = ZB_UNKNOWN_SHORT_ADDR;
			e->bind = 0;
		} else if (e->used) {
			amRelease(e);
		}
	}
#else
	memset(g_nwkAddrMap.addrMap, 0, sizeof(g_nwkAddrMap.addrMap));
	g_nwkAddrMap.activeHead = NULL;
	g_nwkAddrMap.validNum = 0;
#endif
}

zb_nwk_status_t zb_NwkAddrMapAdd(uint16_t shortAddr, addrExt_t extAddr, uint16_t *ref)
{
	uint16_t i;
	zb_addr_map_entry_t *e;

	if (amExtKnown(extAddr)) {
		i = amFindExt(extAddr);
		if (i != AM_NONE) {
			/* Known pair: take the new short address, drop its holders. */
#if ZB_COORDINATOR_ROLE
			amBitClear(pairHeld, i);
#endif
			g_nwkAddrMap.addrMap[i].shortAddr = shortAddr;
			if (amShortIsReal(shortAddr)) {
				amDropStale(i, shortAddr);
			}
			amSetRef(ref, i);
			return NWK_STATUS_SUCCESS;
		}
		/* New extended address for a short address whose extended address
		 * is unknown: complete that entry. */
		if (amShortIsReal(shortAddr)) {
			i = amFindUnknown(shortAddr);
			if (i != AM_NONE) {
				memcpy(g_nwkAddrMap.addrMap[i].extAddr, extAddr, EXT_ADDR_LEN);
				amSetRef(ref, i);
				return NWK_STATUS_SUCCESS;
			}
		}
	} else {
		/* Unknown extended address: one entry per short address. */
		i = amFindUnknown(shortAddr);
		if (i != AM_NONE) {
			amSetRef(ref, i);
			return NWK_STATUS_SUCCESS;
		}
	}

	/* Otherwise a new entry; a known short address with another extended
	 * address gets a second entry. Nothing is evicted. */
	e = amAlloc();
	if (!e) {
		return NWK_STATUS_NEIGHBOR_TABLE_FULL;
	}
	e->shortAddr = shortAddr;
	memcpy(e->extAddr, extAddr, EXT_ADDR_LEN);
	amSetRef(ref, (uint16_t)(e - g_nwkAddrMap.addrMap));
	return NWK_STATUS_SUCCESS;
}

void zb_NwkAddrMapDelete(uint16_t idx)
{
	if (!amIdxOk(idx)) {
		return;
	}
#if ZB_COORDINATOR_ROLE
	if (amBit(pairUsed, idx)) {
		amBitSet(pairHeld, idx);
		g_nwkAddrMap.addrMap[idx].shortAddr = ZB_UNKNOWN_SHORT_ADDR;
		return;
	}
#endif
	amRelease(&g_nwkAddrMap.addrMap[idx]);
}

uint8_t zb_idxByShortAddr(uint16_t *idx, uint16_t shortAddr)
{
	uint16_t i = amFindShort(shortAddr);

	if (i == AM_NONE) {
		return AM_FAIL;
	}
	amSetRef(idx, i);
	return AM_OK;
}

uint8_t zb_idxByExtAddr(uint16_t *idx, addrExt_t extAddr)
{
	uint16_t i = amFindExt(extAddr);

	if (i == AM_NONE) {
		return AM_FAIL;
	}
	amSetRef(idx, i);
	return AM_OK;
}

uint8_t zb_ShortAddrByExtAddr(uint16_t *shortAddr, addrExt_t extAddr, uint16_t *idx)
{
	uint16_t i = amFindExt(extAddr);

	if (i == AM_NONE) {
		return AM_FAIL;
	}
	if (shortAddr) {
		*shortAddr = g_nwkAddrMap.addrMap[i].shortAddr;
	}
	amSetRef(idx, i);
	return AM_OK;
}

uint8_t zb_ExtAddrByShortAddr(uint16_t shortAddr, addrExt_t extAddr, uint16_t *idx)
{
	uint16_t i;

	if (!amShortSearchable(shortAddr)) {
		return AM_FAIL;
	}
	i = amFindKnown(shortAddr);
	if (i == AM_NONE) {
		return AM_FAIL;
	}
	memcpy(extAddr, g_nwkAddrMap.addrMap[i].extAddr, EXT_ADDR_LEN);
	amSetRef(idx, i);
	return AM_OK;
}

uint8_t zb_address_ieee_by_short(uint16_t short_addr, addrExt_t ieee_address)
{
	return zb_ExtAddrByShortAddr(short_addr, ieee_address, NULL);
}

void zb_ExtAddrByIdx(uint16_t idx, addrExt_t extAddr)
{
	if (amIdxOk(idx)) {
		memcpy(extAddr, g_nwkAddrMap.addrMap[idx].extAddr, EXT_ADDR_LEN);
	} else {
		memset(extAddr, 0xFF, EXT_ADDR_LEN);
	}
}

uint16_t zb_shortAddrByIdx(uint16_t idx)
{
	if (!amIdxOk(idx)) {
		return ZB_UNKNOWN_SHORT_ADDR;
	}
	return g_nwkAddrMap.addrMap[idx].shortAddr;
}

addrExt_t *zb_ExtAddrPtrByShortAddr(uint16_t shortAddr)
{
	uint16_t i;

	if (!amShortSearchable(shortAddr)) {
		return NULL;
	}
	i = amFindKnown(shortAddr);
	return (i == AM_NONE) ? NULL : &g_nwkAddrMap.addrMap[i].extAddr;
}

zb_addr_map_entry_t *zb_NwkAddrMapEntryGet(uint16_t orderIndex)
{
	zb_addr_map_entry_t *e = g_nwkAddrMap.activeHead;

	if (orderIndex >= g_nwkAddrMap.validNum) {
		return NULL;
	}
	while (orderIndex > 0 && e) {
		e = e->activeNext;
		orderIndex--;
	}
	return e;
}

void zb_addrMappingForBind(uint8_t bind, uint16_t idx)
{
	if (amIdxOk(idx)) {
		g_nwkAddrMap.addrMap[idx].bind = (bind != 0) ? 1 : 0;
	}
}

#if ZB_COORDINATOR_ROLE
/* The index of the record of ext that has a counter, or AM_NONE. */
static uint16_t amCounted(const uint8_t *ext)
{
	uint16_t i = amFindExt(ext);

	return i != AM_NONE && amBit(pairUsed, i) ? i : AM_NONE;
}

static void amForget(uint16_t i)
{
	amBitClear(pairUsed, i);
	if (amBit(pairHeld, i)) {
		amBitClear(pairHeld, i);
		if (!g_nwkAddrMap.addrMap[i].bind) {
			amRelease(&g_nwkAddrMap.addrMap[i]);
		}
	}
}

bool nwk_pairCtrGet(const uint8_t *ext, uint32_t *counter)
{
	uint16_t i = amCounted(ext);

	if (i == AM_NONE) {
		return FALSE;
	}
	*counter = pairCnt[i];
	return TRUE;
}

/* Without a record of ext one is made when add is set and there is room.
 * FALSE when the counter is not kept: the value of the NV record stays in
 * force. */
bool nwk_pairCtrSet(const uint8_t *ext, uint32_t counter, bool add)
{
	uint16_t i = amFindExt(ext);

	if (i == AM_NONE) {
		addrExt_t a;

		if (!add) {
			return FALSE;
		}
		memcpy(a, ext, EXT_ADDR_LEN);
		if (zb_NwkAddrMapAdd(ZB_UNKNOWN_SHORT_ADDR, a, &i) != NWK_STATUS_SUCCESS) {
			return FALSE;
		}
		amBitSet(pairHeld, i);
	}
	pairCnt[i] = counter;
	amBitSet(pairUsed, i);
	return TRUE;
}

void nwk_pairCtrForget(const uint8_t *ext)
{
	uint16_t i = amCounted(ext);

	if (i != AM_NONE) {
		amForget(i);
	}
}

void nwk_pairCtrReset(void)
{
	uint16_t i;

	for (i = 0; i < ZB_NWK_ADDR_MAP_NUM; i++) {
		if (amBit(pairUsed, i)) {
			amForget(i);
		}
	}
}
#endif
