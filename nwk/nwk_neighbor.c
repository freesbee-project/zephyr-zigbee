/* SPDX-License-Identifier: Apache-2.0 */
/* Neighbour table and discovery table (nwk-tables.md 2). Both live in
 * g_zb_neighborTbl. Used neighbour entries are on the active list, free ones
 * on the free list. A neighbour names its address only by address map index.
 * The discovery table is a contiguous array: entries 0 .. num-1 are used. */
#include "nwk_int.h"

/* Neighbour entries that may be used: the run-time size, bounded by the
 * storage that exists. */
static uint8_t nbCap(void)
{
	uint8_t n = ZB_NEIGHBOR_TABLE_SIZE;

	if (n > ZB_NEIGHBOR_TABLE_NUM) {
		n = ZB_NEIGHBOR_TABLE_NUM;
	}
	return n;
}

/* Address map index that may be used by a neighbour. */
static bool nbAddrIdxOk(uint16_t idx)
{
	return idx < ZB_NWK_ADDR_MAP_SIZE && idx < ZB_NWK_ADDR_MAP_NUM &&
	       g_nwkAddrMap.addrMap[idx].used;
}

/* Relationships that are kept whatever their link quality (nwk-join.md 2). */
static bool nbKeepRel(uint8_t rel)
{
	return rel == NEIGHBOR_IS_PARENT || rel == NEIGHBOR_IS_CHILD ||
	       rel == NEIGHBOR_IS_UNAUTH_CHILD;
}

/* Child of either kind, authenticated or not. */
static bool nbChildRel(uint8_t rel)
{
	return rel == NEIGHBOR_IS_CHILD || rel == NEIGHBOR_IS_UNAUTH_CHILD;
}

/* End device child, authenticated or not: counted by childrenNum. */
static bool nbEDChild(const zb_normal_neighbor_entry_t *e)
{
	return nbChildRel(e->relationship) && e->deviceType == NWK_DEVICE_TYPE_ED;
}

/* Records the parent and the authenticated end device children in NV. */
static bool nbStoredInNv(const zb_normal_neighbor_entry_t *e)
{
	return e->relationship == NEIGHBOR_IS_PARENT ||
	       (e->relationship == NEIGHBOR_IS_CHILD && e->deviceType == NWK_DEVICE_TYPE_ED);
}

/* A pointer to a neighbour entry of the storage that is in use. */
static bool nbInUse(const zb_normal_neighbor_entry_t *e)
{
	return e && e >= &g_zb_neighborTbl.neighborTbl[0] &&
	       e < &g_zb_neighborTbl.neighborTbl[ZB_NEIGHBOR_TABLE_NUM] && e->used;
}

/* Stale by the link status ageing (nwk-routing.md 1.4). */
static bool nbStale(const zb_normal_neighbor_entry_t *e)
{
#if ZB_ROUTER_ROLE
	return e->age >= g_zbNIB.routerAgeLimit;
#else
	(void)e;
	return FALSE;
#endif
}

/* Recomputes normalNeighborNum and childrenNum from the active list. */
static void nbRecount(void)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t used = 0;
	uint8_t children = 0;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		used++;
		if (nbEDChild(e)) {
			children++;
		}
	}
	g_zb_neighborTbl.normalNeighborNum = used;
	g_zb_neighborTbl.childrenNum = children;
}

/* A place of the table that is not in use; NULL when there is none. */
static zb_normal_neighbor_entry_t *nbTake(void)
{
	uint8_t i, n = nbCap();

	for (i = 0; i < n; i++) {
		if (!g_zb_neighborTbl.neighborTbl[i].used) {
			return &g_zb_neighborTbl.neighborTbl[i];
		}
	}
	return NULL;
}

/* Unlinks a used entry from the active list, clears it and frees it. */
static void nbRelease(zb_normal_neighbor_entry_t *e)
{
	zb_normal_neighbor_entry_t **pp = &g_zb_neighborTbl.activeHead;

	while (*pp && *pp != e) {
		pp = &(*pp)->activeNext;
	}
	if (*pp == e) {
		*pp = e->activeNext;
	}
	memset(e, 0, sizeof(*e));
}

/* The used entry that refers to address map index idx, or NULL. */
static zb_normal_neighbor_entry_t *nbFindAddrIdx(uint16_t idx)
{
	zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->addrmapIdx == idx) {
			return e;
		}
	}
	return NULL;
}

/* The used entry with this extended address, or NULL. */
static zb_normal_neighbor_entry_t *nbFindExt(const uint8_t *ext)
{
	zb_normal_neighbor_entry_t *e;
	addrExt_t a;

	if (ZB_IS_64BIT_ADDR_ZERO(ext)) {
		return NULL;
	}
	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		nwk_nbExt(e, a);
		if (ZB_64BIT_ADDR_CMP(a, ext)) {
			return e;
		}
	}
	return NULL;
}

/* The first used entry with this short address, or NULL. */
static zb_normal_neighbor_entry_t *nbFindShort(uint16_t shortAddr)
{
	zb_normal_neighbor_entry_t *e;

	if (ZB_NWK_IS_ADDRESS_BROADCAST(shortAddr)) {
		return NULL;
	}
	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (nwk_nbShort(e) == shortAddr) {
			return e;
		}
	}
	return NULL;
}

/* Eviction candidate for a new record when the table is full (nwk-tables.md
 * 2.3): stale or unheard first, then one with unknown outgoing cost, then
 * (only when allowKnownCost) one with known cost; among equals the lowest
 * LQI. Parents, children and routing neighbours are never candidates. */
static zb_normal_neighbor_entry_t *nbVictim(bool allowKnownCost)
{
	zb_normal_neighbor_entry_t *e;
	zb_normal_neighbor_entry_t *best = NULL;
	uint8_t rank = 0;
	uint8_t bestRank = 0;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (nbKeepRel(e->relationship)) {
			continue;
		}
#if ZB_ROUTER_ROLE
		if (nwk_routeUsesNeighbor(nwk_nbShort(e))) {
			continue;
		}
#endif
		if (nbStale(e) || e->lqi == 0) {
			rank = 0;
		} else if (e->outgoingCost == 0) {
			rank = 1;
		} else if (allowKnownCost) {
			rank = 2;
		} else {
			continue;
		}
		if (!best || rank < bestRank || (rank == bestRank && e->lqi < best->lqi)) {
			best = e;
			bestRank = rank;
		}
	}
	return best;
}

bool nwk_neighborEvictable(void)
{
	return nbVictim(TRUE) != NULL;
}

/* ---- neighbour table ---------------------------------------------------- */

void zb_NeighborTableInit(void)
{
	memset(g_zb_neighborTbl.neighborTbl, 0, sizeof(g_zb_neighborTbl.neighborTbl));
	g_zb_neighborTbl.activeHead = NULL;
	g_zb_neighborTbl.normalNeighborNum = 0;
	g_zb_neighborTbl.childrenNum = 0;
	zb_AdditionNeighborReset();
}

zb_normal_neighbor_entry_t *zb_NeighborTableUpdate(zb_normal_neighbor_entry_t *entry,
							uint8_t delete)
{
	zb_normal_neighbor_entry_t *dst;
	zb_normal_neighbor_entry_t *victim;
	zb_normal_neighbor_entry_t rec;

	if (!entry || !nbAddrIdxOk(entry->addrmapIdx)) {
		return NULL;
	}
	if (!nbKeepRel(entry->relationship) && entry->lqi < NWK_NEIGHBORTBL_ADD_LQITHRESHOLD) {
		return NULL;
	}

	/* Overwrite the record of the same address map entry, else take one. */
	dst = nbFindAddrIdx(entry->addrmapIdx);
	if (nbEDChild(entry) && !(dst && nbEDChild(dst)) &&
	    g_zb_neighborTbl.childrenNum >= ZB_CHILD_TABLE_SIZE) {
		return NULL;
	}
	if (!dst) {
		dst = nbTake();
		if (!dst) {
			victim = nbVictim(delete != 0);
			if (!victim) {
				return NULL;
			}
			if (nbStale(victim)) {
				ZBI_DIAG(neighborStale);
			}
			zb_NeighborTableDelete(victim);
			dst = nbTake();
			if (!dst) {
				return NULL;
			}
		}
		dst->activeNext = g_zb_neighborTbl.activeHead;
		g_zb_neighborTbl.activeHead = dst;
		ZBI_DIAG(neighborAdded);
	}

	rec = *entry;
	rec.activeNext = dst->activeNext;
	rec.used = 1;
	*dst = rec;
	nbRecount();
	return dst;
}

void zb_NeighborTableDelete(zb_normal_neighbor_entry_t *entry)
{
	uint16_t idx;

	if (!nbInUse(entry)) {
		return;
	}
	idx = entry->addrmapIdx;
	nbRelease(entry);
	/* A bound address stays for APS; zb_NwkAddrMapDelete ignores a bad index. */
	if (!(nbAddrIdxOk(idx) && g_nwkAddrMap.addrMap[idx].bind)) {
		zb_NwkAddrMapDelete(idx);
	}
	ZBI_DIAG(neighborRemoved);
	nbRecount();
}

zb_normal_neighbor_entry_t *zb_NeighborTableSearchFromExtAddr(uint16_t *shortAddr,
								   addrExt_t extAddr, uint16_t *idx)
{
	zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);

	if (e) {
		if (shortAddr) {
			*shortAddr = nwk_nbShort(e);
		}
		if (idx) {
			*idx = e->addrmapIdx;
		}
	}
	return e;
}

zb_normal_neighbor_entry_t *zb_NeighborTableSearchFromShortAddr(uint16_t shortAddr,
								     addrExt_t extAddr, uint16_t *idx)
{
	zb_normal_neighbor_entry_t *e = nbFindShort(shortAddr);

	if (e) {
		nwk_nbExt(e, extAddr);
		if (idx) {
			*idx = e->addrmapIdx;
		}
	}
	return e;
}

zb_normal_neighbor_entry_t *nwk_neTblGetByShortAddr(uint16_t shortAddr)
{
	return nbFindShort(shortAddr);
}

zb_normal_neighbor_entry_t *nwk_neTblGetByExtAddr(addrExt_t extAddr)
{
	return nbFindExt(extAddr);
}

zb_normal_neighbor_entry_t *zb_NeighborTableSearchForParent(void)
{
	zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->relationship == NEIGHBOR_IS_PARENT) {
			return e;
		}
	}
	return NULL;
}

uint16_t zb_NeighborParentShortAddrGet(void)
{
	zb_normal_neighbor_entry_t *e = zb_NeighborTableSearchForParent();

	return e ? nwk_nbShort(e) : ZB_UNKNOWN_SHORT_ADDR;
}

zb_normal_neighbor_entry_t *zb_NeighborEntryGetFromIdx(uint8_t idx)
{
	zb_normal_neighbor_entry_t *e = nwk_nbNext(NULL);

	if (idx >= g_zb_neighborTbl.normalNeighborNum) {
		return NULL;
	}
	while (idx > 0 && e) {
		e = nwk_nbNext(e);
		idx--;
	}
	return e;
}

uint8_t zb_nwkNeighborDeleteByAddrmapIdx(uint16_t idx)
{
	zb_normal_neighbor_entry_t *e = nbFindAddrIdx(idx);

	if (!e) {
		return 0;
	}
	zb_NeighborTableDelete(e);
	return 1;
}

uint8_t zb_neighborFrameCntReset(void)
{
#ifdef ZB_SECURITY
	zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		e->incomingFrameCnt = 0;
	}
#endif
	return 0;
}

uint8_t zb_NeighborTableNumGet(void)
{
	return g_zb_neighborTbl.normalNeighborNum;
}

uint8_t zb_NeighborTableRouterValidNumGet(void)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t n = 0;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->deviceType != NWK_DEVICE_TYPE_ED && e->lqi != 0) {
			n++;
		}
	}
	return n;
}

uint8_t zb_NeighborTableChildEDNumGet(void)
{
	return g_zb_neighborTbl.childrenNum;
}

void zb_allChildNodesRemove(void)
{
	zb_normal_neighbor_entry_t *e = nwk_nbNext(NULL);

	while (e) {
		zb_normal_neighbor_entry_t *next = nwk_nbNext(e);

		if (nbEDChild(e)) {
			nwk_neighborPurge(e);
		}
		e = next;
	}
}

void zb_childNodesListGet(uint8_t startIdx, nwk_childTableInfo_t *t)
{
	zb_normal_neighbor_entry_t *e;
	uint8_t seen = 0;
	uint8_t count = 0;

	if (!t) {
		return;
	}
	memset(t, 0, sizeof(*t));
	t->info.status = 0;
	t->info.totalChildNodesNum = g_zb_neighborTbl.childrenNum;
	t->info.startIdx = startIdx;
	for (e = nwk_nbNext(NULL); e && count < ZBHCI_CHILD_LIST_NUM_MAX; e = nwk_nbNext(e)) {
		if (!nbEDChild(e)) {
			continue;
		}
		if (seen >= startIdx) {
			nwk_nbExt(e, t->list[count].extAddr);
			t->list[count].nwkAddr = nwk_nbShort(e);
			count++;
		}
		seen++;
	}
	t->info.childNodesNum = count;
}

zb_normal_neighbor_entry_t *nwk_parentGet(void)
{
	return zb_NeighborTableSearchForParent();
}

zb_normal_neighbor_entry_t *nwk_childGet(uint16_t shortAddr)
{
	zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (nbChildRel(e->relationship) && nwk_nbShort(e) == shortAddr) {
			return e;
		}
	}
	return NULL;
}

uint8_t nwk_lqiCost(uint8_t lqi)
{
	if (g_zbNIB.reportConstantCost) {
		return 7;
	}
	return rf_lqi2cost(lqi);
}

uint8_t nwk_linkCost(const zb_normal_neighbor_entry_t *e)
{
	return nwk_lqiCost(e->lqi);
}

void nwk_neighborLqi(zb_normal_neighbor_entry_t *e, uint8_t lqi)
{
	/* Zero means not heard, so a measured zero is not stored. */
	if (!nbInUse(e) || lqi == 0) {
		return;
	}
	if (e->lqi == 0) {
		e->lqi = lqi;
	} else {
		e->lqi = (uint8_t)((3u * e->lqi + lqi + 2u) / 4u);
	}
}

void nwk_neighborPurge(zb_normal_neighbor_entry_t *e)
{
	zb_addrForNeighbor_t rec;

	if (!nbInUse(e)) {
		return;
	}
	if (nbStoredInNv(e)) {
		/* Only these three are read by the deletion. */
		zb_ExtAddrByIdx(e->addrmapIdx, rec.extAddr);
		rec.deviceType = e->deviceType;
		rec.relationship = e->relationship;
		nwk_nodeAddrInfoDelete(&rec);
	}
#if ZB_ROUTER_ROLE
	nwk_routeNeighborStale(nwk_nbShort(e));
#endif
	zb_NeighborTableDelete(e);
}

void nwk_neighborAuthenticated(zb_normal_neighbor_entry_t *entry)
{
	if (!nbInUse(entry)) {
		return;
	}
	entry->age = 0;
	if (entry->relationship != NEIGHBOR_IS_UNAUTH_CHILD) {
		return;
	}
	entry->authTimeout = 0;
	if (entry->deviceType == NWK_DEVICE_TYPE_ED) {
		entry->relationship = NEIGHBOR_IS_CHILD;
		nwk_neighborStore(entry);
	} else {
		entry->relationship = NEIGHBOR_IS_SIBLING;
	}
	nbRecount();
}

void nwk_childDrop(const uint8_t *extAddr)
{
	zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);

	if (e && e->relationship == NEIGHBOR_IS_UNAUTH_CHILD) {
		nwk_neighborPurge(e);
	}
}

void nwk_deviceForget(const uint8_t *extAddr)
{
	zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);
	addrExt_t a;
	uint16_t idx;

	if (e) {
		nwk_neighborPurge(e);
		return;
	}
	/* No neighbour entry: only the address map entry is left to remove. */
	if (ZB_IS_64BIT_ADDR_ZERO(extAddr)) {
		return;
	}
	memcpy(a, extAddr, EXT_ADDR_LEN);
	if (zb_idxByExtAddr(&idx, a) == 0 && nbAddrIdxOk(idx) && !g_nwkAddrMap.addrMap[idx].bind) {
		zb_NwkAddrMapDelete(idx);
	}
}

/* ---- discovery table ---------------------------------------------------- */

void zb_AdditionNeighborReset(void)
{
	memset(g_zb_neighborTbl.additionNeighborTbl, 0,
	       sizeof(g_zb_neighborTbl.additionNeighborTbl));
	g_zb_neighborTbl.additionNeighborNum = 0;
}

uint8_t zb_AdditionNeighborTableNumGet(void)
{
	return g_zb_neighborTbl.additionNeighborNum;
}

zb_addition_neighbor_entry_t *zb_AdditionNeighborEntryGetFromIdx(uint8_t idx)
{
	if (idx >= g_zb_neighborTbl.additionNeighborNum) {
		return NULL;
	}
	return &g_zb_neighborTbl.additionNeighborTbl[idx];
}

/* The same address of the same network: by extended address for an extended
 * address mode, otherwise by short address. */
static bool adSameAddr(const zb_addition_neighbor_entry_t *a,
		       const zb_addition_neighbor_entry_t *b)
{
	if (b->addrMode == ADDR_MODE_EXT) {
		return ZB_64BIT_ADDR_CMP(a->extAddr, b->extAddr);
	}
	return a->shortAddr == b->shortAddr;
}

uint8_t zb_AdditionNeighborTableUpdate(zb_addition_neighbor_entry_t *entry)
{
	zb_addition_neighbor_entry_t *tbl = g_zb_neighborTbl.additionNeighborTbl;
	uint8_t n = g_zb_neighborTbl.additionNeighborNum;
	uint8_t i;
	uint8_t worst = 0xFF;

	if (!entry) {
		return NWK_STATUS_INVALID_PARAMETER;
	}
	for (i = 0; i < n; i++) {
		if (ZB_EXTPANID_CMP(tbl[i].extPanId, entry->extPanId) &&
		    adSameAddr(&tbl[i], entry)) {
			tbl[i] = *entry;
			return NWK_STATUS_SUCCESS;
		}
	}
	if (n < ZB_ADDITION_NEIGHBOR_TABLE_SIZE) {
		tbl[n] = *entry;
		g_zb_neighborTbl.additionNeighborNum = n + 1;
		return NWK_STATUS_SUCCESS;
	}

	/* Full: the deepest record gives way, unless it is the parent being tried
	 * or it is not deeper than the new one. */
	for (i = 0; i < n; i++) {
		if (&tbl[i] == g_zbNwkCtx.join.pAssocJoinParent) {
			continue;
		}
		if (worst == 0xFF || tbl[i].depth > tbl[worst].depth) {
			worst = i;
		}
	}
	if (worst == 0xFF || tbl[worst].depth <= entry->depth) {
		return NWK_STATUS_NEIGHBOR_TABLE_FULL;
	}
	tbl[worst] = *entry;
	return NWK_STATUS_SUCCESS;
}
