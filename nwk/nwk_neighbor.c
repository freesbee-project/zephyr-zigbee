/* SPDX-License-Identifier: Apache-2.0 */
/* Neighbour table and discovery table (nwk-tables.md 2). Both live in
 * g_zb_neighborTbl. Used neighbour entries are on the active list, free ones
 * on the free list. A neighbour names its address only by address map index.
 * The discovery table is a contiguous array: entries 0 .. num-1 are used. */
#include "nwk_int.h"

/* Neighbour entries that may be used: the run-time size, bounded by the
 * storage that exists. */
static u8 nbCap(void)
{
	u8 n = TL_ZB_NEIGHBOR_TABLE_SIZE;

	if (n > TL_ZB_NEIGHBOR_TABLE_NUM) {
		n = TL_ZB_NEIGHBOR_TABLE_NUM;
	}
	return n;
}

/* Address map index that may be used by a neighbour. */
static bool nbAddrIdxOk(u16 idx)
{
	return idx < TL_ZB_NWK_ADDR_MAP_SIZE && idx < TL_ZB_NWK_ADDR_MAP_NUM &&
	       g_nwkAddrMap.addrMap[idx].used;
}

/* Relationships that are kept whatever their link quality (nwk-join.md 2). */
static bool nbKeepRel(u8 rel)
{
	return rel == NEIGHBOR_IS_PARENT || rel == NEIGHBOR_IS_CHILD ||
	       rel == NEIGHBOR_IS_UNAUTH_CHILD;
}

/* Child of either kind, authenticated or not. */
static bool nbChildRel(u8 rel)
{
	return rel == NEIGHBOR_IS_CHILD || rel == NEIGHBOR_IS_UNAUTH_CHILD;
}

/* End device child, authenticated or not: counted by childrenNum. */
static bool nbEDChild(const tl_zb_normal_neighbor_entry_t *e)
{
	return nbChildRel(e->relationship) && e->deviceType == NWK_DEVICE_TYPE_ED;
}

/* Records the parent and the authenticated end device children in NV. */
static bool nbStoredInNv(const tl_zb_normal_neighbor_entry_t *e)
{
	return e->relationship == NEIGHBOR_IS_PARENT ||
	       (e->relationship == NEIGHBOR_IS_CHILD && e->deviceType == NWK_DEVICE_TYPE_ED);
}

/* A pointer to a neighbour entry of the storage that is in use. */
static bool nbInUse(const tl_zb_normal_neighbor_entry_t *e)
{
	return e && e >= &g_zb_neighborTbl.neighborTbl[0] &&
	       e < &g_zb_neighborTbl.neighborTbl[TL_ZB_NEIGHBOR_TABLE_NUM] && e->used;
}

/* Stale by the link status ageing (nwk-routing.md 1.4). */
static bool nbStale(const tl_zb_normal_neighbor_entry_t *e)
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
	tl_zb_normal_neighbor_entry_t *e;
	u8 used = 0;
	u8 children = 0;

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
static tl_zb_normal_neighbor_entry_t *nbTake(void)
{
	u8 i, n = nbCap();

	for (i = 0; i < n; i++) {
		if (!g_zb_neighborTbl.neighborTbl[i].used) {
			return &g_zb_neighborTbl.neighborTbl[i];
		}
	}
	return NULL;
}

/* Unlinks a used entry from the active list, clears it and frees it. */
static void nbRelease(tl_zb_normal_neighbor_entry_t *e)
{
	tl_zb_normal_neighbor_entry_t **pp = &g_zb_neighborTbl.activeHead;

	while (*pp && *pp != e) {
		pp = &(*pp)->activeNext;
	}
	if (*pp == e) {
		*pp = e->activeNext;
	}
	memset(e, 0, sizeof(*e));
}

/* The used entry that refers to address map index idx, or NULL. */
static tl_zb_normal_neighbor_entry_t *nbFindAddrIdx(u16 idx)
{
	tl_zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->addrmapIdx == idx) {
			return e;
		}
	}
	return NULL;
}

/* The used entry with this extended address, or NULL. */
static tl_zb_normal_neighbor_entry_t *nbFindExt(const u8 *ext)
{
	tl_zb_normal_neighbor_entry_t *e;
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
static tl_zb_normal_neighbor_entry_t *nbFindShort(u16 shortAddr)
{
	tl_zb_normal_neighbor_entry_t *e;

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
static tl_zb_normal_neighbor_entry_t *nbVictim(bool allowKnownCost)
{
	tl_zb_normal_neighbor_entry_t *e;
	tl_zb_normal_neighbor_entry_t *best = NULL;
	u8 rank = 0;
	u8 bestRank = 0;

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

void tl_zbNeighborTableInit(void)
{
	memset(g_zb_neighborTbl.neighborTbl, 0, sizeof(g_zb_neighborTbl.neighborTbl));
	g_zb_neighborTbl.activeHead = NULL;
	g_zb_neighborTbl.normalNeighborNum = 0;
	g_zb_neighborTbl.childrenNum = 0;
	tl_zbAdditionNeighborReset();
}

tl_zb_normal_neighbor_entry_t *tl_zbNeighborTableUpdate(tl_zb_normal_neighbor_entry_t *entry,
							u8 delete)
{
	tl_zb_normal_neighbor_entry_t *dst;
	tl_zb_normal_neighbor_entry_t *victim;
	tl_zb_normal_neighbor_entry_t rec;

	if (!entry || !nbAddrIdxOk(entry->addrmapIdx)) {
		return NULL;
	}
	if (!nbKeepRel(entry->relationship) && entry->lqi < NWK_NEIGHBORTBL_ADD_LQITHRESHOLD) {
		return NULL;
	}

	/* Overwrite the record of the same address map entry, else take one. */
	dst = nbFindAddrIdx(entry->addrmapIdx);
	if (nbEDChild(entry) && !(dst && nbEDChild(dst)) &&
	    g_zb_neighborTbl.childrenNum >= TL_ZB_CHILD_TABLE_SIZE) {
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
			tl_zbNeighborTableDelete(victim);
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

void tl_zbNeighborTableDelete(tl_zb_normal_neighbor_entry_t *entry)
{
	u16 idx;

	if (!nbInUse(entry)) {
		return;
	}
	idx = entry->addrmapIdx;
	nbRelease(entry);
	/* A bound address stays for APS; tl_zbNwkAddrMapDelete ignores a bad index. */
	if (!(nbAddrIdxOk(idx) && g_nwkAddrMap.addrMap[idx].bind)) {
		tl_zbNwkAddrMapDelete(idx);
	}
	ZBI_DIAG(neighborRemoved);
	nbRecount();
}

tl_zb_normal_neighbor_entry_t *tl_zbNeighborTableSearchFromExtAddr(u16 *shortAddr,
								   addrExt_t extAddr, u16 *idx)
{
	tl_zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);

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

tl_zb_normal_neighbor_entry_t *tl_zbNeighborTableSearchFromShortAddr(u16 shortAddr,
								     addrExt_t extAddr, u16 *idx)
{
	tl_zb_normal_neighbor_entry_t *e = nbFindShort(shortAddr);

	if (e) {
		nwk_nbExt(e, extAddr);
		if (idx) {
			*idx = e->addrmapIdx;
		}
	}
	return e;
}

tl_zb_normal_neighbor_entry_t *nwk_neTblGetByShortAddr(u16 shortAddr)
{
	return nbFindShort(shortAddr);
}

tl_zb_normal_neighbor_entry_t *nwk_neTblGetByExtAddr(addrExt_t extAddr)
{
	return nbFindExt(extAddr);
}

tl_zb_normal_neighbor_entry_t *tl_zbNeighborTableSearchForParent(void)
{
	tl_zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->relationship == NEIGHBOR_IS_PARENT) {
			return e;
		}
	}
	return NULL;
}

u16 tl_zbNeighborParentShortAddrGet(void)
{
	tl_zb_normal_neighbor_entry_t *e = tl_zbNeighborTableSearchForParent();

	return e ? nwk_nbShort(e) : ZB_UNKNOWN_SHORT_ADDR;
}

tl_zb_normal_neighbor_entry_t *tl_zbNeighborEntryGetFromIdx(u8 idx)
{
	tl_zb_normal_neighbor_entry_t *e = nwk_nbNext(NULL);

	if (idx >= g_zb_neighborTbl.normalNeighborNum) {
		return NULL;
	}
	while (idx > 0 && e) {
		e = nwk_nbNext(e);
		idx--;
	}
	return e;
}

u8 tl_nwkNeighborDeleteByAddrmapIdx(u16 idx)
{
	tl_zb_normal_neighbor_entry_t *e = nbFindAddrIdx(idx);

	if (!e) {
		return 0;
	}
	tl_zbNeighborTableDelete(e);
	return 1;
}

u8 tl_neighborFrameCntReset(void)
{
#ifdef ZB_SECURITY
	tl_zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		e->incomingFrameCnt = 0;
	}
#endif
	return 0;
}

u8 tl_zbNeighborTableNumGet(void)
{
	return g_zb_neighborTbl.normalNeighborNum;
}

u8 tl_zbNeighborTableRouterValidNumGet(void)
{
	tl_zb_normal_neighbor_entry_t *e;
	u8 n = 0;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (e->deviceType != NWK_DEVICE_TYPE_ED && e->lqi != 0) {
			n++;
		}
	}
	return n;
}

u8 tl_zbNeighborTableChildEDNumGet(void)
{
	return g_zb_neighborTbl.childrenNum;
}

void tl_allChildNodesRemove(void)
{
	tl_zb_normal_neighbor_entry_t *e = nwk_nbNext(NULL);

	while (e) {
		tl_zb_normal_neighbor_entry_t *next = nwk_nbNext(e);

		if (nbEDChild(e)) {
			nwk_neighborPurge(e);
		}
		e = next;
	}
}

void tl_childNodesListGet(u8 startIdx, nwk_childTableInfo_t *t)
{
	tl_zb_normal_neighbor_entry_t *e;
	u8 seen = 0;
	u8 count = 0;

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

tl_zb_normal_neighbor_entry_t *nwk_parentGet(void)
{
	return tl_zbNeighborTableSearchForParent();
}

tl_zb_normal_neighbor_entry_t *nwk_childGet(u16 shortAddr)
{
	tl_zb_normal_neighbor_entry_t *e;

	for (e = nwk_nbNext(NULL); e; e = nwk_nbNext(e)) {
		if (nbChildRel(e->relationship) && nwk_nbShort(e) == shortAddr) {
			return e;
		}
	}
	return NULL;
}

u8 nwk_lqiCost(u8 lqi)
{
	if (g_zbNIB.reportConstantCost) {
		return 7;
	}
	return rf_lqi2cost(lqi);
}

u8 nwk_linkCost(const tl_zb_normal_neighbor_entry_t *e)
{
	return nwk_lqiCost(e->lqi);
}

void nwk_neighborLqi(tl_zb_normal_neighbor_entry_t *e, u8 lqi)
{
	/* Zero means not heard, so a measured zero is not stored. */
	if (!nbInUse(e) || lqi == 0) {
		return;
	}
	if (e->lqi == 0) {
		e->lqi = lqi;
	} else {
		e->lqi = (u8)((3u * e->lqi + lqi + 2u) / 4u);
	}
}

void nwk_neighborPurge(tl_zb_normal_neighbor_entry_t *e)
{
	zb_addrForNeighbor_t rec;

	if (!nbInUse(e)) {
		return;
	}
	if (nbStoredInNv(e)) {
		/* Only these three are read by the deletion. */
		tl_zbExtAddrByIdx(e->addrmapIdx, rec.extAddr);
		rec.deviceType = e->deviceType;
		rec.relationship = e->relationship;
		nwk_nodeAddrInfoDelete(&rec);
	}
#if ZB_ROUTER_ROLE
	nwk_routeNeighborStale(nwk_nbShort(e));
#endif
	tl_zbNeighborTableDelete(e);
}

void nwk_neighborAuthenticated(tl_zb_normal_neighbor_entry_t *entry)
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

void nwk_childDrop(const u8 *extAddr)
{
	tl_zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);

	if (e && e->relationship == NEIGHBOR_IS_UNAUTH_CHILD) {
		nwk_neighborPurge(e);
	}
}

void nwk_deviceForget(const u8 *extAddr)
{
	tl_zb_normal_neighbor_entry_t *e = nbFindExt(extAddr);
	addrExt_t a;
	u16 idx;

	if (e) {
		nwk_neighborPurge(e);
		return;
	}
	/* No neighbour entry: only the address map entry is left to remove. */
	if (ZB_IS_64BIT_ADDR_ZERO(extAddr)) {
		return;
	}
	memcpy(a, extAddr, EXT_ADDR_LEN);
	if (tl_idxByExtAddr(&idx, a) == 0 && nbAddrIdxOk(idx) && !g_nwkAddrMap.addrMap[idx].bind) {
		tl_zbNwkAddrMapDelete(idx);
	}
}

/* ---- discovery table ---------------------------------------------------- */

void tl_zbAdditionNeighborReset(void)
{
	memset(g_zb_neighborTbl.additionNeighborTbl, 0,
	       sizeof(g_zb_neighborTbl.additionNeighborTbl));
	g_zb_neighborTbl.additionNeighborNum = 0;
}

u8 tl_zbAdditionNeighborTableNumGet(void)
{
	return g_zb_neighborTbl.additionNeighborNum;
}

tl_zb_addition_neighbor_entry_t *tl_zbAdditionNeighborEntryGetFromIdx(u8 idx)
{
	if (idx >= g_zb_neighborTbl.additionNeighborNum) {
		return NULL;
	}
	return &g_zb_neighborTbl.additionNeighborTbl[idx];
}

/* The same address of the same network: by extended address for an extended
 * address mode, otherwise by short address. */
static bool adSameAddr(const tl_zb_addition_neighbor_entry_t *a,
		       const tl_zb_addition_neighbor_entry_t *b)
{
	if (b->addrMode == ADDR_MODE_EXT) {
		return ZB_64BIT_ADDR_CMP(a->extAddr, b->extAddr);
	}
	return a->shortAddr == b->shortAddr;
}

u8 tl_zbAdditionNeighborTableUpdate(tl_zb_addition_neighbor_entry_t *entry)
{
	tl_zb_addition_neighbor_entry_t *tbl = g_zb_neighborTbl.additionNeighborTbl;
	u8 n = g_zb_neighborTbl.additionNeighborNum;
	u8 i;
	u8 worst = 0xFF;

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
	if (n < TL_ZB_ADDITION_NEIGHBOR_TABLE_SIZE) {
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
