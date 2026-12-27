/* SPDX-License-Identifier: Apache-2.0 */
/* APS binding table (aps.md 10): the table, its persistence and validation,
 * the migration of the table of SDK 3.6.7.5 and earlier, and the marks that
 * keep NWK address entries of binding destinations (nwk-tables.md 3, 4.3).
 * Who defines what: see aps_int.h.
 *
 * Table sizes come from APS_BINDING_TABLE_SIZE only. The table is one NV item,
 * written in a deferred task after each change. */
#include "aps_int.h"
#include "nwk_addr_map.h"
#include "drv_nv.h"
#include "zbi_nv.h"
#include "ev_buffer.h"
#include "zb_task_queue.h"

/* 14 octets in a packed build, as the flash of earlier firmware has it. */
#define BIND_REC_SIZE     ((uint16_t)sizeof(aps_binding_entry_t))
#define BIND_ADDR_REC_LEN 10 /* NV_ITEM_ADDRESS_FOR_BIND: mask, extended */
#define BIND_MASK_BITS    16 /* bit i of the NWK mask is table entry i */
#define BIND_LEGACY_MAX   8  /* largest table of the old format */

typedef char apsBindLegacyCheck[(sizeof(aps_bind_tbl_t) == 20) ? 1 : -1];

static bool bindSavePending;
static bool bindSaveQueued;

/* Octets of the old format for n elements (aps.md 10.4). 32 bits, so that a
 * large n cannot wrap around to a stored length. */
static uint32_t legacyLen(uint32_t n)
{
	return 4u + n * sizeof(aps_bind_tbl_t) + n * n * sizeof(boundTblMapList_t);
}

/* Address records of NV_MODULE_ADDRESS_TABLE per sector. */
#define BIND_IDX_NUM ((uint16_t)MODULE_IDX_NUM(NV_MODULE_ADDRESS_TABLE))

static uint8_t bindSize(void)
{
	return APS_BINDING_TABLE_SIZE;
}

static bool entryIsLong(const aps_binding_entry_t *e)
{
	return e->dstAddrMode == APS_LONG_DSTADDR_WITHEP;
}

/* Two used entries are the same binding. */
static bool entryEqual(const aps_binding_entry_t *a, const aps_binding_entry_t *b)
{
	if (a->clusterId != b->clusterId || a->srcEp != b->srcEp ||
	    a->dstAddrMode != b->dstAddrMode) {
		return FALSE;
	}
	if (!entryIsLong(a)) {
		return a->groupAddr == b->groupAddr;
	}
	return memcmp(a->dstExtAddrInfo.extAddr, b->dstExtAddrInfo.extAddr, EXT_ADDR_LEN) == 0 &&
	       a->dstExtAddrInfo.dstEp == b->dstExtAddrInfo.dstEp;
}

/* Index of the binding among the first n entries, or n. */
static uint8_t bindFind(const aps_binding_entry_t *key, uint8_t n)
{
	uint8_t i;

	for (i = 0; i < n; i++) {
		if (entryEqual(&g_apsBindingTbl[i], key)) {
			break;
		}
	}
	return i;
}

static uint8_t bindCount(void)
{
	uint8_t i, n = bindSize(), cnt = 0;

	for (i = 0; i < n; i++) {
		if (g_apsBindingTbl[i].used) {
			cnt++;
		}
	}
	return cnt;
}

/* Removes entry i of count used entries, closing the gap. */
static void bindRemoveAt(uint8_t i, uint8_t count)
{
	memmove(&g_apsBindingTbl[i], &g_apsBindingTbl[i + 1],
		(uint32_t)(count - 1 - i) * sizeof(aps_binding_entry_t));
	memset(&g_apsBindingTbl[count - 1], 0, sizeof(aps_binding_entry_t));
}

/* ---- NWK address marks (aps.md 10.3) -------------------------------------- */

/* Recomputes the mark and the stored mask of an extended address from the
 * table. The mask keeps entries 0..15; the mark also counts the others. With
 * gone, no binding names the address any more and the NWK record is deleted. */
static void nwkMarkUpdate(const uint8_t *ext, bool gone)
{
	zb_addrForBind_t rec;
	uint8_t i, n = bindSize();
	bool any = FALSE;
	uint16_t idx;

	memset(&rec, 0, sizeof rec);
	memcpy(rec.dstExtAddr, ext, EXT_ADDR_LEN);
	if (gone) {
		(void)nwk_bindAddrInfoDelete(&rec);
	} else {
		for (i = 0; i < n; i++) {
			const aps_binding_entry_t *e = &g_apsBindingTbl[i];

			if (!e->used || !entryIsLong(e) ||
			    memcmp(e->dstExtAddrInfo.extAddr, ext, EXT_ADDR_LEN) != 0) {
				continue;
			}
			any = TRUE;
			if (i < BIND_MASK_BITS) {
				rec.mask_dstTable |= (uint16_t)(1u << i);
			}
		}
		(void)nwk_bindAddrInfoUpdate(&rec);
	}
	if (zb_idxByExtAddr(&idx, (uint8_t *)ext) == 0) {
		zb_addrMappingForBind(any, idx);
	}
}

/* ---- persistence (aps.md 10.2) -------------------------------------------- */

static bool bindWriteNow(void)
{
	return nv_flashWriteNew(1, NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE_V2,
				(uint16_t)(bindSize() * BIND_REC_SIZE),
				(uint8_t *)g_apsBindingTbl) == NV_SUCC;
}

static void bindSaveTask(void *arg)
{
	(void)arg;
	bindSaveQueued = FALSE;
	if (!bindSavePending) {
		return;
	}
	bindSavePending = FALSE;
	(void)bindWriteNow();
}

/* The table changed: write it in a task. One task serves all changes. */
static void bindChanged(void)
{
	bindSavePending = TRUE;
	if (!bindSaveQueued) {
		bindSaveQueued = TRUE;
		if (zb_TaskPost(bindSaveTask, NULL) != ZB_RET_OK) {
			bindSaveQueued = FALSE;
		}
	}
}

/* Drops entries that are not in use or not of a valid destination mode, and
 * duplicates; the rest is closed up. Run on a table read from NV. */
static void bindSanitize(void)
{
	uint8_t i, out = 0, n = bindSize();

	for (i = 0; i < n; i++) {
		const aps_binding_entry_t *e = &g_apsBindingTbl[i];

		if (e->used != 1 ||
		    (e->dstAddrMode != APS_SHORT_GROUPADDR_NOEP && !entryIsLong(e)) ||
		    bindFind(e, out) < out) {
			continue;
		}
		if (out != i) {
			g_apsBindingTbl[out] = *e;
		}
		out++;
	}
	if (out < n) {
		memset(&g_apsBindingTbl[out], 0, (n - out) * sizeof(aps_binding_entry_t));
	}
}

/* ---- legacy table (aps.md 10.4) ------------------------------------------- */

/* Walks the NV records of binding addresses of the old format. d < 0 removes
 * them all; else the IEEE address of the record whose mask has bit d is read. */
static bool legacyAddrRecords(int d, uint8_t *ext)
{
	uint8_t rec[BIND_ADDR_REC_LEN];
	uint8_t s;
	uint8_t end;
	uint16_t i;

	zbi_nvSectors(NV_MODULE_ADDRESS_TABLE, NV_ITEM_ADDRESS_FOR_BIND, BIND_ADDR_REC_LEN, &s,
		      &end);
	for (; s < end; s++) {
		for (i = 0; i < BIND_IDX_NUM; i++) {
			if (nv_flashReadByIndex(NV_MODULE_ADDRESS_TABLE, NV_ITEM_ADDRESS_FOR_BIND,
						s, i, BIND_ADDR_REC_LEN, rec) != NV_SUCC) {
				continue;
			}
			if (d < 0) {
				(void)nv_itemDeleteByIndex(NV_MODULE_ADDRESS_TABLE,
							   NV_ITEM_ADDRESS_FOR_BIND, s, i);
			} else if (((zbi_get16(rec) >> d) & 1u) != 0) {
				memcpy(ext, rec + 2, EXT_ADDR_LEN);
				return TRUE;
			}
		}
	}
	return FALSE;
}

/* Appends the valid bindings of the old table of n elements to the table. */
static void legacyConvert(const uint8_t *old, uint8_t n)
{
	uint16_t k;
	uint8_t used = bindCount();
	uint16_t mapOff = (uint16_t)(4u + n * sizeof(aps_bind_tbl_t));

	for (k = 0; k < (uint16_t)n * n && used < bindSize(); k++) {
		boundTblMapList_t map;
		aps_bind_tbl_t srcEl, dstEl;
		aps_binding_entry_t cand;
		uint8_t s, d;

		memcpy(&map, old + mapOff + 2 * k, sizeof map);
		s = map.srcTblIdx;
		d = map.dstTblIdx;
		if (s >= n || d >= n) {
			continue;
		}
		memcpy(&srcEl, old + 4 + s * sizeof(aps_bind_tbl_t), sizeof srcEl);
		memcpy(&dstEl, old + 4 + d * sizeof(aps_bind_tbl_t), sizeof dstEl);
		if (!srcEl.src_table.used || !dstEl.dst_table.used) {
			continue;
		}

		memset(&cand, 0, sizeof cand);
		cand.used = 1;
		cand.clusterId = srcEl.src_table.cluster_id;
		cand.srcEp = srcEl.src_table.src_ep;
		if (dstEl.dst_table.dst_addr_mode == APS_BIND_DST_ADDR_GROUP) {
			cand.dstAddrMode = APS_SHORT_GROUPADDR_NOEP;
			cand.groupAddr = dstEl.dst_table.group_addr;
		} else {
			cand.dstAddrMode = APS_LONG_DSTADDR_WITHEP;
			if (!legacyAddrRecords(d, cand.dstExtAddrInfo.extAddr)) {
				continue;
			}
			cand.dstExtAddrInfo.dstEp = dstEl.dst_table.long_addr.dst_end;
		}

		if (bindFind(&cand, used) < used) {
			continue;
		}
		g_apsBindingTbl[used] = cand;
		used++;
	}
}

void aps_userBindingTblRestore(void *oldTbl, uint16_t tblSize, uint16_t eleNum)
{
	uint16_t storedLen = 0;
	uint8_t *buf = (uint8_t *)oldTbl;
	uint8_t i;

	if (buf == NULL || eleNum == 0 || tblSize != legacyLen(eleNum)) {
		return;
	}
	if (nv_flashSingleItemSizeGet(NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE, &storedLen) !=
		    NV_SUCC ||
	    storedLen != tblSize) {
		return;
	}
	if (nv_flashReadNew(1, NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE, tblSize, buf) != NV_SUCC) {
		return;
	}

	legacyConvert(buf, (uint8_t)eleNum);
	/* The old table goes only once the new one is stored: after a failed
	 * write the next start converts again. */
	if (bindWriteNow()) {
		(void)nv_flashSingleItemRemove(NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE, tblSize);
		(void)legacyAddrRecords(-1, NULL);
	}
	/* The address records follow the converted table. */
	for (i = 0; i < bindSize(); i++) {
		if (g_apsBindingTbl[i].used && entryIsLong(&g_apsBindingTbl[i])) {
			nwkMarkUpdate(g_apsBindingTbl[i].dstExtAddrInfo.extAddr, FALSE);
		}
	}
}

/* ---- initialisation ------------------------------------------------------- */

void aps_bindInit(void)
{
	uint16_t len = (uint16_t)(bindSize() * BIND_REC_SIZE);
	uint8_t i;
	nv_sts_t sts;

	memset(g_apsBindingTbl, 0, len);
	bindSavePending = FALSE;
	nv_itemLengthCheckAdd(NV_ITEM_APS_BINDING_TABLE_V2, len);

	{
		uint16_t stored = 0;
		uint16_t readLen = len;

		/* A table stored by a build with fewer entries is read at its own
		 * length. */
		if (nv_flashSingleItemSizeGet(NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE_V2,
					      &stored) == NV_SUCC &&
		    stored != 0 && stored < len && stored % BIND_REC_SIZE == 0) {
			readLen = stored;
		}
		sts = nv_flashReadNew(1, NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE_V2, readLen,
				      (uint8_t *)g_apsBindingTbl);
		if (sts == NV_SUCC) {
			bindSanitize();
		} else {
			memset(g_apsBindingTbl, 0, len);
		}
		if (sts == NV_ITEM_NOT_FOUND) {
			/* Only when the new item is absent: migrate the old one, if its
			 * length is that of a table of 1..8 elements. */
			uint16_t oldLen = 0;
			uint8_t n;

			if (nv_flashSingleItemSizeGet(NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE,
						      &oldLen) == NV_SUCC) {
				for (n = 1; n <= BIND_LEGACY_MAX; n++) {
					uint8_t *old;

					if (legacyLen(n) != oldLen) {
						continue;
					}
					old = ev_buf_allocate(oldLen);
					if (old != NULL) {
						aps_userBindingTblRestore(old, oldLen, n);
						ev_buf_free(old);
					}
					break;
				}
			}
		}
	}

	/* The marks of the loaded bindings, in RAM only: NWK's own records are
	 * loaded by NWK. */
	for (i = 0; i < bindSize(); i++) {
		uint16_t idx;

		if (g_apsBindingTbl[i].used && entryIsLong(&g_apsBindingTbl[i]) &&
		    zb_idxByExtAddr(&idx, g_apsBindingTbl[i].dstExtAddrInfo.extAddr) == 0) {
			zb_addrMappingForBind(1, idx);
		}
	}
}

/* ---- SDK functions -------------------------------------------------------- */

static void bindKey(aps_binding_entry_t *key, const aps_me_bind_req_t *amr)
{
	memset(key, 0, sizeof *key);
	key->used = 1;
	key->clusterId = (uint16_t)(amr->cid16_l | ((uint16_t)amr->cid16_h << 8));
	key->srcEp = amr->src_ep;
	key->dstAddrMode = amr->dst_addr_mode;
	if (entryIsLong(key)) {
		memcpy(key->dstExtAddrInfo.extAddr, amr->dst_ext_addr, EXT_ADDR_LEN);
		key->dstExtAddrInfo.dstEp = amr->dst_ep;
	} else {
		key->groupAddr = amr->dst_group_addr;
	}
}

aps_status_t aps_me_bind_req(aps_me_bind_req_t *amr)
{
	aps_binding_entry_t cand;
	uint8_t used = bindCount();

	if (used >= bindSize()) {
		return APS_STATUS_TABLE_FULL;
	}
	if (amr->dst_addr_mode != APS_SHORT_GROUPADDR_NOEP &&
	    amr->dst_addr_mode != APS_LONG_DSTADDR_WITHEP) {
		return APS_STATUS_INVALID_PARAMETER;
	}

	bindKey(&cand, amr);
	if (bindFind(&cand, used) < used) {
		return APS_STATUS_SUCCESS;
	}
	g_apsBindingTbl[used] = cand;
	if (entryIsLong(&cand)) {
		nwkMarkUpdate(cand.dstExtAddrInfo.extAddr, FALSE);
	}
	bindChanged();
	return APS_STATUS_SUCCESS;
}

aps_status_t aps_me_unbind_req(aps_me_unbind_req_t *amr)
{
	aps_binding_entry_t key;
	uint8_t count = bindCount(), i;

	bindKey(&key, amr);
	i = bindFind(&key, count);
	if (i == count) {
		return APS_STATUS_INVALID_BINDING;
	}
	bindRemoveAt(i, count);
	if (entryIsLong(&key)) {
		nwkMarkUpdate(key.dstExtAddrInfo.extAddr, FALSE);
	}
	bindChanged();
	return APS_STATUS_SUCCESS;
}

aps_status_t aps_search_dst_from_bind_tbl(aps_data_req_t *apsreq, bind_dst_list_tbl *bindList)
{
	uint8_t i, n = bindSize(), cnt = 0;

	for (i = 0; i < n; i++) {
		const aps_binding_entry_t *e = &g_apsBindingTbl[i];
		bind_dst_list *d;

		if (!e->used) {
			break;
		}
		if (e->clusterId != apsreq->cluster_id || e->srcEp != apsreq->src_endpoint) {
			continue;
		}
		if (cnt >= n) {
			break; /* the caller's room is APS_BINDING_TABLE_SIZE */
		}
		d = &bindList->list[cnt];
		d->dst_addr_mode = e->dstAddrMode;
		if (entryIsLong(e)) {
			memcpy(d->aps_addr.dst_ext_addr, e->dstExtAddrInfo.extAddr, EXT_ADDR_LEN);
			d->aps_addr.dst_endpoint = e->dstExtAddrInfo.dstEp;
		} else {
			d->aps_addr.dst_group_addr = e->groupAddr;
		}
		cnt++;
	}
	bindList->totalCnt = cnt;
	bindList->txCnt = 0;
	return cnt != 0 ? APS_STATUS_SUCCESS : APS_STATUS_NO_BOUND_DEVICE;
}

bool aps_bindingTblMatched(uint16_t clusterID, uint8_t srcEp)
{
	uint8_t i, n = bindSize();

	for (i = 0; i < n; i++) {
		const aps_binding_entry_t *e = &g_apsBindingTbl[i];

		if (e->used && e->clusterId == clusterID && e->srcEp == srcEp) {
			return TRUE;
		}
	}
	return FALSE;
}

aps_binding_entry_t *aps_bindingTblEntryGet(void)
{
	return g_apsBindingTbl;
}

uint8_t aps_bindingTblEntryNum(void)
{
	return bindCount();
}

void aps_bindingTblEntryDelByDstExtAddr(addrExt_t extAddr)
{
	uint8_t key[EXT_ADDR_LEN];
	uint8_t count = bindCount(), i = 0;
	bool changed = FALSE;

	memcpy(key, extAddr, EXT_ADDR_LEN);
	while (i < count) {
		const aps_binding_entry_t *e = &g_apsBindingTbl[i];

		if (entryIsLong(e) && memcmp(e->dstExtAddrInfo.extAddr, key, EXT_ADDR_LEN) == 0) {
			bindRemoveAt(i, count);
			count--;
			changed = TRUE;
			continue; /* the entry that moved into i is looked at next */
		}
		i++;
	}
	if (changed) {
		nwkMarkUpdate(key, TRUE);
		bindChanged();
	}
}

void aps_bindingTab_clear(void)
{
	uint8_t i, n = bindSize();

	for (i = 0; i < n; i++) {
		if (g_apsBindingTbl[i].used && entryIsLong(&g_apsBindingTbl[i])) {
			nwkMarkUpdate(g_apsBindingTbl[i].dstExtAddrInfo.extAddr, TRUE);
		}
	}
	memset(g_apsBindingTbl, 0, (uint16_t)n * BIND_REC_SIZE);
	bindSavePending = FALSE;
	(void)nv_flashSingleItemRemove(NV_MODULE_APS, NV_ITEM_APS_BINDING_TABLE_V2,
				       (uint16_t)n * BIND_REC_SIZE);
}
