/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * ev_buffer backed by Zephyr k_mem_slab.
 *
 * Buffer groups mirror ev_buffer.h constants:
 *   Group 0: 24 bytes total, 8 blocks
 *   Group 1: 60 bytes total, 8 blocks
 *   Group 2: 152 bytes total, 8 blocks
 *   Group 3: 512 bytes total, 2 blocks
 *
 * Each slab block holds an entire ev_bufItem_t (header + data). The
 * ev_bufItem_t header is 8 bytes (next ptr + groupIndex), so user data
 * capacity = group_size - 8 bytes (matches SMALL_BUFFER / LARGE_BUFFER).
 */
#include <zephyr/kernel.h>
#include <zephyr/zigbee/zb_types.h>
#include "ev_buffer.h"

K_MEM_SLAB_DEFINE_STATIC(buf_slab_0, BUFFER_GROUP_0, BUFFER_NUM_IN_GROUP0, 4);
K_MEM_SLAB_DEFINE_STATIC(buf_slab_1, BUFFER_GROUP_1, BUFFER_NUM_IN_GROUP1, 4);
K_MEM_SLAB_DEFINE_STATIC(buf_slab_2, BUFFER_GROUP_2, BUFFER_NUM_IN_GROUP2, 4);
K_MEM_SLAB_DEFINE_STATIC(buf_slab_3, BUFFER_GROUP_3, BUFFER_NUM_IN_GROUP3, 4);

static struct k_mem_slab *const slabs[] = {
	&buf_slab_0, &buf_slab_1, &buf_slab_2, &buf_slab_3,
};
static const uint16_t slab_sizes[] = {
	BUFFER_GROUP_0, BUFFER_GROUP_1, BUFFER_GROUP_2, BUFFER_GROUP_3,
};
#define NUM_SLABS ARRAY_SIZE(slabs)

/* Size of ev_bufItem_t header before data[] field */
#define HDR_SIZE  OFFSETOF(ev_bufItem_t, data)

#ifdef CONFIG_ZIGBEE_BUF_DEBUG
const void *volatile zb_buf_debug_caller;

void zb_buf_debug_fail(const char *what, const void *buf, const void *caller)
{
	zb_buf_debug_caller = caller;
	printk("zigbee: %s buffer %p, called from %p\n", what, buf, caller);
	k_panic();
}

uint8_t zb_ev_buf_used(uint8_t group)
{
	return (group < NUM_SLABS) ? (uint8_t)k_mem_slab_num_used_get(slabs[group]) : 0U;
}

static struct k_mem_slab *ev_buf_slab_of(const void *p)
{
	for (size_t i = 0; i < NUM_SLABS; i++) {
		if ((const char *)p >= slabs[i]->buffer &&
		    (const char *)p < slabs[i]->buffer +
				    slabs[i]->info.num_blocks * slabs[i]->info.block_size) {
			return slabs[i];
		}
	}
	return NULL;
}

/* A block that is already on the free list of its slab must not get there twice. */
static void ev_buf_check_release(struct k_mem_slab *slab, void *block, const void *caller)
{
	k_spinlock_key_t key = k_spin_lock(&slab->lock);
	const char *p = slab->free_list;

	for (uint32_t n = 0U; p != NULL && n < slab->info.num_blocks; n++) {
		if (p == block) {
			k_spin_unlock(&slab->lock, key);
			zb_buf_debug_fail("second release of an event", block, caller);
		}
		p = *(char *const *)p;
	}
	k_spin_unlock(&slab->lock, key);
}
#endif

void ev_buf_init(void)
{
	/* k_mem_slab is statically allocated; nothing to do */
}

void ev_buf_reset(void)
{
	/* Not supported */
}

uint8_t *ev_buf_allocate(uint16_t size)
{
	uint16_t needed = size + (uint16_t)HDR_SIZE;
	void *block = NULL;

	for (int i = 0; i < (int)NUM_SLABS; i++) {
		if (needed <= slab_sizes[i]) {
			if (k_mem_slab_alloc(slabs[i], &block, K_NO_WAIT) == 0) {
				ev_bufItem_t *item = (ev_bufItem_t *)block;

				item->next = NULL;
				item->groupIndex = (uint32_t)i;
				return item->data;
			}
		}
	}
	return NULL;
}

buf_sts_t ev_buf_free(uint8_t *pBuf)
{
	if (pBuf == NULL) {
		return BUFFER_INVALID_PARAMETER;
	}
	ev_bufItem_t *item = ev_buf_getHead(pBuf);
#ifdef CONFIG_ZIGBEE_BUF_DEBUG
	/* Only the address may be looked at until it is known to be a block. */
	if (!is_ev_buf(item) ||
	    ((uintptr_t)item - (uintptr_t)ev_buf_slab_of(item)->buffer) %
			    ev_buf_slab_of(item)->info.block_size != 0U) {
		zb_buf_debug_fail("release of a foreign pointer as an event", pBuf,
				  __builtin_return_address(0));
	}
	ev_buf_check_release(ev_buf_slab_of(item), item, __builtin_return_address(0));
#endif
	uint32_t idx = item->groupIndex;

	if (idx >= NUM_SLABS) {
		return BUFFER_INVALID_PARAMETER;
	}
	k_mem_slab_free(slabs[idx], item);
	return BUFFER_SUCC;
}

ev_bufItem_t *ev_buf_getHead(uint8_t *pd)
{
	return (ev_bufItem_t *)(pd - HDR_SIZE);
}

/* The stack tells event buffers from packet buffers with this. */
uint8_t is_ev_buf(void *arg)
{
	const char *p = arg;

	for (size_t i = 0; i < NUM_SLABS; i++) {
		const char *start = slabs[i]->buffer;
		size_t len = slabs[i]->info.num_blocks * slabs[i]->info.block_size;

		if (p >= start && p < start + len) {
			return 1;
		}
	}
	return 0;
}

uint16_t ev_buf_getFreeMaxSize(void)
{
	return (uint16_t)(BUFFER_GROUP_3 - HDR_SIZE);
}

uint8_t *long_ev_buf_get(void)
{
	return ev_buf_allocate((uint16_t)(BUFFER_GROUP_3 - HDR_SIZE));
}
