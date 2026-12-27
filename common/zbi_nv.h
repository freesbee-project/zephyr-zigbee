/* SPDX-License-Identifier: Apache-2.0 */
/* Walking NV records by index. The NV of the SDK has two sectors per module
 * and copies the live records into the other one when a sector is full; the
 * index entries left behind stay valid, so only the active sector may be read.
 */
#ifndef ZBI_NV_H
#define ZBI_NV_H

#include "zbi.h"
#include "drv_nv.h"

/* The sectors to walk for item of module: [*first, *end). A port that does not
 * tell the active sector has each of them walked. */
static inline void zbi_nvSectors(uint8_t module, uint8_t item, uint16_t len, uint8_t *first, uint8_t *end)
{
	itemIfno_t info;

	info.opIndex = 0;
	info.opSect = MODULE_SECTOR_NUM;
	/* Without "single" the driver reports where the item is. */
	(void)nv_flashReadNew(0, module, item, len, (uint8_t *)&info);
	if (info.opSect < MODULE_SECTOR_NUM) {
		*first = info.opSect;
		*end = (uint8_t)(info.opSect + 1);
	} else {
		*first = 0;
		*end = MODULE_SECTOR_NUM;
	}
}

#endif /* ZBI_NV_H */
