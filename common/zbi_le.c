/* SPDX-License-Identifier: Apache-2.0 */
/* Little-endian access to frames, out of line: one copy instead of one in every
 * module. RAM code must not call these, they live in flash. */
#include "zbi.h"

uint16_t zbi_get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

uint32_t zbi_get32(const uint8_t *p)
{
	return (uint32_t)zbi_get16(p) | ((uint32_t)zbi_get16(p + 2) << 16);
}

uint8_t *zbi_put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	return p + 2;
}

uint8_t *zbi_put32(uint8_t *p, uint32_t v)
{
	return zbi_put16(zbi_put16(p, (uint16_t)v), (uint16_t)(v >> 16));
}

void zbi_inc16(void *counter)
{
	uint16_t v;

	memcpy(&v, counter, sizeof v);
	v++;
	memcpy(counter, &v, sizeof v);
}

void zbi_inc32(void *counter)
{
	uint32_t v;

	memcpy(&v, counter, sizeof v);
	v++;
	memcpy(counter, &v, sizeof v);
}
