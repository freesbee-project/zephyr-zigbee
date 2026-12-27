/* SPDX-License-Identifier: Apache-2.0 */
/* Little-endian access to frames, out of line: one copy instead of one in every
 * module. RAM code must not call these, they live in flash. */
#include "zbi.h"

u16 zbi_get16(const u8 *p)
{
	return (u16)(p[0] | ((u16)p[1] << 8));
}

u32 zbi_get32(const u8 *p)
{
	return (u32)zbi_get16(p) | ((u32)zbi_get16(p + 2) << 16);
}

u8 *zbi_put16(u8 *p, u16 v)
{
	p[0] = (u8)v;
	p[1] = (u8)(v >> 8);
	return p + 2;
}

u8 *zbi_put32(u8 *p, u32 v)
{
	return zbi_put16(zbi_put16(p, (u16)v), (u16)(v >> 16));
}

void zbi_inc16(void *counter)
{
	u16 v;

	memcpy(&v, counter, sizeof v);
	v++;
	memcpy(counter, &v, sizeof v);
}

void zbi_inc32(void *counter)
{
	u32 v;

	memcpy(&v, counter, sizeof v);
	v++;
	memcpy(counter, &v, sizeof v);
}
