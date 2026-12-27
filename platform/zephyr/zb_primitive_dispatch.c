/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */


#include "zb_common.h"
#include "../../zcl/zcl_include.h"

/*
 * GreenPower hook — zdp_services.c::zdo_deviceAnnounceIndicate consults
 * this callback to suppress dev_annce for proxy-table entries that GP
 * has already claimed. gpDeviceAnnounceCheckCb_t comes from
 * gp/dGP_stub.h (pulled in unconditionally via zb_common.h); this
 * weak NULL fallback covers builds where gp_sinkTab.c never overrides it
 * (CONFIG_ZIGBEE_GP=n, or GP without the sink role) — zdp_services.c
 * null-checks it before calling.
 */
gpDeviceAnnounceCheckCb_t g_gpDeviceAnnounceCheckCb __attribute__((weak)) = NULL;
