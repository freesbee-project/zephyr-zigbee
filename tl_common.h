/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Stands in for the vendor tl_common.h, which pulls in the chip_8258
 * platform. Imported sources that include "../tl_common.h" get the pieces of
 * it this port provides.
 */

#ifndef ZEPHYR_SUBSYS_ZIGBEE_TL_COMMON_H_
#define ZEPHYR_SUBSYS_ZIGBEE_TL_COMMON_H_

#include "tl_platform.h"
#include "common/static_assert.h"
#include "common/utility.h"
#include "os/ev_buffer.h"
#include "os/ev_queue.h"
#include "os/ev_poll.h"
#include "os/ev_timer.h"
#include "os/ev.h"
#include "drv_hw.h"
#include "drv_nv.h"
#include "drv_radio.h"
#include "zb_aes.h"

/* tlPrintf.h of the SDK: its debug output is off. */
#ifndef DEBUG
#define DEBUG(compileFlag, ...) do { } while (0)
#endif
#ifndef DEBUG_ARRAY
#define DEBUG_ARRAY(compileFlag, ...) do { } while (0)
#endif

#endif /* ZEPHYR_SUBSYS_ZIGBEE_TL_COMMON_H_ */
