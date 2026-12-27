/* SPDX-License-Identifier: Apache-2.0 */
/* What the MAC offers the NWK layer and the GP stub beyond the SDK headers.
 * Everything else crosses the layer boundary as primitives:
 * TL_Q_NWK2MAC downwards, TL_Q_MAC2NWK upwards (mac.md 14.3).
 * Data requests are passed by calling tl_zbMacMcpsDataRequestProc(). */
#ifndef MAC_IF_H
#define MAC_IF_H

#include "zbi.h"

/* Send one beacon request on the current channel; no confirm, no scan state
 * (mac.md 10, last paragraph). All roles. */
void mac_beaconRequestSend(void);

/* Implemented by NWK, router and coordinator: bring macBeaconPayload and its
 * length in the PIB up to date. The MAC calls it before building a beacon. */
void nwk_beaconPayloadUpdate(void);

#endif /* MAC_IF_H */
