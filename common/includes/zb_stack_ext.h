/* SPDX-License-Identifier: Apache-2.0 */
/* What the stack offers a platform port beyond the SDK headers. Included at the
 * end of zb_common.h. */
#ifndef ZB_STACK_EXT_H
#define ZB_STACK_EXT_H
/* Starts the one-second service of the stack; harmless when it runs. */
void zbi_secondClockStart(void);
/* Number of packet buffers that are not in use. */
uint8_t zb_buf_free_count(void);
/* A frame waits for transmission or is being transmitted. */
bool mac_txBusy(void);
/* For a radio that handles acknowledgements itself: the frame with this
 * sequence number was acknowledged. */
void mac_txAckReceived(uint8_t seq, bool pending, int8_t rssi);
/* The timer that waits for the network key runs. */
bool zdo_authWaitActive(void);
/* A rejoin with back off waits for its next attempt. */
bool zdo_rejoinBackoffActive(void);
/* A network discovery of the application runs. */
bool zdo_discoveryActive(void);
/* Cancels every procedure and timer of the network manager. */
void zdo_mgrAbort(void);
/* The poll timer of an end device, NULL while polling does not run. */
ev_timer_event_t *zdo_pollTimerGet(void);
/* Starts polling every periodMs; 0 stops it. */
void zdo_pollStart(uint32_t periodMs);
/* NLME-LEAVE.confirm, for a port that ends a membership itself. */
void zdo_nlmeLeaveCnf(void *buf);
/* Writes the record of a neighbour (child or parent) to NV. */
void nwk_neighborStore(const zb_normal_neighbor_entry_t *e);
/* Brings the beacon payload in the PIB up to date (router roles). */
void nwk_beaconPayloadUpdate(void);
/* Link status is being sent periodically (router roles). */
bool nwk_linkStatusRunning(void);
/* An active route to the short address exists (router roles). */
bool nwk_routeActive(uint16_t dst);
/* Link health of a router: unicasts to router neighbors that were and were not
 * acknowledged, and how often the parent was declared stale. */
void nwk_linkCounters(uint32_t *acked, uint32_t *unacked);
uint32_t nwk_parentStaleCount(void);
/* Stores a network key under its sequence number. */
void ss_nwkKeyPut(const uint8_t *key, uint8_t seq);
/* Makes the stored network key with this sequence number the active one. */
void ss_nwkKeyActivate(uint8_t seq);
#if ZB_ROUTER_ROLE
/* Gives a cold started router or coordinator its network key, as zb_init()
 * does: the configured one, or a random one. */
void nwkKeyInstall(void);
#endif

#endif /* ZB_STACK_EXT_H */
