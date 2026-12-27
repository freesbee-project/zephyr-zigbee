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

#endif /* ZB_STACK_EXT_H */
