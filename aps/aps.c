/* SPDX-License-Identifier: Apache-2.0 */
/* APS core (aps.md 1, 3, 6.6): AIB values and channel mask, initialisation,
 * the APS counter, request handles, the one-second tick and the stop of the
 * one-second clock. Who defines what: see aps_int.h. */
#include "zbi.h"
#include "zbi_tick.h"
#include "aps_int.h"
#include "zdo_if.h"

/* Channels 11..26 of the 2.4 GHz band, one bit per channel number. */
#define APS_SUPPORTED_CHANNELS 0x07fff800u

/* Data handles are 0x00..0x3f; 0x40 and above are stack internal. */
#define APS_DATA_HANDLE_NUM 0x40
#define APS_HANDLE_NONE     0xff

/* Defined in common/second_clock.c; not declared in a common header. */
void secondClockStop(void);

/* Last value handed out by aps_get_counter_value. */
static uint8_t apsCounter;
/* Next handle to try; allocation is cyclic. */
static uint8_t handleNext;

/* AIB values after aps_init (aps.md 3.1). */
static void aibInit(void)
{
	uint8_t win = APS_MAX_WINDOW_SIZE;

	aps_ib.aps_channel_mask = APS_SUPPORTED_CHANNELS;
	memset(aps_ib.aps_use_ext_panid, 0, sizeof(addrExt_t));
	aps_ib.aps_designated_coordinator = FALSE;
	aps_ib.aps_nonmember_radius = 2;
	aps_ib.aps_interframe_delay = APS_INTERFRAME_DELAY;
	if (win == 0) {
		win = 1;
	}
	if (win > 8) {
		win = 8; /* the acknowledgement bitfield has 8 bits */
	}
	aps_ib.aps_max_window_size = win;
	aps_ib.aps_fragment_payload_size = APS_FRAGMEMT_PAYLOAD_SIZE;
	aps_ib.aps_use_insecure_join = 1;
	aps_ib.aps_authenticated = 0;
	aps_ib.aps_zdo_restricted_mode = 0;
}

aps_status_t apsSetChnMsk(uint32_t chnMask)
{
	if ((chnMask & ~APS_SUPPORTED_CHANNELS) != 0) {
		return APS_STATUS_INVALID_PARAMETER;
	}
	aps_ib.aps_channel_mask = chnMask;
	return APS_STATUS_SUCCESS;
}

void aps_init(void)
{
	apsCounter = (uint8_t)ZB_RANDOM();
	handleNext = 0;

	aps_txInit();
	aps_fragInit();
	aps_rxInit();

	/* Reset first: a shorter stored table leaves entries behind otherwise. */
	aps_groupTblReset();
	if (aps_groupTblNvInit() != NV_SUCC) {
		aps_groupTblReset();
	}
	aps_init_group_num_set();

	aps_bindInit();
	aibInit();
}

uint8_t aps_get_counter_value(void)
{
	apsCounter++;
	return apsCounter;
}

uint8_t aps_get_current_counter_value(void)
{
	return apsCounter;
}

/* A handle that no transmission cache entry holds (aps.md 3.4). Frames whose
 * entry does not exist yet are not seen here; the cyclic order makes a clash
 * with them practically impossible. */
uint8_t aps_handleAlloc(void)
{
	uint8_t tries;

	for (tries = 0; tries < APS_DATA_HANDLE_NUM; tries++) {
		uint8_t cand = handleNext;

		handleNext = (uint8_t)((handleNext + 1) & (APS_DATA_HANDLE_NUM - 1));
		if (aps_txGet(cand) == NULL) {
			return cand;
		}
	}
	return APS_HANDLE_NONE;
}

void aps_secondTick(void)
{
	aps_txTick();
	aps_dupTick();
#if ZB_ROUTER_ROLE
	/* ZDO starts the value and acts on it (aps.md 3.1). */
	if (aps_ib.aps_parent_announce_timer != 0) {
		aps_ib.aps_parent_announce_timer--;
		if (aps_ib.aps_parent_announce_timer == 0) {
			zdo_parentAnnounceSend();
		}
	}
#endif
}

void apsCleanToStopSecondClock(void)
{
	if (!aps_txPending() && !aps_dupPending()) {
		secondClockStop();
	}
}
