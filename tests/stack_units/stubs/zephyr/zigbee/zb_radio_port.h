/*
 * SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Stands for the radio port interface, which host tests do not use. */
#pragma once

#include <stdbool.h>
#include <stdint.h>

/* The part that platform/zephyr/drv_radio.h names in its inline functions. */
enum zb_radio_port_trx_state {
	ZB_RADIO_PORT_TRX_OFF = 0,
	ZB_RADIO_PORT_TRX_RX,
	ZB_RADIO_PORT_TRX_TX,
	ZB_RADIO_PORT_TRX_ED,
	ZB_RADIO_PORT_TRX_AUTO,
};

int zb_radio_port_set_channel(uint8_t channel);
int zb_radio_port_set_trx_state(enum zb_radio_port_trx_state state, uint8_t channel);
uint32_t zb_radio_port_clock_time_us(void);
bool zb_radio_port_clock_time_exceed(uint32_t ref_us, uint32_t span_us);
uint32_t zb_radio_port_clock_delta_to_us(uint32_t delta_us);
void zb_radio_port_update_filters(uint16_t pan_id, uint16_t short_addr, const uint8_t *ieee_addr);
