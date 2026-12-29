# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(radio_tx_complete)

set(ZIGBEE_DIR ${ZEPHYR_ZIGBEE_MODULE_DIR})

# main.c includes drv_radio_zephyr.c: the function under test is static. The
# functions it does not reach are dropped by the linker.
target_sources(app PRIVATE src/main.c)

# The test builds without the Zigbee subsystem, which defines these.
target_compile_definitions(app PRIVATE CONFIG_ZIGBEE_LOG_LEVEL=0
  CONFIG_ZIGBEE_COORDINATOR=1 COORDINATOR=1 ZB_COORDINATOR_ROLE=1)

target_include_directories(app PRIVATE
  ${ZIGBEE_DIR}
  ${ZIGBEE_DIR}/include
  ${ZIGBEE_DIR}/common
  ${ZIGBEE_DIR}/common/includes
  ${ZIGBEE_DIR}/os
  ${ZIGBEE_DIR}/mac/includes
  ${ZIGBEE_DIR}/nwk/includes
  ${ZIGBEE_DIR}/aps
  ${ZIGBEE_DIR}/ss
  ${ZIGBEE_DIR}/platform/zephyr
)
