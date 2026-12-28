# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
# samples/switch as a device that polls its parent, built by ../run.py.

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zigbee_sim_end_device)

set(SAMPLES ${CMAKE_CURRENT_SOURCE_DIR}/../../../samples)

target_sources(app PRIVATE
  src/poll.c
  ${SAMPLES}/switch/src/main.c
  ${SAMPLES}/common/app_common.c
  ${SAMPLES}/zigbee_shell/src/app_bdb.c
)
target_compile_definitions(app PRIVATE
  APP_MODEL_ID="TL-OnOffSwitch"
  APP_POWER_SOURCE=0x03
)
target_include_directories(app PRIVATE
  ${SAMPLES}/common
  ${SAMPLES}/zigbee_shell/src
  ${ZEPHYR_ZIGBEE_MODULE_DIR}
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/include
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/common/includes
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/platform/zephyr
)
