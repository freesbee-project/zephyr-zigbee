# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
# The coordinator of samples/native_sim_socket with a report of its buffers,
# built by ../run.py.

cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(zigbee_sim_coordinator)

set(SAMPLES ${CMAKE_CURRENT_SOURCE_DIR}/../../../samples)

target_sources(app PRIVATE
  src/stats.c
  ${SAMPLES}/native_sim_socket/src/main.c
  ${SAMPLES}/native_sim_socket/src/app_profile.c
  ${SAMPLES}/zigbee_shell/src/app_bdb.c
)

target_include_directories(app PRIVATE
  ${SAMPLES}/zigbee_shell/src
  ${ZEPHYR_ZIGBEE_MODULE_DIR}
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/include
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/common/includes
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/platform/zephyr
)
