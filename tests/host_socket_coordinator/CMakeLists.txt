# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr COMPONENTS unittest REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(host_socket_coordinator)

target_sources(testbinary PRIVATE
  main.c
  coord_logic.c
  coord_ccm.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../common/zb_native_sim_socket_medium.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../common/zb_native_sim_socket_medium_model.c
)

target_include_directories(testbinary PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../common
  ${ZEPHYR_ZIGBEE_MODULE_DIR}/include
)
