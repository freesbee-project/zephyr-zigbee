# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(task_post_queue)

set(ZIGBEE_DIR ${ZEPHYR_ZIGBEE_MODULE_DIR})

target_sources(app PRIVATE
  src/main.c
  ${ZIGBEE_DIR}/platform/zephyr/ev_poll_zephyr.c
  ${ZIGBEE_DIR}/platform/zephyr/zb_task_queue_zephyr.c
  ${ZIGBEE_DIR}/platform/zephyr/zb_task_queue_router.c
)

# The test builds without the Zigbee subsystem, which defines this.
target_compile_definitions(app PRIVATE CONFIG_ZIGBEE_CALLBACK_QUEUE_DEPTH=64
  CONFIG_ZIGBEE_TASKQ_DEPTH=4 CONFIG_ZIGBEE_TASKQ_RX_DEPTH=4)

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
