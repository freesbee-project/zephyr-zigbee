# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0

if(NOT CONFIG_ZIGBEE)
  return()
endif()

# Only expose the public Zephyr-facing include dir globally.
# SDK-internal dirs (common, os, mac/includes, etc.) are library-private
# to avoid shadowing standard headers (e.g. common/string.h vs <string.h>).
zephyr_include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/include
)

zephyr_library_named(subsys__zigbee)

if(CONFIG_ZIGBEE_COORDINATOR)
  set(ZIGBEE_ROLE_DEFS
    ZB_COORDINATOR_ROLE=1
    ZB_ROUTER_ROLE=1
    END_DEVICE=0
    ROUTER=0
    COORDINATOR=1)
elseif(CONFIG_ZIGBEE_ROUTER)
  set(ZIGBEE_ROLE_DEFS
    ZB_ROUTER_ROLE=1
    ROUTER=1
    END_DEVICE=0
    COORDINATOR=0)
else()
  set(ZIGBEE_ROLE_DEFS
    ZB_ED_ROLE=1
    END_DEVICE=1
    ROUTER=0
    COORDINATOR=0)
endif()

zephyr_library_compile_definitions(
  ${ZIGBEE_ROLE_DEFS}
  NV_ENABLE=1
  SECURITY_ENABLE=1
  ZCL_REPORTING_TABLE_NUM=${CONFIG_ZIGBEE_ZCL_REPORTING_TABLE_SIZE}
)

# Vendor zb_config.h ties GP_SUPPORT_ENABLE to ZB_ROUTER_ROLE alone; this
# port gates it behind its own CONFIG_ZIGBEE_GP instead so GP stays off by
# default even on router builds. ZCL_GP_SUPPORT is the matching app-level
# opt-in that zcl_config.h turns into ZCL_GREEN_POWER, gating
# zcl_greenPower.c (the ZCL command (de)serializers gp/*.c calls into).
zephyr_library_compile_definitions_ifdef(CONFIG_ZIGBEE_GP
  GP_SUPPORT_ENABLE=1
  ZCL_GP_SUPPORT=1
)
zephyr_compile_definitions_ifdef(CONFIG_ZIGBEE_GP_SINK GP_BASIC_COMBO=1)

# ZCL_OTA_SUPPORT is turned into ZCL_OTA by zcl_config.h, which gates the OTA
# cluster code. Public so that applications see the same ZCL layout.
zephyr_compile_definitions_ifdef(CONFIG_ZIGBEE_OTA ZCL_OTA_SUPPORT=1)

# zcl_config.h turns each ZCL_<NAME>_SUPPORT into ZCL_<NAME>, which gates the
# cluster code and its declarations. Public so that applications see the same
# ZCL layout as the library.
set(zigbee_zcl_clusters
  POWER_CFG
  DEV_TEMPERATURE_CFG
  GROUP
  SCENE
  ON_OFF
  ON_OFF_SWITCH_CFG
  LEVEL_CTRL
  ALARMS
  TIME
  RSSI_LOCATION
  DIAGNOSTICS
  POLL_CTRL
  BINARY_INPUT
  BINARY_OUTPUT
  MULTISTATE_INPUT
  MULTISTATE_OUTPUT
  ILLUMINANCE_MEASUREMENT
  ILLUMINANCE_LEVEL_SENSING
  TEMPERATURE_MEASUREMENT
  RELATIVE_HUMIDITY
  OCCUPANCY_SENSING
  ELECTRICAL_MEASUREMENT
  LIGHT_COLOR_CONTROL
  THERMOSTAT
  FAN_CONTROL
  THERMOSTAT_UI_CFG
  DOOR_LOCK
  WINDOW_COVERING
  IAS_ZONE
  IAS_ACE
  IAS_WD
  METERING
  ZLL_COMMISSIONING
  WWAH
)
foreach(cluster ${zigbee_zcl_clusters})
  zephyr_compile_definitions_ifdef(CONFIG_ZIGBEE_ZCL_${cluster} ZCL_${cluster}_SUPPORT=1)
endforeach()

# Library-private include dirs — not visible to the rest of the build
zephyr_library_include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}/platform/zephyr
  ${CMAKE_CURRENT_SOURCE_DIR}/pm
  ${CMAKE_CURRENT_SOURCE_DIR}/ncp/zstack
  ${CMAKE_CURRENT_SOURCE_DIR}/ncp/ezsp
  ${CMAKE_CURRENT_SOURCE_DIR}/os
  ${CMAKE_CURRENT_SOURCE_DIR}/common
  ${CMAKE_CURRENT_SOURCE_DIR}/common/includes
  ${CMAKE_CURRENT_SOURCE_DIR}/af
  ${CMAKE_CURRENT_SOURCE_DIR}/aps
  ${CMAKE_CURRENT_SOURCE_DIR}/bdb/includes
  ${CMAKE_CURRENT_SOURCE_DIR}/gp
  ${CMAKE_CURRENT_SOURCE_DIR}/ota
  ${CMAKE_CURRENT_SOURCE_DIR}/ss
  ${CMAKE_CURRENT_SOURCE_DIR}/mac
  ${CMAKE_CURRENT_SOURCE_DIR}/mac/includes
  ${CMAKE_CURRENT_SOURCE_DIR}/nwk
  ${CMAKE_CURRENT_SOURCE_DIR}/nwk/includes
  ${CMAKE_CURRENT_SOURCE_DIR}/zdo
  ${CMAKE_CURRENT_SOURCE_DIR}/zcl
  ${CMAKE_CURRENT_SOURCE_DIR}/zcl/zll_commissioning
  ${CMAKE_CURRENT_SOURCE_DIR}/zbapi
  ${CMAKE_CURRENT_SOURCE_DIR}
)

# Platform / OS abstraction
zephyr_library_sources(
  platform/zephyr/ev_buffer_zephyr.c
  os/ev_queue.c
  platform/zephyr/ev_timer_zephyr.c
  platform/zephyr/ev_poll_zephyr.c
  platform/zephyr/zb_task_queue_zephyr.c
  platform/zephyr/zb_main.c
  platform/zephyr/drv_hw_zephyr.c
  platform/zephyr/drv_radio_map.c
  platform/zephyr/drv_radio_zephyr.c
  platform/zephyr/drv_nv_zephyr.c
  platform/zephyr/zb_aes.c
  platform/zephyr/zb_persistence_zephyr.c
  platform/zephyr/zb_primitive_dispatch.c
)

zephyr_library_sources_ifdef(CONFIG_ZIGBEE_AES_SOFTWARE platform/zephyr/zb_aes_sw.c)

if(NOT CONFIG_ENTROPY_DEVICE_RANDOM_GENERATOR
   AND NOT CONFIG_XOSHIRO_RANDOM_GENERATOR
   AND NOT CONFIG_TIMER_RANDOM_GENERATOR
   AND NOT CONFIG_ARM64_RANDOM_GENERATOR)
  zephyr_library_sources(platform/zephyr/drv_rand_zephyr.c)
endif()
zephyr_library_sources_ifdef(CONFIG_NET_L2_CUSTOM_IEEE802154
  platform/zephyr/zb_radio_l2.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_RADIO_PORT_GENERIC
  platform/zephyr/zb_radio_port_generic.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_RADIO_PORT_GENERIC
  platform/zephyr/zb_radio_port_generic_hooks.c
)

# Common utilities
# The clean-room stack (libzigbee). Its buffer pool comes with it; the task
# queues are the port's.
zephyr_library_sources(
  af/af_data.c
  aps/aps.c
  aps/aps_bind.c
  aps/aps_frag.c
  aps/aps_intrp.c
  aps/aps_rx.c
  aps/aps_tx.c
  common/second_clock.c
  common/zb_buffer.c
  common/zb_timer.c
  common/zbi_le.c
  mac/mac.c
  mac/mac_data.c
  mac/mac_frame.c
  mac/mac_indirect.c
  mac/mac_mlme.c
  mac/mac_rx.c
  mac/mac_tx.c
  nwk/nwk.c
  nwk/nwk_addr_map.c
  nwk/nwk_brc.c
  nwk/nwk_cmd.c
  nwk/nwk_conflict.c
  nwk/nwk_discovery.c
  nwk/nwk_enddev.c
  nwk/nwk_formation.c
  nwk/nwk_hdr.c
  nwk/nwk_join.c
  nwk/nwk_leave.c
  nwk/nwk_link.c
  nwk/nwk_neighbor.c
  nwk/nwk_nv.c
  nwk/nwk_parent.c
  nwk/nwk_pend.c
  nwk/nwk_route.c
  nwk/nwk_rx.c
  nwk/nwk_tx.c
  nwk/nwk_util.c
  ss/ss_ccm.c
  ss/ss_cmd.c
  ss/ss_frame.c
  ss/ss_ib.c
  ss/ss_tc.c
  zbapi/zb_api.c
  zbapi/zb_init.c
  zbapi/zb_zdp_api.c
  zdo/zdo.c
  zdo/zdo_leave.c
  zdo/zdo_mgr.c
  zdo/zdo_post.c
  zdo/zdp_client.c
  zdo/zdp_mgmt.c
  zdo/zdp_server.c
)

zephyr_library_sources(
  common/list.c
  common/mempool.c
  common/ringbuffer.c
  common/zb_minimal_ccm.c
  common/utility.c
  common/zb_config.c
)

# MAC layer
zephyr_library_sources(
  mac/mac_phy.c
  mac/mac_pib.c
)

# Upper layers (open-source SDK files)
zephyr_library_sources(
  af/zb_af.c
  aps/aps_group.c
  ss/ss_nv.c
  nwk/nwk_schedule_fallback.c
)

if(CONFIG_ZIGBEE_COORDINATOR OR CONFIG_ZIGBEE_ROUTER OR CONFIG_ZIGBEE_ED)
  zephyr_library_sources(
    platform/zephyr/zb_task_queue_router.c
  )
endif()

zephyr_library_sources_ifdef(CONFIG_ZIGBEE_BDB bdb/bdb.c bdb/bdb_base.c)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_BDB platform/zephyr/zb_bdb_bootstrap.c)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_SEARCH_WINDOW platform/zephyr/zb_search.c)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_ZBHCI_UART
  ncp/zbhci/zb_zbhci_uart.c
  ncp/zbhci/zb_zbhci_cmd.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_ZSTACK_NCP
  ncp/zstack/zb_znp_uart.c
  ncp/zstack/zb_znp_frame.c
  ncp/zstack/zb_znp_nv.c
  ncp/zstack/zb_znp_net.c
  ncp/zstack/zb_znp_tables.c
  ncp/zstack/zb_znp_keys.c
  ncp/zstack/zb_znp_persist.c
  ncp/zstack/zb_znp_sys.c
  ncp/zstack/zb_znp_zdo.c
  ncp/zstack/zb_znp_af.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_EZSP_NCP
  ncp/ezsp/zb_ezsp_uart.c
  ncp/ezsp/zb_ezsp_session.c
  ncp/ezsp/zb_ezsp_ash.c
  ncp/ezsp/zb_ezsp_frame.c
  ncp/ezsp/zb_ezsp_cmd_core.c
  ncp/ezsp/zb_ezsp_cmd_net.c
  ncp/ezsp/zb_ezsp_cmd_aps.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_OTA ota/ota.c ota/otaEpCfg.c)
# The imported MAC hands Green Power confirms to cGp_dataCnf on every router
# build, because the vendor ties GP_SUPPORT_ENABLE to ZB_ROUTER_ROLE. This port
# gates the GP feature on CONFIG_ZIGBEE_GP instead, so build the two stubs the
# MAC links against regardless; they stay inert while the feature is off.
if((CONFIG_ZIGBEE_ROUTER OR CONFIG_ZIGBEE_COORDINATOR) AND NOT CONFIG_ZIGBEE_GP)
  zephyr_library_sources(gp/gp_stub.c gp/gp_base.c gp/gp_sec.c)
endif()
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_GP
  gp/gp_stub.c
  gp/gp_base.c gp/gp_sec.c
  gp/gp.c gp/gp_proxy.c gp/gp_sink.c
  gp/gp_proxyTab.c gp/gp_sinkTab.c
  gp/gp_trans.c gp/gp_transCfg.c
  gp/gpEpCfg.c)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_WWAH wwah/wwah.c wwah/wwahEpCfg.c)

# ZCL
add_subdirectory_ifdef(CONFIG_ZIGBEE_ZCL zcl)

# ED-specific Zephyr persistence/bootstrap hooks.  Join, rejoin, polling and
# ZDO requests themselves are implemented by the vendor-derived NWK/ZDO/API
# sources above; this file only contains the small ED platform seam.
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_ED
  nwk/nwk_ed_libzigbee.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_ED
  pm/zb_ed_poll.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_SLEEPY_DEEP
  pm/zb_ed_sleep.c
)

# FFD Zephyr-port bootstrap glue (formation/parenting bring-up).
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_ROUTER
  nwk/nwk_router_bootstrap.c
)
zephyr_library_sources_ifdef(CONFIG_ZIGBEE_COORDINATOR
  nwk/nwk_router_bootstrap.c
)
# Role-agnostic Zephyr-port glue: af_dataSend (outbound ZDO/ZCL APS -> NLDE) and
# the zdo_cfg_attributes SYS_INIT that network discovery needs (non-zero scan
# attempts/duration). Shared by all full-stack roles.
if(CONFIG_ZIGBEE_COORDINATOR OR CONFIG_ZIGBEE_ROUTER OR CONFIG_ZIGBEE_ED)
  zephyr_library_sources(zdo/zdo_zephyr_glue.c)
endif()


# The Zephyr persistence layer owns zb_info_save(): it writes a versioned blob
# covering the network context and the frame counter, where the imported stack
# only stores g_zbInfo. Rename the imported definition rather than patching the
# imported file, so the port's implementation is the one the stack reaches.
set_source_files_properties(zbapi/zb_init.c
  PROPERTIES COMPILE_DEFINITIONS zb_info_save=zb_info_save_imported)

# The radio driver sends and waits for the acknowledgement in one call, and the
# completion is posted to the Zigbee thread.
set_property(SOURCE mac/mac_tx.c APPEND PROPERTY COMPILE_DEFINITIONS MAC_TX_IRQ_GUARD_US=50000)

# Espressif's PHY library has an rf_init() of its own.
set_property(SOURCE mac/mac_tx.c APPEND PROPERTY COMPILE_DEFINITIONS rf_init=zb_rf_init)

# The pool size the application asks for; the role default otherwise. Global,
# as the pool is declared in a header that applications include.
if(CONFIG_ZIGBEE_BUF_POOL_NUM)
  zephyr_compile_definitions(ZB_BUF_POOL_NUM=${CONFIG_ZIGBEE_BUF_POOL_NUM})
endif()

# The stack and the SDK sources have packed structures with pointers in static
# data, which the chained fix-ups of a macOS host cannot relocate.
if(CONFIG_ARCH_POSIX AND CMAKE_HOST_APPLE)
  target_link_options(native_simulator INTERFACE -Wl,-no_fixup_chains)
endif()
