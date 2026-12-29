.. _zigbee_module:

Zigbee module
#############

.. contents::
   :local:
   :depth: 2

Overview
********

An out-of-tree Zephyr module (name ``zigbee``) with a Zigbee stack, a Zephyr
platform layer, serial network co-processor (NCP) back ends, samples and tests.
It runs as end device, router or coordinator; the role is chosen at build time.

The sources have two origins:

- MAC, NWK, APS, security service, ZDO, buffers and task queues are a
  clean-room implementation of the stack (``libzigbee``), written from
  specifications of its behaviour;
- ZCL, Green Power, OTA, BDB, WWAH and parts of AF and the common code come
  from the open part of the Telink Zigbee SDK (Apache-2.0, listed in
  ``REUSE.toml``), adapted to Zephyr.

The module has not been certified and has not been tested for conformance to
the Zigbee specification.

Layout
======

- ``af/``, ``aps/``, ``bdb/``, ``common/``, ``gp/``, ``mac/``, ``nwk/``,
  ``os/``, ``ota/``, ``ss/``, ``wwah/``, ``zbapi/``, ``zcl/``, ``zdo/``: the
  stack
- ``platform/zephyr/``: radio, storage, AES, timers, the Zigbee thread and the
  network bootstrap
- ``ncp/zstack/``, ``ncp/ezsp/``, ``ncp/zbhci/``: host protocols of a
  coordinator
- ``include/zephyr/zigbee/``: interface of the platform layer to applications
- ``samples/``, ``tests/``, ``scripts/``

Verification level
******************

"Hardware" means that the image ran on a board, "simulation" that it ran on
``native_sim`` with a simulated radio, "build" that it was compiled and linked
and nothing more.

.. list-table::
   :header-rows: 1

   * - Configuration
     - Level
     - What was done
   * - Coordinator with NCP (ZNP and EZSP), ESP32-H2
     - Hardware
     - With Zigbee2MQTT and one TLSR8258 end device, for each protocol: 10 of
       10 joins; join and interview, attribute read, bind and unbind, device
       reboot, host restart, network map
   * - End device, TLSR8258 (TB03F)
     - Hardware
     - The device of the row above
   * - Coordinator with NCP (ZNP and EZSP), sleepy end device, ``native_sim``
     - Simulation
     - ``tests/sim``
   * - Router, ``native_sim``
     - Simulation
     - One manual run: the sample joined a ZNP coordinator, was interviewed
       and answered an attribute read; no automated test, and no device joined
       through it
   * - Router on any board
     - Build
     -
   * - Every other board and sample
     - Build
     -

The hardware runs used images with a pool of 12 buffers. The present default of
36 for a coordinator (see `Buffers and RAM`_) has not been run on hardware.
There has been no test with several devices or routers in one network and no
long soak test.

Requirements
************

The module is built and tested with the ``ieee802154`` branch of
``freesbee-project/zephyr``. That branch has radio drivers and boards that
upstream Zephyr lacks (among them TLSR8258, TLSR8269, PHY62x2, CH579 and the
socket radio of ``native_sim``). Building against upstream Zephyr has not been
tried.

The module uses the IEEE 802.15.4 radio driver of the board through a custom
L2: an application sets ``CONFIG_NETWORKING``,
``CONFIG_NET_L2_CUSTOM_IEEE802154`` and ``CONFIG_IEEE802154`` and clears
``CONFIG_IEEE802154_L2_PKT_INCL_FCS``, as ``samples/zigbee_shell/prj.conf``
does. The network state is stored in the ``zigbee_nv_partition`` flash
partition, or in ``storage_partition`` when there is no such partition; the
latter is refused when the settings subsystem uses it.

Using the module
================

Add it to a west manifest, or point a build at a checkout:

.. code-block:: console

   west build -b <board> <app> -- -DZEPHYR_EXTRA_MODULES=/path/to/module

The commands in this document are written for ``west``. They were verified with
the equivalent ``cmake`` and ``ninja`` calls; append
``-DZEPHYR_EXTRA_MODULES=...`` when the module is not in the manifest.

Roles
*****

.. list-table::
   :header-rows: 1

   * - Option
     - Role
   * - ``CONFIG_ZIGBEE_ED`` (default)
     - End device; sleepy by default where the SoC allows
       (``CONFIG_ZIGBEE_SLEEPY``)
   * - ``CONFIG_ZIGBEE_ROUTER``
     - Router
   * - ``CONFIG_ZIGBEE_COORDINATOR``
     - Coordinator; ``CONFIG_ZIGBEE_NCP`` is on by default

``samples/zigbee_shell`` builds all three:

.. code-block:: console

   # end device
   west build -b tlsr8258_tb03f/tlsr8258 samples/zigbee_shell
   # router
   west build -b nrf52840dk/nrf52840 samples/zigbee_shell -- -DEXTRA_CONF_FILE=router.conf
   # coordinator for a Z-Stack host
   west build -b esp32h2_devkitm/esp32h2 samples/zigbee_shell -- -DEXTRA_CONF_FILE=coordinator_znp.conf
   # coordinator for an EZSP host
   west build -b esp32h2_devkitm/esp32h2 samples/zigbee_shell -- -DEXTRA_CONF_FILE=coordinator_ezsp.conf

``CONFIG_ZIGBEE_CHANNEL_MASK`` gives the channels that are scanned or chosen
from. The default is all of 11..26; the ESP32-C6 and ESP32-H2 configurations of
the sample pin channel 11.

Coordinator with a serial host
******************************

``CONFIG_ZIGBEE_NCP`` offers one of three protocols:

.. list-table::
   :header-rows: 1

   * - Option
     - Protocol
     - Hosts
   * - ``CONFIG_ZIGBEE_NCP_ZSTACK`` (default)
     - TI Z-Stack 3.0.x ZNP
     - Zigbee2MQTT (``adapter: zstack``), ZHA (zigpy-znp)
   * - ``CONFIG_ZIGBEE_NCP_EZSP``
     - EZSP version 13 over ASH
     - Zigbee2MQTT (``adapter: ember``), ZHA (bellows)
   * - ``CONFIG_ZIGBEE_NCP_TELINK``
     - a narrow subset of Telink ZBHCI
     - ``samples/native_sim_socket/zbhci_client.py``

Each implements only the commands those hosts need to start a network, manage
devices and exchange APS data. Of the hosts, only Zigbee2MQTT was run on
hardware.

The host UART is the ``zigbee,ncp-uart`` chosen node; its speed comes from the
devicetree. The sample takes it from these files:

.. list-table::
   :header-rows: 1

   * - Board
     - Host port
     - Extra arguments for a coordinator
   * - ``esp32h2_devkitm``, ``esp32c6_devkitc``
     - USB serial/JTAG
     - none
   * - ``tlsr8258_tb03f``, ``nrf52840dk``
     - ``uart0``
     - none
   * - ``nucleo_wba55cg``
     - ``usart1``
     - none
   * - ``zb_gw04``
     - ``usart0`` (named by the board)
     - ``coordinator_znp_zb_gw04.conf`` (ZNP)
   * - ``gtw360_shield``
     - ``uart1``
     - ``coordinator_znp_gtw360_shield.conf`` (ZNP)
   * - ``ecb02c``
     - ``uart1``
     - ``coordinator_znp_ecb02c.overlay``, ``coordinator_znp_ecb02c.conf``
   * - ``pb_03f``
     - ``uart0``
     - ``coordinator_znp_pb_03f.overlay``
   * - ``slwrb4180a``
     - ``usart0``
     - ``coordinator_znp_slwrb4180a.overlay``
   * - ``dt_xt_zb1_devkit``
     - ``uart0``
     - ``coordinator_znp_dt_xt_zb1_devkit.overlay``
   * - ``weact_stm32wb55_core``
     - first USB CDC ACM port
     - ``coordinator_znp_weact_stm32wb55_core.conf`` and ``.overlay``
   * - ``promicro_nrf52840``
     - USB CDC ACM
     - ``promicro_znp_usb.conf``, ``promicro_nosd.overlay``,
       ``promicro_znp_usb.overlay``

Configuration files go into ``EXTRA_CONF_FILE`` together with the protocol file,
overlays into ``EXTRA_DTC_OVERLAY_FILE``. The overlays named
``coordinator_znp_*`` choose the port for EZSP as well, but EZSP was not built
on those boards. EZSP was built for ESP32-H2, ``nrf52840dk``,
``tlsr8258_tb03f`` and ``native_sim``.

Buffers and RAM
***************

Frames and layer primitives live in one pool of packet buffers,
``CONFIG_ZIGBEE_BUF_POOL_NUM`` blocks of 208 bytes (plus 8 bytes for the pool):

.. list-table::
   :header-rows: 1

   * - Configuration
     - Buffers
     - Pool, bytes
   * - End device
     - 12
     - 2504
   * - Coordinator or router
     - 36
     - 7496
   * - Any role on TLSR826x (TLSR8269)
     - 14
     - 2920
   * - ``zigbee_shell`` router on TLSR8269, ``router_tlsr8269.conf``
     - 24
     - 5000
   * - Coordinator or router on CH579
     - 12
     - 2504
   * - ``zigbee_shell`` on ``ch579m_evt``
     - 10
     - 2088

A coordinator with 12 buffers was too small on hardware: over EZSP, bursts of
requests to a sleeping device were answered with ``ALLOCATION_FAILED``, permit
join could not be closed and interview reads and configures failed. Raising a
pool from 12 to 36 costs 4992 bytes of RAM.

RAM use of ``samples/zigbee_shell`` (static, as the linker reports it):

.. list-table::
   :header-rows: 1

   * - Board
     - End device
     - Router
     - Coordinator (ZNP)
   * - ``tlsr8258_tb03f`` (56 KB)
     - 30192
     - 40216
     - 50880
   * - ``nrf52840dk`` (256 KB)
     - 36288
     - 44160
     - 54720
   * - ``tlsr8269_generic`` (28416 B)
     - 17204
     - 25524 (``router_tlsr8269.conf``)
     - not built
   * - ``ch579m_evt`` (32 KB)
     - 30724
     - does not fit, 3668 bytes over
     - not built

Other coordinator (ZNP) builds: ESP32-H2 128144 of 316288, PB-03F 51320 of
59328, ECB02C 52496 of 59328, ``zb_gw04`` 52272 of 65536, ``slwrb4180a``
(router) 41712 of 98304, STM32WB55 74392 of 196608, BL702
(``dt_xt_zb1_devkit``) 57872 of 90112.

Smaller pools of the application's choice go down to what the option allows,
but no smaller coordinator or router pool than the defaults was tested.
``CONFIG_ZIGBEE_TASKQ_DEPTH``, ``CONFIG_ZIGBEE_TASKQ_RX_DEPTH``,
``CONFIG_ZIGBEE_CALLBACK_QUEUE_DEPTH``, ``CONFIG_ZIGBEE_L2_RX_DEPTH``,
``CONFIG_ZIGBEE_TIMER_EVENT_NUM``, ``CONFIG_ZIGBEE_STACK_SIZE`` and
``CONFIG_ZIGBEE_RUN_IN_MAIN`` trade RAM as well; the CH579 and TLSR8269
configurations of the sample show their use.

Besides the packet pool there are event buffers of four sizes: 4 of 24, 8 of 60,
4 of 152 and 1 of 512 bytes (``os/ev_buffer.h``). A request takes the next
larger size when its own is used up.

Buffer ownership
****************

An application must release what is handed over to it and nothing else. A
second release corrupts the free list, and one block then gets two users.

.. list-table::
   :header-rows: 1

   * - Where the pointer comes from
     - Owner
     - The application
   * - Receive callback of an endpoint (``af_endpointRegister()``, ``rx_cb``)
     - the callback
     - releases the argument with ``ev_buf_free()``, on every path
   * - The same, with ``zcl_rx_handler`` as the callback
     - ZCL
     - does nothing
   * - Data confirm callback (``cnfCb``)
     - AF
     - does not release it and keeps no pointer to it
   * - ZDO response callback (``zdo_callback`` of ``zb_zdo*Req()``)
     - the ZDO dispatcher
     - does not release it; copies what it needs
   * - Stack indications (``zdo_appIndCb_t``)
     - the stack
     - does not release the argument; copies what it needs
   * - ZCL cluster callback and ``zcl_init()`` hook
     - ZCL
     - does not release the payload; copies what it needs
   * - ``zb_platform_app_zdo_rx()``
     - the stack
     - does not release the payload
   * - ``zb_buf_allocate()``
     - the application
     - releases it with ``zb_buf_free()``, unless it passed it on

A buffer passed on:

- to ``zb_PrimitivePost()`` for a request to a lower layer belongs to the stack
  when the call returns ``RET_OK``; on failure the caller still owns it;
- to ``zb_TaskPost()`` / ``ZB_SCHEDULE_TASK()`` as the argument belongs to the
  queue in both cases: when the queue is full the buffer is released by the
  call.

The request functions (``af_dataSend()``, ``zb_zdo*Req()``) copy their payload;
the caller keeps its memory.

A ZDO response callback is not called when no response arrives, and it is
dropped without a call when too many requests are waiting. It can be called more
than once, for every response with the sequence number of the request. An
application keeps its own timeout.

CONFIG_ZIGBEE_BUF_DEBUG
=======================

With this option the node panics as soon as a packet buffer or an event buffer
that is already free is released, or ``ev_buf_free()`` gets a pointer that is no
event buffer. The address of the caller is printed with ``printk()`` and kept
in ``zb_buf_debug_caller``. A release of a block that has been allocated again
is not recognised, and neither are leaks. It is meant for tests and is set by
``samples/native_sim_socket`` and ``tests/sim``; off, it takes no code and no
memory.

Features and options
********************

- ``CONFIG_ZIGBEE_BDB``: Base Device Behavior commissioning (default).
- ``CONFIG_ZIGBEE_SEARCH_WINDOW``: look for a network only in a window that the
  application opens (``<zephyr/zigbee/zb_search.h>``).
- ``CONFIG_ZIGBEE_ZCL_*``: one option per cluster; Basic and Identify are
  always built.
- ``CONFIG_ZIGBEE_GP``: Green Power proxy (router); ``CONFIG_ZIGBEE_GP_SINK``
  adds the sink. Not tried with a Green Power device.
- ``CONFIG_ZIGBEE_OTA``: OTA upgrade client writing an MCUboot image to
  ``slot1_partition``; ``scripts/zigbee_ota_pack.py`` makes the OTA file.
- ``CONFIG_ZIGBEE_WWAH``: Works With All Hubs cluster server.
- ``CONFIG_ZIGBEE_MANUFACTURER_CODE``: set it for a product.

OTA, Green Power and WWAH are build-only here.

Application hooks (install code, device joined or left, received ZDO frames and
others) are weak functions declared in ``<zephyr/zigbee/zb_bootstrap.h>``.

Samples
*******

.. list-table::
   :header-rows: 1

   * - Sample
     - What it is
   * - ``zigbee_shell``
     - End device, router or NCP coordinator
   * - ``native_sim_socket``
     - A node on ``native_sim``, any role
   * - ``light``, ``switch``, ``contact_sensor``
     - Device examples; not run on hardware
   * - ``ieee802154_sniffer``
     - Frame capture on ``ecb02c``

``tests.yaml`` of each sample lists the platforms; all sample tests are
``build_only``.

Tests
*****

Run from the root of the module, with ``ZEPHYR_BASE`` set. On macOS add
``-DNATIVE_SIM_EXPERIMENTAL_MACOS=ON`` to ``native_sim`` builds.

.. code-block:: console

   # on native_sim: ezsp, nv, radio_tx_complete, task_post_queue
   cmake -GNinja -B build/ezsp -S tests/ezsp -DBOARD=native_sim/native/64 \
     -DZEPHYR_EXTRA_MODULES=$PWD
   ninja -C build/ezsp && build/ezsp/zephyr/zephyr.exe

   # unit tests: znp, socket_medium, radio_adapter_map, host_socket_coordinator
   cmake -GNinja -B build/znp -S tests/znp -DBOARD=unit_testing \
     -DZEPHYR_EXTRA_MODULES=$PWD
   ninja -C build/znp && build/znp/testbinary

   # single stack modules, built with the compiler of the computer
   python3 tests/stack_units/run.py

   # the host medium daemon
   tests/host_socket_coordinator/run.sh

   # OTA file packer (needs pytest; fails at present, see KNOWN_ISSUES.md)
   python3 -m pytest scripts/tests/test_zigbee_ota_pack.py

Twister does not start on the required Zephyr branch: its platform schema has no
``tc32`` architecture.

Simulation of a network
=======================

``tests/sim/run.py`` builds a coordinator and a sleepy end device for
``native_sim`` and runs them against a ZNP and then an EZSP host: repeated
joins (ZNP) and some hundred data requests each, including ones to a device
that is gone. It fails when a stack buffer is not returned or an image stops on
an assertion or a buffer check.

.. code-block:: console

   ZEPHYR_BASE=... CMAKE_ARGS="-DZEPHYR_MODULES=..." python3 tests/sim/run.py \
     [--build-dir DIR] [--no-build] [--joins N] [--only znp|ezsp]

The default is 20 joins. One join in fifty, and at least one, may need the
device to be restarted.

``scripts/bsim/run_zigbee_join.sh`` runs a join on BabbleSim (``nrf52_bsim``);
it was not run for this document.

Known limitations
*****************

See ``KNOWN_ISSUES.md``.
