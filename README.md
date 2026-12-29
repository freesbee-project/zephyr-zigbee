# Zigbee module for Zephyr

Zigbee stack (MAC, NWK, APS, security, ZDO, ZCL, Green Power, OTA) with end
device, router and coordinator roles, NCP back ends (Z-Stack ZNP, EZSP,
a subset of Telink ZBHCI), samples and tests, as an out-of-tree Zephyr module
named `zigbee`. The MAC to ZDO layers are a clean-room implementation; ZCL and
other upper parts come from the open part of the Telink Zigbee SDK.

Documentation: [doc/index.rst](doc/index.rst). Known problems:
[KNOWN_ISSUES.md](KNOWN_ISSUES.md).

## Status

On hardware: an ESP32-H2 NCP coordinator (ZNP and EZSP, under Zigbee2MQTT) with
one TLSR8258 end device. The router and everything else are simulated on
`native_sim` or only built. Not certified.

## Use

Add the module to a west manifest, or point a build at a checkout:

    west build -b <board> <app> -- -DZEPHYR_EXTRA_MODULES=/path/to/module

Then set `CONFIG_ZIGBEE=y` and choose a role. It is built and tested with the
`ieee802154` branch of freesbee-project/zephyr. For example, a coordinator for
Zigbee2MQTT:

    west build -b esp32h2_devkitm/esp32h2 samples/zigbee_shell -- \
      -DEXTRA_CONF_FILE=coordinator_znp.conf   # or coordinator_ezsp.conf

## Layout

- `af/`, `aps/`, `mac/`, `nwk/`, `zdo/`, `zcl/`, ...: stack sources
- `platform/zephyr/`: Zephyr port; `ncp/`: host protocols
- `include/zephyr/zigbee/`: interface to applications
- `samples/`, `tests/`, `scripts/`, `doc/`
