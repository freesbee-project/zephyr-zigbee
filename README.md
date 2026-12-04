# zephyr-zigbee

Zigbee stack (MAC, NWK, APS, security, ZDO, ZCL, Green Power, OTA, NCP
back ends) as an out-of-tree Zephyr module, with samples and tests.

## Use

Add the module to a west manifest:

    - name: freesbee-zigbee
      url: <this repository>
      path: modules/lib/freesbee-zigbee

or point a build at a checkout:

    west build -b <board> <app> -- -DZEPHYR_EXTRA_MODULES=/path/to/zephyr-zigbee

Then set `CONFIG_ZIGBEE=y`. The module needs the Zephyr tree with the
Zigbee radio ports (`ZIGBEE_RADIO_PORT_*`) in the IEEE 802.15.4 drivers,
i.e. the `ieee802154` branch of freesbee-project/zephyr.

## Layout

- root: stack sources, `Kconfig`, `CMakeLists.txt`, public headers in `include/zephyr/zigbee/`
- `samples/`, `tests/`: applications and tests (`${ZEPHYR_ZIGBEE_MODULE_DIR}` locates the module)
- `scripts/`: vendor import (`import_vendor.sh`, `rename_vendor.py`), OTA packer, bsim join test
