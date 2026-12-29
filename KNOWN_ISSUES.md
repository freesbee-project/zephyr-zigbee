# Known issues

## A TLSR8258 end device can stop polling for about a minute after joining

Seen twice on a TB03F with Zigbee2MQTT as coordinator, in about two of seven
attempts, shortly after a fresh flash and join: the device polls every 100 ms,
then sends nothing for 47 to 57 s, so requests from the coordinator time out.
It resumes when it sends something itself and then polls every 7 s as
configured. Not reproduced on native_sim; the cause is unknown.

A related failure has since been captured and fixed: after a NWK Leave with
rejoin, sent about 10 s after joining, received frames were dropped while the
rejoin ran and a failed rejoin was never retried, so the device stayed silent.
It is not established that the two sightings above had the same cause.

## Coordinators with a small buffer pool refuse requests to sleeping devices

With 12 buffers, on an ESP32-H2 with one TLSR8258 end device and EZSP, bursts
of requests to the sleeping device were answered with `ALLOCATION_FAILED`:
9 of 10 permit join closes, lost interview reads and 3 failed configures.
A coordinator now has 36 buffers, which has not been verified on hardware.
TLSR826x (14) and CH579 (10 or 12) keep small pools and have not been tried as
coordinators on hardware.

## The router does not fit the CH579

`samples/zigbee_shell` with `router.conf` overflows the RAM of `ch579m_evt` by
3668 bytes. Only the end device builds there.

## Verification gaps

- On hardware only an ESP32-H2 NCP coordinator and one TLSR8258 end device
  were run. The router was not, and there was no test with several devices or
  routers and no long soak test.
- `esp32c6_devkitc` was not built for lack of the Wi-Fi blobs, `nucleo_wba55cg`
  for lack of a toolchain that links the vendor radio library.

## Joins in the simulation

In `tests/sim` about one join in two hundred needs the device to be restarted.
When the acknowledgement of the association response is lost, the device joins
again; this is ordinary IEEE 802.15.4 behaviour.

## Test tooling

- `scripts/tests/test_zigbee_ota_pack.py` looks for the packer in the wrong
  directory and fails before running any test.
- Twister does not start on the required Zephyr branch: its platform schema has
  no `tc32` architecture.
