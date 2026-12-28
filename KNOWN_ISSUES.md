# Known issues

## A TLSR8258 end device can stop polling for about a minute after joining

Seen twice on a TB03F with Zigbee2MQTT as coordinator, in about two of seven
attempts, shortly after a fresh flash and join: the device polls every 100 ms,
then sends nothing for 47 to 57 s, so requests from the coordinator time out.
It resumes when it sends something itself and then polls every 7 s as
configured. Not reproduced on native_sim; the cause is unknown.
