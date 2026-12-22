# AirPods mute-after-dictation repro

Drives `shell/Sources/T2T/OutputMute.swift` the way `App.holdStarted`/`holdStopped` do, opens the default input
(forcing a Bluetooth headset from A2DP to HFP), releases after 4 s and samples the headset's output mute for 9 s.
The script always unmutes the headset afterwards.

```sh
cd v2/scripts/airpods-mute-repro
swiftc probe.swift -o probe && swiftc unmute.swift -o unmute
swiftc -O -swift-version 6 ../../shell/Sources/T2T/OutputMute.swift main.swift -o repro-new
./run.sh new check && cat run-new.txt   # expect headset_muted_after_release=false
```

Before the fix (b7133ce) this printed `headset_muted_after_release=true` 3/3: macOS restores the A2DP mute state
saved before the HFP switch, after T2T has already sent its unmute.
