IT Tools v8.7 - Native Android APK project (BUILD NOT YET VERIFIED)

This folder is an Android Studio / Gradle project, not an APK. It does not
require Termux, X11, a Debian host or a central server. Java provides the
Android app shell, permissions, file picker, sharing and Wi-Fi scanner;
Chaquopy embeds the shared Python switch engines.

BUILD ROUTE:
- Put this folder's contents in the ROOT of a GitHub repository (including
  .github/workflows/build-apk.yml). Run Build IT Tools Android APK in Actions.
- On a successful build, download ITTools-Android-v8.7-APK from the run's
  Artifacts section, extract the ZIP, and install app-debug.apk on a test device.
- Or open in Android Studio with JDK 17, Android SDK 35, Gradle 8.7 and internet.
  Build > Build APK(s). The build uses Chaquopy 17.2.0 and Python 3.11.
- This workspace could not download Android SDK/Maven dependencies (HTTP 403).
  No APK was built or device-tested. Expect to validate and resolve any Android
  build/runtime issues before treating this as a usable release.

Implemented native-port source:
- Dashboard (Android active network details), Wi-Fi AP results with RSSI/BSSID.
- Ping Bounce (foreground repeats), bounce counts and new/missing comparison.
- TCP port scanning with a 10,000-target engine; responding/all list reuse.
- Batch capture sources: manual/import, Ping responding/all, Port open/all.
- SSH/Telnet with host-key approval and opt-in legacy key exchange support.
- Channels report and member-port TDR; default active-port TDR with results.
- Green PASS / red FAIL or ERROR; bad pairs and error explanations.
- Switch capture, port/PoE details, raw fiber/error reports, ARP/MAC tables.
- MAC Finder, switch-side TFTP/USB config backup and restore.
- Device list names, private list persistence, file import, export/share/email.
- Report-file ZIP export for batch captures and configuration audit files.
- TTL trace using Android's ping command (availability depends on device).

IMPORTANT PARITY LIMITS:
This first Android source port does NOT yet have complete desktop feature parity.
There is no local DHCP lease renewal or passive raw DHCP/CDP/LLDP capture in
this normal unrooted app. Those need the Debian desktop environment/capture
privileges. It also does not yet reproduce every desktop chart, historical
comparison, editable capture command UI or structured gateway inventory view.
Raw fiber/ARP/port reports are provided instead of every desktop analysis view.
Background scheduling is not implemented as an Android foreground service;
keep the app open while an operation runs. Wi-Fi scans require Location and
are subject to Android scan throttling. Android may hide the device Wi-Fi MAC.

The app asks before trusting a new SSH key, using weak legacy key exchange,
starting disruptive TDR, or restoring switch configuration. Compare SSH
fingerprints against trusted records. It stores credentials only in the screen's
memory while open, not in report bundles. Raw switch reports can contain
sensitive configuration; share only with intended recipients.

The workflow creates a signed DEBUG APK for testing. Release signing and store
publishing are not configured. The project has not passed a Gradle APK build.
