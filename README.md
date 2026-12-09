# OrbSecureTether

OrbSecureTether is an experimental, owner-operated VPN prototype: the Android `VpnService` connects to an Orbic host over TCP, performs a Noise PSK handshake, and sends encrypted IP packets. It is not yet a production-ready VPN. In particular, the host implementation currently provides IPv4 TUN setup and does not implement IPv6 forwarding, robust unattended service supervision, or automatic client reconnection.

## Build the Android app

The project now uses Android Gradle Plugin 8.6.1 and Java 8 source compatibility. Build from Android Studio with JDK 17 and Android SDK Platform 35, or with a compatible Gradle 8.7 installation:

```sh
gradle assembleDebug
```

The repository currently packages only `app/src/main/jniLibs/armeabi-v7a/libsecuretether_jni.so`, so the APK is restricted to that ABI. The native library source and reproducible native dependency/build setup are not included. Do not treat the checked-in binary as independently audited or reproducible; replace it with a reviewed build before distributing the APK.

## Build the host daemon

The host C program requires Linux headers, libsodium, and Noise-C development headers/libraries. Install those for the Orbic's actual userspace/toolchain, then build on the device or cross-compile for its ABI:

```sh
cd OrbSecureTetherHost
make
```

If the libraries are installed outside the compiler's default search paths, provide the appropriate `CPPFLAGS`, `LDFLAGS`, and `LDLIBS` to `make`. The daemon binds to `192.168.1.1:4438` and expects a root-owned passphrase file at `/data/securetether/passphrase` with mode `0600`. The host and Android client must use the exact same passphrase and compatible key derivation settings.

## Host network forwarding (IPv4 only)

The daemon creates `tun0` only after a client connects and the handshake succeeds. On the Orbic, start the daemon as root, then in another root shell run the forwarding helper while a client is connected. Set `WAN_IFACE` to the actual cellular data interface discovered on that device (do not assume its name):

```sh
WAN_IFACE=<cellular-interface> ./OrbSecureTetherHost/setup-forwarding.sh
```

The helper enables IPv4 forwarding, adds forwarding and masquerade rules for `10.77.0.0/30`, and waits for `tun0`. Review existing firewall policy before using it. It adds rules but does not remove them or restore the previous forwarding setting. Integrate equivalent rules into the device's managed firewall/service startup for persistent use. The helper does not configure IPv6.

## Known integration gaps

- The Android VPN currently adds a default IPv6 route, but the host daemon and forwarding helper are IPv4-only. This can cause IPv6 traffic to fail; end-to-end IPv6 support and leak tests are still required.
- The client has no service-to-activity status channel or automatic reconnect policy yet.
- The checked-in JNI `.so` is the only client native implementation in this repository; its source/build inputs are missing.
- The host binds a fixed address and has no init/service unit, deployment script, firewall cleanup path, or automatic cellular-interface discovery.
- Validate that Android and host derive identical PSKs from the same credential before relying on the tunnel. Keep credentials out of source control and logs.

## Combined Android and Orbic diagnostics

The Android app includes a Device Diagnostics screen. It stores the Android VPN service log in app-private storage, preserves retrieved Orbic logs locally, and provides copy actions for the combined log or either device separately.

The Orbic host writes stdout/stderr (including packet-tunnel diagnostics) to `/data/securetether/host.log` when started with `OrbSecureTetherHost/start-host-debug.sh`. The launcher keeps the log bounded and mode `0600`.

The host also starts an authenticated, read-only diagnostics listener on `192.168.1.1:4440`. The Android diagnostics screen retrieves the host log using a fresh nonce and HMAC-SHA256 proof derived from the configured passphrase; the passphrase itself is not sent over the diagnostics connection. The host log is limited to the most recent 1 MiB per retrieval. The diagnostics listener is separate from the VPN data socket, so it can be queried without interrupting the host's TCP tunnel listener.

**Deployment requirement:** rebuild and deploy the Orbic host with `diagnostics_server.c` and the updated Makefile, then start it with `start-host-debug.sh`. The existing running host binary will not gain the diagnostics port until replaced and restarted.

**Known limit:** the repository still contains only the prebuilt Android JNI library, not its source. Android-side Java logs and exceptions are captured, and Orbic-side C/packet logs are captured, but internal messages emitted only inside the prebuilt JNI library cannot be added or guaranteed until its source is available. An optional, user-triggered root logcat snapshot (last 4,000 lines) is available in Diagnostics; continuous background logcat capture is not enabled.

## Safety and testing

Use only devices and networks you own or are authorized to administer. Test first on an isolated network, verify DNS and IPv4/IPv6 behavior from the client, and confirm the Orbic's cellular routing and firewall rules before sending normal traffic. A successful TCP connection or Noise handshake alone does not demonstrate that internet forwarding, DNS handling, reconnection, or leak protection works.
