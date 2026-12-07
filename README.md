# Isolated Wi-Fi Access Point

A Home Assistant OS app (formerly add-on) that turns an unused Wi-Fi adapter into
a dedicated 2.4 GHz WPA2/AES access point with its own IPv4 subnet.

- DHCP with optional MAC-to-IP reservations.
- **External DNS:** advertises your resolver through DHCP; no DNS listener,
  proxy, interception, or hostname rewrites.
- Explicit access to selected host services and Docker-published ports.
- Optional trusted IPv4 sources can initiate connections to Wi-Fi devices;
  devices can reply but cannot initiate connections back to those sources.
- IPv6 and other routed access blocked on the AP interface.
- Daemon supervision, startup checks, and journaled network cleanup.

**Experimental:** container and packet tests are available, but physical radio
behavior and installation on actual HAOS hardware have not been verified by
this project. Keep startup manual until you have tested your configuration.

## Install from this repository

1. In Home Assistant, open **Settings → Apps → Install app** (or **Settings →
   Add-ons → Add-on Store** on older versions).
2. Open **⋮ → Repositories** and add **this Git repository's URL**.
3. Install **Isolated Wi-Fi Access Point**. Home Assistant downloads the prebuilt
   image for your architecture; no local build is needed.
4. Configure the Wi-Fi interface, a unique password, your actual regulatory
   country, and a non-overlapping private `/24` subnet.
5. Configure your separate DNS service and advertise its host IPv4 address if
   clients need DNS. Start the app and check for hostapd's `AP-ENABLED` log.
6. Complete the [acceptance checks](isolated_ap/DOCS.md#acceptance-checks) before
   enabling startup at boot.

Requirements: Home Assistant OS with an Ethernet uplink, an unused AP-capable
Wi-Fi adapter/driver, and access to nftables. The app requires host networking,
host D-Bus, `NET_ADMIN`, and `NET_RAW` to manage the selected adapter and DHCP.
Full hardware access, Docker API access, and the Home Assistant API are not
requested.

## Configure

All addresses below are **synthetic examples**. Replace them with values
appropriate for the installation. An empty DNS list advertises no DNS server.

```yaml
ssid: Private-IoT
password: "replace-with-a-unique-password"
country: US  # Set your actual regulatory country before starting.
channel: 6
interface: wlan0
gateway: 10.42.0.1/24
dhcp_start: 10.42.0.20
dhcp_end: 10.42.0.100
lease_hours: 12
dns_servers: []
reservations: []
client_isolation: true
host_tcp_ports: []
host_udp_ports: []
trusted_networks: []
```

Use the [app documentation](isolated_ap/DOCS.md) for external DNS, trusted LAN
routing, NATed containers/VPNs, reservations, and the network policy.

## Updates

For a published release, reload/check for updates in the Home Assistant app
store and select **Update**. The maintainer must increase `version` in the app's
`config.yaml` for Home Assistant to offer an update. GitHub changes alone do not
update an installed image.

Updates of the **same repository URL and app slug** preserve the app's options
and private data. Keep the repository URL stable. Do not run two AP apps against
the same adapter.

## Contribute and publish

See [CONTRIBUTING.md](CONTRIBUTING.md) for tests and release steps. This repository
publishes prebuilt images to GitHub Container Registry for `amd64`, `aarch64`,
and `armv7`.

See [VALIDATION.md](VALIDATION.md) for testing scope and limitations. Inspired by
[Hass.io Access Point](https://github.com/ex-ml/Hassio-Access-Point); upstream
attribution is retained in [NOTICE](NOTICE). MIT licensed.
