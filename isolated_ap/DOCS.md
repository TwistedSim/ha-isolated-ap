# Configuration

Keep the Home Assistant host connected through Ethernet. Use an unused Wi-Fi
adapter that supports AP mode. Set a unique Wi-Fi password and your **actual
two-letter regulatory country** before starting. The default country is an
example, not a location recommendation. Choose a legal 2.4 GHz channel.

All addresses and MACs in these instructions are synthetic examples.

| Option | Meaning |
| --- | --- |
| `ssid` | 1–32 UTF-8 bytes without control characters. |
| `password` | 8–63 printable ASCII characters. No default password. |
| `country` | Actual two-letter regulatory country; driver enforces validity. |
| `channel` | 1–11, 2.4 GHz. |
| `interface` | Unused Wi-Fi interface, typically `wlan0`. Cannot be the uplink or a bridge member. |
| `gateway` | RFC1918 private IPv4 gateway with `/24`, not overlapping any existing host network/route. Default `10.42.0.1/24`. |
| `dhcp_start`, `dhcp_end` | Inclusive dynamic pool inside the AP subnet, excluding gateway/network/broadcast. |
| `lease_hours` | DHCP lease lifetime, 1–168 hours. |
| `dns_servers` | Host IPv4 addresses advertised as external DNS services. Use the host's Ethernet IP for a separately published DNS app. Empty advertises no DNS. |
| `reservations` | `{mac, ip}` objects. Unique unicast MACs and client IPs in the AP subnet. |
| `client_isolation` | Requests station isolation from hostapd. Driver-dependent; test with two clients. |
| `host_tcp_ports`, `host_udp_ports` | Services clients can reach at the AP gateway, including Docker-published ports. DNS/DHCP ports are reserved. |
| `trusted_networks` | Private IPv4 source CIDRs allowed to initiate to AP devices. Empty disables routed trusted access. |

## DHCP reservations

```yaml
reservations:
  - mac: "02:00:00:00:00:01"
    ip: 10.42.0.10
```

Reservations may be inside or outside the dynamic pool. Dynamic leases are saved
on a clean shutdown; abrupt power loss can lose changes since the previous clean
stop. Reservations remain in the configured options.

## External DNS

This app's dnsmasq process is **DHCP-only**, with `port=0`. It does not open a DNS
socket and does not configure DNS records, forwarding, interception, or rewrites.

Configure your DNS service separately. If using a DNS app that publishes TCP and
UDP port 53 on this host, advertise the host's Ethernet IPv4 address, for example:

```yaml
dns_servers:
  - 10.10.10.3
```

The app permits DNS access to those exact local host IPs, including Docker DNAT
to a published DNS app. It does not enable access to resolvers on other LAN hosts.
Reconnect clients after changing DHCP DNS settings. A hostname override belongs
in the DNS service, not this app.

## Selected host services

To permit a TCP service at the AP gateway:

```yaml
host_tcp_ports:
  - "8883"
```

The service must actually bind or publish at the gateway address. Application
authentication and TLS remain that service's responsibility. Unlisted host
services, including the HA UI and SSH, are blocked from AP clients by default.

## Trusted LAN routing

```yaml
trusted_networks:
  - 10.10.10.0/24
```

Add a route to the AP subnet on the router serving that trusted LAN:

| Route setting | Example |
| --- | --- |
| Destination | `10.42.0.0/24` |
| Next hop | HA host's Ethernet IPv4 address, e.g. `10.10.10.3` |

The app cannot create routes or firewall policies on another router. The host
must already have IPv4 forwarding enabled and a return route to every trusted
source through a single automatically detected interface. Sources may initiate IPv4 TCP/UDP/ICMP
connections to AP devices; stateful replies may travel back. New connections
initiated by AP devices remain blocked. No SNAT is introduced by this app.

Connect using each device's reserved IP. mDNS, SSDP, and broadcast discovery are
not relayed. Other host firewall policies can still deny traffic.

## Containers and VPN gateways

Some VPN apps run in a separate network namespace and apply source NAT. In that
case, the AP host sees the **VPN container's IP**, not the individual peer's IP.
Trust only that container's actual `/32` and detect its ingress bridge:

```yaml
trusted_networks:
  - 172.28.10.7/32
```

The container must already forward traffic to the HA host and NAT replies back
to its clients. Include the AP subnet in the VPN client's routed destinations
(`AllowedIPs` for WireGuard). A full-tunnel IPv4 route already covers it. This
path can work without a home-router static route because the host owns the AP
route and the container provides the return NAT path.

This trusts the container and all traffic it forwards under that address. NAT
prevents per-peer source policies here. Do not trust the entire container subnet.
If the container IP changes, update this configuration. Route detection identifies an
interface, not container identity.

If a VPN instead exposes an interface directly on the host, trust its actual
source CIDR; the interface is detected automatically. Mixed ingress paths are
rejected; this release supports one trusted ingress interface at a time.

## Network policy and lifecycle

IPv6 traffic to/from the AP and other routed LAN/internet access are blocked.
No DHCPv6, router advertisements, NAT, or global forwarding changes are created.
DHCP, configured external host DNS, and explicit host services are exceptions.
Station isolation is requested from the driver when enabled.

The app owns nftables table `inet isolated_wifi_ap`. Trusted routing also uses
an owned `ISOLATED_AP_HOME` chain and a comment-tagged `DOCKER-USER` jump when
needed for Docker's iptables FORWARD DROP policy. Unrelated Docker rules are
preserved. An unsupported DROP policy without `DOCKER-USER` is rejected.

The app validates inputs and routes before changing Wi-Fi, saves its interface
state, installs restrictions before enabling the AP, and supervises both daemons.
On shutdown it stops the daemons, takes Wi-Fi down, removes its address/rules,
and restores station mode and the original management/UP state. If interface
shutdown fails, it retains its firewall and recovery journal.

After an interrupted run, the next start attempts journal recovery. Never
blindly remove its journal or firewall while clients are connected. SIGKILL and
power loss cannot execute cleanup. The table-presence check is not tamper-proof
protection against privileged software changing rules. An allowed service can
also act as an application proxy; packet filtering cannot prevent that.

## Acceptance checks

Before enabling automatic startup:

1. Check that HA remains reachable over Ethernet and hostapd logs `AP-ENABLED`.
2. Join with a test client; verify its DHCP address, mask, gateway, and DNS.
3. Test the external DNS resolver over UDP and TCP, if configured.
4. Test each explicitly permitted service at the AP gateway.
5. If trusted routing is configured, test new trusted-to-device connections and
   replies. Verify untrusted sources and new device-to-trusted connections fail.
6. Verify unrelated LAN/internet destinations and IPv6 access fail, including
   when the client manually assigns addresses.
7. Test station isolation with two actual Wi-Fi clients if relying on it.
8. Test app stop/start and host reboot; verify Ethernet remains accessible and
   the original Wi-Fi management state is restored on stop.

## Troubleshooting

- Set the actual adapter name; do not guess `wlan0` on systems using predictable
  interface names. Disconnect any existing Wi-Fi connection first.
- Stop competing AP/DHCP apps. Do not bridge the selected Wi-Fi interface.
- Choose a subnet that does not overlap LAN, VPN, container, or other host routes.
- For external DNS, publish both TCP and UDP 53 on the host and advertise that
  host address. Never advertise loopback to clients.
- For trusted access, check the ingress interface, return route, host forwarding,
  and any router/VLAN firewall before broadening permissions.
- Read app logs before retrying failed recovery. Preserve a private copy of
  useful diagnostics and remove secrets before sharing an issue.
