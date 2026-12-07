"""Strict configuration validation and deterministic daemon/firewall rendering.

No shell evaluation, arbitrary configuration fragments, DNS listener or DNS proxy.
"""

from dataclasses import dataclass
import hashlib
import ipaddress
import re


TABLE = "isolated_wifi_ap"
OWNER = "isolated-wifi-ap-v1"
RFC1918 = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class ConfigError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ConfigError(message)


def ipv4(value, field):
    try:
        require(isinstance(value, str), f"{field} must be an IPv4 address")
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ConfigError(f"{field} must be an IPv4 address") from None


def ports(values, field):
    require(isinstance(values, list), f"{field} must be a list")
    # The visual editor supports string lists, but not numeric lists.
    require(all(type(p) is int or (isinstance(p, str)
                and re.fullmatch(r"[0-9]{1,5}", p)) for p in values),
            f"{field} must contain decimal port numbers")
    values = [int(p) for p in values]
    require(all(1 <= p <= 65535 for p in values),
            f"{field} must contain ports from 1 to 65535")
    require(not ({53, 67, 68} & set(values)),
            f"{field}: DNS/DHCP ports are reserved; use dns_servers for DNS")
    return tuple(sorted(set(values)))


@dataclass(frozen=True)
class Config:
    ssid: str
    password: str
    country: str
    channel: int
    interface: str
    gateway: ipaddress.IPv4Interface
    dhcp_start: ipaddress.IPv4Address
    dhcp_end: ipaddress.IPv4Address
    lease_hours: int
    dns_servers: tuple
    reservations: tuple
    client_isolation: bool
    host_tcp_ports: tuple
    host_udp_ports: tuple
    trusted_networks: tuple
    ingress_interface: str = ""

    @classmethod
    def parse(cls, raw):
        require(isinstance(raw, dict), "options must be an object")
        fields = set(cls.__dataclass_fields__) - {"ingress_interface"}
        require(set(raw) == fields, "options have missing or unknown fields")
        ssid, password = raw["ssid"], raw["password"]
        require(isinstance(ssid, str) and 1 <= len(ssid.encode("utf-8")) <= 32
                and all(ord(c) >= 32 and ord(c) != 127 for c in ssid),
                "SSID must be 1–32 UTF-8 bytes without control characters")
        require(isinstance(password, str) and 8 <= len(password) <= 63
                and all(32 <= ord(c) <= 126 for c in password),
                "Wi-Fi password must be 8–63 printable ASCII characters")
        require(isinstance(raw["country"], str)
                and re.fullmatch(r"[A-Z]{2}", raw["country"]),
                "country must be a two-letter regulatory country code")
        require(type(raw["channel"]) is int and 1 <= raw["channel"] <= 11,
                "channel must be between 1 and 11")
        require(isinstance(raw["interface"], str)
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", raw["interface"])
                and raw["interface"] != "lo", "invalid Wi-Fi interface name")
        try:
            require(isinstance(raw["gateway"], str) and "/" in raw["gateway"],
                    "gateway must include /24")
            gateway = ipaddress.IPv4Interface(raw["gateway"])
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError):
            raise ConfigError("gateway must be an IPv4 address with /24") from None
        net = gateway.network
        require(net.prefixlen == 24 and any(net.subnet_of(n) for n in RFC1918),
                "gateway must use an RFC1918 private /24 network")
        require(gateway.ip not in (net.network_address, net.broadcast_address),
                "gateway cannot be the network or broadcast address")
        require(isinstance(raw["trusted_networks"], list) and len(raw["trusted_networks"]) <= 64,
                "trusted_networks must be a list of at most 64 private IPv4 subnets")
        trusted = []
        for value in raw["trusted_networks"]:
            try:
                require(isinstance(value, str) and "/" in value, "trusted subnet must include a prefix")
                subnet = ipaddress.IPv4Network(value, strict=True)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                raise ConfigError("trusted_networks must contain canonical private IPv4 CIDRs") from None
            require(any(subnet.subnet_of(n) for n in RFC1918) and not subnet.overlaps(net),
                    "trusted subnets must be private and must not overlap the AP network")
            if subnet not in trusted:
                trusted.append(subnet)
        start = ipv4(raw["dhcp_start"], "dhcp_start")
        end = ipv4(raw["dhcp_end"], "dhcp_end")
        require(net.network_address < start <= end < net.broadcast_address,
                "DHCP pool must be ordered and inside the AP network")
        require(not start <= gateway.ip <= end, "DHCP pool includes the gateway")
        require(type(raw["lease_hours"]) is int and 1 <= raw["lease_hours"] <= 168,
                "lease_hours must be between 1 and 168")
        require(type(raw["client_isolation"]) is bool, "client_isolation must be boolean")
        require(isinstance(raw["dns_servers"], list), "dns_servers must be a list")
        dns = tuple(dict.fromkeys(ipv4(v, "dns_servers") for v in raw["dns_servers"]))
        require(all(not (v.is_loopback or v.is_multicast or v.is_unspecified
                         or v in net) for v in dns),
                "DNS servers must use the HA host's Ethernet IPv4 address")
        require(isinstance(raw["reservations"], list), "reservations must be a list")
        reservations = []
        seen_mac, seen_ip = set(), set()
        for entry in raw["reservations"]:
            require(isinstance(entry, dict) and set(entry) == {"mac", "ip"},
                    "each reservation must contain mac and ip")
            mac = entry["mac"]
            require(isinstance(mac, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac),
                    "invalid reservation MAC")
            mac = mac.lower()
            require(not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00",
                    "reservation MAC must be a nonzero unicast address")
            address = ipv4(entry["ip"], "reservation IP")
            require(net.network_address < address < net.broadcast_address
                    and address != gateway.ip, "reservation IP must be an AP client address")
            require(mac not in seen_mac and address not in seen_ip,
                    "duplicate reservation MAC or IP")
            seen_mac.add(mac)
            seen_ip.add(address)
            reservations.append((mac, address))
        return cls(ssid, password, raw["country"], raw["channel"], raw["interface"],
                   gateway, start, end, raw["lease_hours"], dns, tuple(reservations),
                   raw["client_isolation"], ports(raw["host_tcp_ports"], "host_tcp_ports"),
                   ports(raw["host_udp_ports"], "host_udp_ports"),
                   tuple(n for n in trusted if not any(n != other and n.subnet_of(other)
                                                       for other in trusted)))

    def hostapd(self):
        # ssid2 avoids config injection and preserves UTF-8/leading/trailing spaces.
        # Store the derived PSK, never the passphrase, in the runtime config.
        psk = hashlib.pbkdf2_hmac("sha1", self.password.encode(), self.ssid.encode(), 4096, 32).hex()
        return "\n".join((
            f"interface={self.interface}", "driver=nl80211", "hw_mode=g",
            f"country_code={self.country}", "ieee80211d=1", f"channel={self.channel}",
            f"ssid2={self.ssid.encode().hex()}", "ignore_broadcast_ssid=0",
            "auth_algs=1", "wpa=2", "wpa_key_mgmt=WPA-PSK", "rsn_pairwise=CCMP",
            f"wpa_psk={psk}", "wmm_enabled=1", "ieee80211n=1",
            f"ap_isolate={int(self.client_isolation)}",
            "logger_stdout=-1", "logger_stdout_level=2", ""))

    def dhcp(self, lease_file):
        lines = [
            # port=0 disables DNS so a separate resolver can own port 53.
            "port=0", "no-resolv", "no-hosts", "bind-interfaces",
            f"interface={self.interface}", "except-interface=lo",
            "dhcp-authoritative", "dhcp-ignore-clid", "log-facility=-",
            "user=dnsmasq", "group=dnsmasq", "pid-file=",
            f"dhcp-leasefile={lease_file}",
            f"dhcp-range={self.dhcp_start},{self.dhcp_end},{self.gateway.network.netmask},{self.lease_hours}h",
            f"dhcp-option=option:router,{self.gateway.ip}",
            "dhcp-option=option:dns-server" + ("," + ",".join(map(str, self.dns_servers))
                                               if self.dns_servers else ""),
        ]
        lines.extend(f"dhcp-host={mac},{ip}" for mac, ip in self.reservations)
        return "\n".join(lines) + "\n"

    def firewall(self):
        require(not self.trusted_networks or bool(self.ingress_interface),
                "trusted ingress must be resolved before rendering firewall rules")
        iface, gateway, network = self.interface, self.gateway.ip, self.gateway.network
        dns_set = "{ " + ", ".join(map(str, self.dns_servers)) + " }"
        trusted_set = "{ " + ", ".join(map(str, self.trusted_networks)) + " }"
        lines = [f"table inet {TABLE} {{", f' comment "{OWNER}"',
                 " chain input {", "  type filter hook input priority -10; policy accept;",
                 f'  iifname "{iface}" jump ap_input', " }", " chain ap_input {",
                 # DHCP clients may start with source 0.0.0.0; don't apply subnet check first.
                 "  meta nfproto ipv4 udp sport 68 udp dport 67 counter accept",
                 "  meta nfproto ipv6 counter drop",
                 f"  ip saddr != {network} counter drop"]
        if self.trusted_networks:
            # Host-originated connections use the AP gateway as source by default.
            host_sources = "{ " + ", ".join(map(str, (gateway, *self.trusted_networks))) + " }"
            lines.append(f"  ct direction reply ct state established,related ct original ip saddr {host_sources} ct original ip daddr {network} counter accept")
        if self.dns_servers:
            for proto in ("tcp", "udp"):
                lines.append(f"  ip daddr {dns_set} {proto} dport 53 counter accept")
        for proto, allowed in (("tcp", self.host_tcp_ports), ("udp", self.host_udp_ports)):
            if allowed:
                pset = "{ " + ", ".join(map(str, allowed)) + " }"
                lines.append(f"  ip daddr {gateway} {proto} dport {pset} counter accept")
        lines += ["  counter drop", " }", " chain forward {",
                  "  type filter hook forward priority -10; policy accept;",
                  f'  iifname "{iface}" jump ap_forward_in',
                  f'  oifname "{iface}" jump ap_forward_out', " }",
                  " chain ap_forward_in {", "  meta nfproto ipv6 counter drop",
                  f"  ip saddr != {network} counter drop"]
        if self.trusted_networks:
            lines.append(f'  oifname "{self.ingress_interface}" ip daddr {trusted_set} ct direction reply ct state established,related ct original ip saddr {trusted_set} ct original ip daddr {network} counter accept')
        # Docker-published host services are DNATed before the forward hook.
        # Only permit the exact *original* host IP/port. Direct container access fails.
        service_matches = []
        if self.dns_servers:
            service_matches.extend(f"meta l4proto {proto} ct original ip daddr {dns_set} ct original proto-dst 53"
                                   for proto in ("tcp", "udp"))
        for proto, allowed in (("tcp", self.host_tcp_ports), ("udp", self.host_udp_ports)):
            if allowed:
                pset = "{ " + ", ".join(map(str, allowed)) + " }"
                service_matches.append(f"meta l4proto {proto} ct original ip daddr {gateway} ct original proto-dst {pset}")
        for match in service_matches:
            lines.append(f"  ct status dnat ct direction original {match} counter accept")
        lines += ["  counter drop", " }", " chain ap_forward_out {",
                  "  meta nfproto ipv6 counter drop"]
        if self.trusted_networks:
            lines.append(f'  iifname "{self.ingress_interface}" ip saddr {trusted_set} ip daddr {network} ct direction original ct state new,established,related counter accept')
        for match in service_matches:
            lines.append(f"  ct status dnat ct direction reply ct state established,related ct original ip saddr {network} {match} counter accept")
        lines += ["  counter drop", " }", " chain output {",
                  "  type filter hook output priority -10; policy accept;",
                  f'  oifname "{iface}" jump ap_output', " }", " chain ap_output {",
                  "  meta nfproto ipv6 counter drop",
                  "  udp sport 67 udp dport 68 counter accept"]
        if self.trusted_networks:
            lines.append(f"  ip saddr {host_sources} ip daddr {network} ct direction original ct state new,established,related counter accept")
        lines += [f"  ip daddr {network} ct state established,related counter accept",
                  "  counter drop", " }", "}", ""]
        return "\n".join(lines)
