# Validation scope

This project includes unit tests, repository metadata checks, and isolated
container packet tests. CI makes those checks repeatable on future changes.

Covered behavior includes strict option validation, configuration injection
prevention, DHCP/DNS separation, reservation handling, interface detection,
firewall ownership and cleanup order, state retention after a shutdown failure,
host services, Docker-style DNAT, trusted TCP/UDP request/reply paths, and a
single trusted NATed container source on a real Linux bridge.

The network tests enable IPv4 forwarding inside a disposable network namespace
to ensure denied traffic is actually filtered rather than merely unroutable.
They also exercise a Docker-style FORWARD DROP policy. A real dnsmasq process
returns a DHCP OFFER with external DNS settings while leaving DNS port 53 free.

These checks do **not** validate a physical Wi-Fi driver, regulatory behavior,
station isolation, HAOS Supervisor/AppArmor integration, boot ordering, a live
VPN, external routers, or sustained radio operation. Follow the app
documentation's acceptance checks on the target hardware before enabling
automatic startup.
