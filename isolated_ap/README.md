# Isolated Wi-Fi Access Point

Creates an isolated 2.4 GHz Wi-Fi network on an Ethernet-connected Home
Assistant OS host. Provides DHCP only. DNS is supplied by a separately configured
resolver. Optional trusted IPv4 sources can initiate connections to devices;
devices may reply but cannot initiate back.

Set a unique password, your regulatory country, and a non-overlapping private
subnet before starting. This app needs an unused AP-capable Wi-Fi adapter.

Read **Documentation** for configuration and acceptance checks. Experimental;
physical HAOS/radio compatibility is not yet verified by this project.
