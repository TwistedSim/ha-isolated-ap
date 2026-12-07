FROM alpine:3.22

RUN apk add --no-cache python3 hostapd dnsmasq iw iproute2 nftables iptables networkmanager-cli \
    && mkdir -p /opt/isolated-ap

ARG BUILD_ARCH
LABEL io.hass.name="Isolated Wi-Fi Access Point" \
      io.hass.description="DHCP-only isolated AP; DNS is provided separately" \
      io.hass.version="0.1.1" \
      io.hass.type="addon" \
      io.hass.arch="${BUILD_ARCH}"

COPY app/ /opt/isolated-ap/
COPY LICENSE /licenses/isolated-ap.txt
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["python3", "/opt/isolated-ap/main.py"]
