# Contributing

Keep changes independent of a particular installation or device vendor. Use
synthetic test addresses, locally administered MACs, and generic examples. Do
not commit exported app options, credentials, private keys, host names, logs,
capture files, deployment archives, or local environment files.

## Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v

docker build --build-arg BUILD_ARCH=amd64 -t isolated-ap:test isolated_ap
docker build -f Dockerfile.tests -t isolated-ap:tests .
docker run --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  --sysctl net.ipv4.ip_forward=1 isolated-ap:tests
```

The packet tests run only in a disposable container starting with loopback as
its sole interface. They create veth/dummy/bridge devices in that namespace and
exercise the real kernel firewall, DHCP daemon, DNAT, trusted routing, and NATed
container sources. Never run these tests with host networking. No actual VPN
tunnel or physical radio is involved.

GitHub Actions runs these checks and builds all supported architectures on
pushes and pull requests. Each image receives a Python import smoke test under
its target architecture. Kernel/packet checks run on `amd64` only.
`requirements-dev.txt` is not a runtime dependency.

## Release

1. Increase the version in `isolated_ap/config.yaml` and the matching Dockerfile
   label. Do not change the app slug or repository URL for normal updates.
2. Run tests and perform physical acceptance checks where hardware is available.
   State precisely which platforms were verified; do not infer radio compatibility
   from container tests.
3. Review the complete public diff and files for installation-specific data.
4. Push to the default branch and publish a GitHub release tagged `vVERSION`
   matching `config.yaml`, for example `v0.1.0`. After validation, CI publishes
   `ghcr.io/twistedsim/ha-isolated-ap-ARCH:VERSION` for each supported architecture.
   A tag push alone does not publish images.
5. After the first publication, make each of the three GHCR packages public in
   its package settings. Verify anonymous pulls and that all architecture jobs
   passed before announcing the release. Home Assistant needs no GHCR credentials
   for public images.

For the first publication or a deliberate rebuild, run **Build and publish app**
manually from the default branch. It uses the version in `config.yaml`.
Normal releases must use a new version so installed apps can detect updates.
CI uses `GITHUB_TOKEN` with `packages: write`; no personal token is required.
It publishes images but never deploys to a Home Assistant host.

Forks must change the `image` location in `isolated_ap/config.yaml` to their own
lowercase GHCR namespace before publishing. CI derives image names from that field.
