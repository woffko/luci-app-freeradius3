# luci-app-freeradius3

LuCI web interface for managing a local FreeRADIUS 3 server on OpenWrt 24.10+ / 25.12+, targeted at 802.1X (WPA-Enterprise) and VPN authentication.

Forked from `leatish/luci-app-freeradius3` with English backend messages and documentation, hardened startup-option and accounting-directory validation, OpenWrt 25.12 (`apk`) verification, and clean `rpcd` plugin registration on install/removal.

## Features

- **Overview (`Network -> Radius -> Overview`)**: service status, start/stop/restart, boot enablement, listen address and startup options, `radiusd -XC` configuration validation, and automatic rollback on apply failure.
- **Clients (`Network -> Radius -> Clients`)**: manage RADIUS NAS clients (`client { ... }` fragments).
- **Users (`Network -> Radius -> Users`)**: manage user accounts (`Cleartext-Password`), VLAN assignment, `Session-Timeout`, and custom reply attributes.
- **802.1X / Certificates (`Network -> Radius -> 802.1X / Certificates`)**: inspect installed certificates, download the CA certificate, and upload custom CA, server certificate chain, and private key with OpenSSL key-match verification and rollback.
- **Online Sessions (`Network -> Radius -> Online Sessions`)**: incremental accounting `detail` parser with persistent per-user and daily traffic summaries and configurable retention.
- **Logs (`Network -> Radius -> Logs`)**: view recent FreeRADIUS log entries.

## Configuration Layout

- UCI config: `/etc/config/freeradius3` (mode `0600`, preserved across `sysupgrade`)
- Managed fragments:
  - `/etc/freeradius3/luci/clients.conf`
  - `/etc/freeradius3/luci/users`
- Stock `/etc/freeradius3/clients.conf` and `/etc/freeradius3/mods-config/files/authorize` only receive a managed `$INCLUDE` line, preserving existing manual configuration.

## Building

Add this repository to an OpenWrt 25.12+ SDK `feeds.conf`:

```sh
echo "src-git luciradius https://github.com/woffko/luci-app-freeradius3.git" >> feeds.conf
./scripts/feeds update luci luciradius
./scripts/feeds install -p luciradius luci-app-freeradius3
make package/luci-app-freeradius3/compile -j4
```

Install on the router:

```sh
apk add freeradius3-default openssl-util
apk add --allow-untrusted ./luci-app-freeradius3-*.apk
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
