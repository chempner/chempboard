# ChempBoard

ChempBoard is a small NAS status dashboard protected by Auth Manager. It collects local NAS uptime/load/memory/disk/log data, optional Docker container state, Home Assistant state/logbook/error log data, UniFi Network health/client/device/event data, and configurable site status checks.

## Auth Manager

The Auth Manager app id is `chempboard`. Users need that app permission before they can sign in.

Required environment:

| Variable | Purpose |
| --- | --- |
| `JWT_PUBLIC_KEY` | Public key Auth Manager prints at startup |
| `JWT_SECRET` | Optional: old shared secret, only while old HS256 logins should still work |
| `AUTH_SERVICE_URL` | Server-to-server Auth Manager URL |
| `AUTH_SERVICE_PUBLIC_URL` | Browser-facing Auth Manager URL for password-change redirects |
| `APP_NAME` | Defaults to `chempboard` |

## Data Sources

| Variable | Purpose |
| --- | --- |
| `NAS_PROC_PATH` | Host `/proc` mount, defaults to `/host/proc` in Docker |
| `NAS_DISK_PATHS` | Comma-separated paths to run `df` against |
| `NAS_LOG_FILES` | Optional comma-separated log files; otherwise common Linux/macOS NAS logs are auto-detected |
| `DOCKER_SOCKET` | Optional Docker socket path for container status |
| `WOL_DEFAULT_BROADCAST` | Default Wake-on-LAN broadcast address, defaults to `255.255.255.255` |
| `WOL_DEFAULT_PORT` | Default Wake-on-LAN UDP port, defaults to `9` |
| `WOL_EXTRA_BROADCASTS` | Optional extra comma-separated broadcast targets, for example `10.13.37.255` |
| `WOL_REPEAT_COUNT` | Number of UDP wake sends per target, defaults to `3` |
| `WOL_BIND_ADDRESS` / `WOL_BIND_PORT` | Optional local UDP bind settings for wake packets |
| `WOL_L2_MODE` | Raw Ethernet WOL mode: `auto`, `on`, or `off`; defaults to `auto` |
| `WOL_L2_INTERFACE` | Optional interface for L2 WOL, for example `eno1`, `br0`, or `eth0` |
| `WOL_DEVICES` | Optional JSON seed for first-run wake machines |
| `HOME_ASSISTANT_URL` / `HOME_ASSISTANT_TOKEN` | Home Assistant REST API access |
| `UNIFI_URL` / `UNIFI_USERNAME` / `UNIFI_PASSWORD` | UniFi Network local controller access |
| `UNIFI_API_KEY` | Optional API key header for controller setups that support it |
| `UNIFI_SITE` | UniFi site name, usually `default`; admins can pick discovered sites in the UI |
| `UNIFI_HOST_ID` / `UNIFI_SITE_ID` | Optional Site Manager identifiers for distinguishing several consoles that all have a `default` Network site |
| `UNIFI_SITE_MANAGER_URL` | Optional Site Manager API base override; defaults to `https://api.ui.com` |
| `UNIFI_LOGIN_PATHS` | Login paths to try, defaults to UniFi OS then classic controller |
| `UNIFI_API_PREFIXES` | API path prefixes to try, defaults to `/proxy/network` then classic root |
| `STATUS_SITES` | JSON array used to seed additional Status checks |
| `BACKGROUND_REFRESH_INTERVAL_MS` | Default backend poll interval for external integrations, clamped to 1-5 minutes and defaults to `300000` |
| `STATUS_CHECK_INTERVAL_MS` | Status check poll interval override, clamped to 1-5 minutes |
| `UNIFI_REFRESH_INTERVAL_MS` | UniFi poll interval override, clamped to 1-5 minutes |
| `HOME_ASSISTANT_REFRESH_INTERVAL_MS` | Home Assistant poll interval override, clamped to 1-5 minutes |
| `NAS_REFRESH_INTERVAL_MS` / `WAKE_REFRESH_INTERVAL_MS` | Local NAS/Wake poll intervals, clamped to 1-5 minutes and default to `60000` |

Home Assistant uses its REST API for states, logbook, events, services, system health, and error log. UniFi uses the local Network application API style because it exposes the broadest status and log surface for a NAS-local dashboard; with a Site Manager API key, the UniFi page also asks the documented Site Manager `/v1/hosts` and `/v1/sites` endpoints so admins can choose between consoles even when every Network site is named `default`. Connected clients are collected from the official Network Integration `/v1/sites/{siteId}/clients` endpoint using the UUID returned by Network Integration `/v1/sites`; legacy endpoints such as `api/s/default/stat/sta` use the site's `internalReference` instead. If UniFi returns summary counts through Site Manager but does not return detailed client rows, ChempBoard shows the Site Manager client count clearly as summary-only data.

The Status checks page automatically includes the Chempner Traefik hostnames from `*.chempner.ch` and merges any missing defaults into `DATA_DIR/sites.json` without replacing existing checks. Deleted seeded checks are remembered in `DATA_DIR/settings.json`. NAS, Wake, Home Assistant, UniFi, and Status snapshots are refreshed by backend timers; page loads only read the last snapshot and do not trigger integration probes.

Admins can change NAS disk paths/log files, Home Assistant URL/token, UniFi URL/credentials/API key, and WOL defaults from the Settings page. Saved settings live in `DATA_DIR/settings.json` and override environment defaults without rebuilding the container.

## Wake-on-LAN

Admins can add wake machines from the Wake page. Every signed-in user with ChempBoard access can send wake packets for enabled machines.

Each machine stores:

| Field | Example |
| --- | --- |
| `name` | `Studio PC` |
| `mac` | `AA:BB:CC:DD:EE:FF` |
| `broadcast` | `10.13.37.33` or `10.13.37.255` |
| `port` | `9` |
| `checkHost` / `checkPort` | Optional awake check, for example `10.13.37.33` and `3389` |
| `tags` | `["studio"]` |
| `enabled` | `true` |

For GPTWOL-style setups, enter the machine IP, for example `10.13.37.33`. ChempBoard sends a GPTWOL-style broadcast packet to `255.255.255.255:9`, then also tries the saved target, an inferred `/24` directed broadcast such as `10.13.37.255`, and any configured extra broadcasts. If `WOL_L2_MODE=auto` or `on`, ChempBoard can also send a raw Ethernet Wake-on-LAN frame like GPTWOL's L2 mode. The awake check is separate from Wake-on-LAN; leave it blank, or set it to a TCP service that is actually open when the machine is on, such as SSH `22` or RDP `3389`.

Wake-on-LAN needs host networking (`network_mode: host`), just like GPTWOL. On a Docker bridge network, which includes the network TrueNAS creates for a compose app such as `ix-chempboard_default`, none of the packets reach the LAN. The limited broadcast and the L2 frame stay on the bridge, the NAS does not forward directed broadcasts, and unicast to a sleeping machine dies on ARP. The kernel still accepts every send, so it looks like it worked. ChempBoard compares its own routing table with the NAS host's (through the `/proc:/host/proc:ro` mount) and shows a warning on the Wake page, and marks wakes as likely blocked, when it is on a Docker bridge network and none of the wake targets can leave it.

If the machine stays asleep:

1. Check that ChempBoard really runs with host networking: `docker inspect chempboard --format '{{.HostConfig.NetworkMode}}'` must print `host`, and the startup log must say `running on port <HOST_PORT>`, not `port 80`.
2. Enter the machine IP, for example `10.13.37.33`, as the target. ChempBoard derives the `/24` broadcast itself, and the IP lets it pick the right interface for the L2 frame.
3. Leave the L2 packet mode on `auto`; if the log says L2 was skipped, set the L2 interface on the Settings page to the NAS LAN interface shown by `ip addr`, such as `eno1` or `br0`. Once the Settings page has been saved, its Wake-on-LAN values (blank ones too) replace the `WOL_*` environment variables, so change them on the Settings page from then on.
4. Confirm the target machine is wired Ethernet, not Wi-Fi, and has Wake-on-LAN enabled in BIOS/UEFI (disable ErP/deep sleep) and the OS.
5. On Windows, disable Fast Startup and enable "Wake on Magic Packet" for the NIC.
6. If the machine is on another VLAN, configure a directed broadcast or WOL relay on the network side.

## Local Run

```sh
npm install
AUTH_DISABLED=true PORT=3000 npm start
```

Open `http://localhost:3000`. `AUTH_DISABLED=true` creates a local admin session for setup/testing only.

## Docker

```sh
cp .env.example .env
docker compose up -d --build
```

Set `JWT_PUBLIC_KEY` to the public key Auth Manager prints at startup.

## TrueNAS

Use `docker-compose.truenas.host-network.yml` as the Custom App compose file after the image has been published by GitHub Actions. Host networking is required for Wake-on-LAN:

```sh
docker compose -f docker-compose.truenas.host-network.yml pull
docker compose -f docker-compose.truenas.host-network.yml up -d
```

With host networking there is no Docker `ports:` mapping and the app listens on `HOST_PORT` directly. Set `HOST_PORT=5035` if your proxy points at `http://10.13.37.11:5035`, otherwise the default is `8091`. Don't use `80` or `443`; the TrueNAS UI uses them. Service URLs such as `AUTH_SERVICE_URL` should point at the NAS IP, for example `http://10.13.37.11:3100`, not at Docker network names.

`docker-compose.truenas.yml` runs ChempBoard on a Docker bridge network instead. Everything except Wake-on-LAN works there.

The default TrueNAS data path is `/mnt/SSD/Apps/ChempBoard`. Adjust it if your apps dataset lives somewhere else. Make sure Auth Manager/Portal has an app permission named `chempboard`, then grant it to the users who should see this dashboard.
