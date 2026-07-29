# urrmon — live per-UE data-usage monitor for eUPF

Ships with eUPF (`scripts/urrmon/`). Shows each UE's **data used vs quota** (from the
eUPF URR the SMF installs), two ways:

- **Web dashboard** — `urrmon.py --serve` → open `http://<host>:8088`
- **Terminal** — `urrmon.py --watch` → live table over SSH

It polls eUPF's REST API (`/api/v1/urr_map` + `/api/v1/pfcp_sessions`), joins each URR
slot to its UE IP, and renders used / quota / % / status (OK · THRESHOLD · CAPPED).
Pure Python stdlib — no dependencies.

## Usage

```bash
# web dashboard (default port 8088)
python3 urrmon.py --serve [--port 8088]

# live terminal table
python3 urrmon.py --watch [--interval 2]
```

**eUPF API URL** is taken from (in order): `--eupf http://<ip>:8080`, the `$EUPF_API`
env var, or auto-resolved via `kubectl` (the running eUPF pod in `aether-5gc`).

```bash
EUPF_API=http://10.42.0.148:8080 python3 urrmon.py --serve
```

## What a row shows

| Field | Source |
|---|---|
| UE-IP | downlink PDR's `Ipv4` (from `/pfcp_sessions`) |
| URR | the PDR's `Urr1Id` |
| DL / UL | `downlink_volume` / `uplink_volume` (from `/urr_map`) |
| Quota | `vol_quota` (installed by the SMF from `smfcfg` `configuration.urr`) |
| Used % | (DL+UL) / quota |
| Status | `flags & 0x01` → THRESHOLD, `flags & 0x02` → CAPPED, else OK |

## Notes / follow-ups
- The eUPF pod IP is resolved once at startup; if eUPF is redeployed, restart `urrmon`.
- Rows are keyed by **UE-IP**. Labelling by **IMSI** (join UE-IP ↔ subscriber) is a
  clean follow-up.
- For persistent history / alerting, export the URR map as Prometheus metrics from eUPF
  and use Grafana.
