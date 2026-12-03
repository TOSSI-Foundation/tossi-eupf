<!--
SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
SPDX-FileCopyrightText: 2026 TOSSI Foundation
SPDX-License-Identifier: Apache-2.0
-->

# urrmon - live per-subscriber data-usage dashboard for eUPF

Ships with eUPF (`scripts/urrmon/`). An NMS-style view of every subscriber's
**data usage over time**, current **used-vs-quota**, and connection **status** -
built from the eUPF URR the SMF installs. Two front-ends:

- **Web dashboard** - `urrmon.py --serve` → open `http://<host>:8088`
- **Terminal** - `urrmon.py --watch` → live table over SSH

Pure Python stdlib - no dependencies, no `pip install`.

## What the dashboard shows

- **Stat tiles** - subscriber count, active-now count, total data used.
- **Data usage over time** - a multi-series line chart (one line per subscriber),
  with a dashed **cap** line, legend, end-labels and a hover crosshair/tooltip.
- **Subscriber table** - IMSI (or IP), a **status pill**
  (`Active` · `Idle` · `THRESHOLD` · `CAPPED`), a per-row **sparkline**, DL / UL,
  and a **used-vs-quota** meter.

It polls eUPF's REST API (`/api/v1/pfcp_sessions` + `/api/v1/urr_map`) from a single
background sampler and keeps a rolling in-memory history, so the web page reads a
cached snapshot instantly (and eUPF is never hit concurrently).

## Usage

```bash
# web dashboard (default port 8088)
python3 urrmon.py --serve [--port 8088]

# live terminal table
python3 urrmon.py --watch [--interval 5]
```

**eUPF API URL** comes from (in order): `--eupf http://<ip>:8080`, the `$EUPF_API`
env var, or auto-resolution via `kubectl` (the running eUPF pod in `tossi-core`).

```bash
EUPF_API=http://10.42.0.164:8080 python3 urrmon.py --serve
```

## Subscriber labels (IMSI)

eUPF only knows the UE **IP**; to label rows by **IMSI**, provide a map
`{ "192.169.156.129": "imsi-208930100007500", ... }`:

```bash
./gen-imsi-map.sh                 # builds imsi-map.json from the running UERANSIM UEs
python3 urrmon.py --serve         # auto-loads imsi-map.json next to the script
# or: python3 urrmon.py --serve --imsi-map /path/to/map.json
```

`imsi-map.json` is per-session (UE IPs change on re-attach) and is git-ignored -
regenerate it after (re)attaching UEs. Without it, subscribers show by IP.

## Notes / follow-ups
- If eUPF is redeployed (pod IP changes), restart `urrmon` (it re-resolves on start).
- History is in-memory (resets on restart). For persistent history / alerting,
  export URR volume as Prometheus metrics from eUPF and use Grafana.
