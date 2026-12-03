<!-- SPDX-FileCopyrightText: 2023-2025 Edgecom LLC -->
<!-- SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited -->
<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# eUPF - TOSSI Core eBPF/XDP UPF with URR usage metering

The **eBPF/XDP** User Plane Function of TOSSI Core, extended with **URR (Usage
Reporting)**: subscriber data is metered and **capped in the kernel fast path**. TOSSI Core
can run this UPF or the BESS UPF (`core.upf.type` in the deployment). The SMF side of URR
lives in the TOSSI Core SMF. The full change log is in [`ENHANCEMENTS.md`](ENHANCEMENTS.md).

---

## What TOSSI adds

- **URR metering + quota enforcement** in XDP - per-session byte/packet counting; on hitting
  the volume quota the datapath **drops traffic in-kernel** (`XDP_DROP`).
- **URR reporting** - volume-threshold → PFCP Session Report Request; enriched **final Usage
  Report** on session deletion (volume + packets + duration); time thresholds (TIMTH).
- **Datapath fixes** so real (SMF-installed) URRs actually meter: URR ids wired into the eBPF
  **PDR map**, and metering applied to **SDF-filtered** PDRs.
- **PFCP Association Release** (TS 29.244 §6.2.8), **GTP-U path monitoring**, **PFD
  management** + datapath enforcement, **downlink buffering** (Downlink Data Report).
- **`scripts/urrmon`** - a live per-subscriber usage dashboard (web + terminal), zero deps.

Full list with commit refs and verification: [`ENHANCEMENTS.md`](ENHANCEMENTS.md).

## Architecture

eUPF runs an **XDP program at the NIC driver** - packets are classified and forwarded
**before** the Linux network stack. The Go control plane terminates **N4/PFCP** and writes
the rules into eBPF maps that the datapath reads per packet.

```mermaid
flowchart LR
  GNB[gNB] -->|"N3 · GTP-U"| NIC[NIC driver]
  subgraph K["eUPF - kernel XDP datapath"]
    NIC --> XDP{{"XDP program (eBPF)"}}
    XDP --> P["parse ETH/IP/UDP/GTP-U"]
    P --> PDR["PDR match (TEID / UE-IP / SDF)"]
    PDR --> QER["QER (gate + rate limit)"]
    QER --> URR["URR (meter + quota check)"]
    URR --> FAR["FAR + routing"]
  end
  FAR -->|"forward"| DN([N6 · Internet])
  URR -.->|"quota hit"| DROP["XDP_DROP"]
  subgraph GO["Go control plane (userspace)"]
    PFCP["PFCP :8805 / REST :8080"] -->|"bpf map update"| MAPS[("eBPF maps: PDR/FAR/QER/URR")]
  end
  MAPS -. read per packet .-> XDP
  SMF["TOSSI Core SMF"] -->|"N4 · PFCP"| PFCP
  classDef k fill:#e7f0fc,stroke:#3b6fd4,color:#0b2545;
  class XDP,P,PDR,QER,URR,FAR k
```

Per-packet order (from `cmd/ebpf/xdp/n3n6_entrypoint.c`):
**parse → PDR lookup (SDF override) → QER (gate/rate) → URR (quota + `update_urr`) → FAR/route**.

## Build & deploy

**Build the image** (self-contained; clang/llvm/libbpf/Go inside the builder):
```bash
docker build -t tossi/eupf:<tag> .
```

**Deploy with TOSSI Core**: set `core.upf.type: eupf` in the deployment variables; the core
role installs the chart, the headless `upf` Service and the node N6 setup. The standalone
kit (values, Service, `n6-setup.sh`) is in [`deploy/tossi`](deploy/tossi).

**Deploy on Kubernetes directly** (Helm chart in `.deploy/helm/eupf`):
```bash
helm install eupf .deploy/helm/eupf -n <ns> --set image.tag=<tag>
```
Common runtime flags: `--attach <native|generic>`, `--nodeid <ip>`, `--n3addr <ip>`,
`--ftup`, `--teidpool <n>`. REST API on `:8080`, PFCP on `:8805`, Prometheus on `:9090`.

**Config:** see [`docs/Configuration.md`](docs/Configuration.md). The SMF installs URRs over
N4 - enable it on the SMF side (`configuration.urr` in `smfcfg`).

## Live dashboard

```bash
python3 scripts/urrmon/urrmon.py --serve        # web  → http://<host>:8088
python3 scripts/urrmon/urrmon.py --watch        # terminal table
```
Per-subscriber usage-over-time, throughput, and status (OK · THRESHOLD · CAPPED), read from
`/api/v1/pfcp_sessions` + `/api/v1/urr_map`. See [`scripts/urrmon/README.md`](scripts/urrmon/README.md).

## Verify (URR cap)

```bash
# installed URR + live counters
curl http://<eUPF>:8080/api/v1/pfcp_sessions
curl http://<eUPF>:8080/api/v1/urr_map
```
Drive downlink traffic through a UE: usage climbs → crosses the threshold → **CAPPED**
(traffic dropped in-kernel) at the quota.

## Credits

Based on **eUPF** by Edgecom LLC, https://github.com/TOSSI-Foundation/tossi-eupf (Apache-2.0). The
upstream README is kept as [`README-upstream.md`](README-upstream.md) and the upstream
copyright notices and license are retained.

## References
- Upstream eUPF - https://github.com/TOSSI-Foundation/tossi-eupf
- 3GPP **TS 29.244** (PFCP: PDR/FAR/QER/URR)
- Change log: [`ENHANCEMENTS.md`](ENHANCEMENTS.md) · Upstream README: [`README-upstream.md`](README-upstream.md)
