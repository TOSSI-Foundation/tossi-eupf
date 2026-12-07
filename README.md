<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <img src="docs/images/tossi_logo.webp" width="96" alt="TOSSI logo">
</p>

<h1 align="center">TOSSI Core eBPF UPF</h1>

<p align="center">
  The eBPF/XDP User Plane Function of TOSSI Core, with usage metering and data caps in the kernel fast path.
</p>

<p align="center">
  <a href="https://github.com/TOSSI-Foundation/TOSSI-CORE"><b>TOSSI Core</b></a>
  &nbsp;·&nbsp;
  <a href="https://tossi.org/docs/">Documentation</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

## Overview

This UPF (eUPF) runs an XDP program at the network driver. Packets are classified and forwarded before they reach
the Linux network stack. A Go control plane terminates N4 (PFCP) towards the SMF and writes the session rules into
eBPF maps, which the XDP program reads for each packet.

Order of processing for each packet (`cmd/ebpf/xdp/n3n6_entrypoint.c`): parse, PDR lookup (with SDF filters), QER
(gate and rate limit), URR (metering and quota check), FAR and routing.

TOSSI Core can run this UPF or the BESS-based TOSSI Core UPF; the choice is `core.upf.type` in the deployment.
TOSSI Core eBPF UPF is based on eUPF by Edgecom LLC.

| Item | Value |
|---|---|
| Go module | `github.com/TOSSI-Foundation/tossi-eupf` |
| Forked from | `edgecomllc/eupf` at commit `241af93` |
| Default ports | REST API `:8080`, PFCP `:8805`, Prometheus metrics `:9090` |
| Licence | Apache-2.0 |

## What TOSSI adds

Each change is listed with its commit and verification in [ENHANCEMENTS.md](ENHANCEMENTS.md).

| Change | Description |
|---|---|
| PFCP Association Release | Handles the Association Release Request (TS 29.244 clause 6.2.8): removes the peer's association and sessions. |
| URR metering | Bytes and packets are counted per URR in XDP. The counters are shown at `/api/v1/urr_map`. |
| URR thresholds and quota | A volume threshold sends a PFCP Session Report Request. When the volume quota is reached, the data path drops the traffic (`XDP_DROP`). `PUT /api/v1/urr_map/{id}` changes the limits. |
| Time threshold | Time threshold and duration measurement (TIMTH) for URRs. |
| Final usage report | The Session Deletion Response carries volume, packets and duration. |
| URR fixes | URR id 0 is reserved as "no URR"; URR ids are written into the eBPF PDR map; URRs also apply to PDRs with SDF filters. Without these fixes, URRs installed by the SMF were not metered. |
| GTP-U path monitoring | Echo-based RTT, loss and state per GTP-U peer, at `/api/v1/gtp_paths`. |
| PFD management | Application IDs mapped to flow descriptions (`/api/v1/pfds`), and PDRs with an application ID enforced as SDF filters in the data path. |
| Downlink buffering | Buffered downlink traffic raises a Downlink Data Report, which triggers paging. |
| `scripts/urrmon` | A live usage dashboard per subscriber (web page and terminal table), in Python with no extra packages. |
| TOSSI Core deployment | Helm values, Service and the N6 set-up script for TOSSI Core in [`deploy/tossi`](deploy/tossi). |
| TOSSI Core logging | Log lines in the TOSSI Core format (`cmd/logline`) and a status line. |
| Rebranding | Module path, namespace and image names changed to TOSSI names. |

The SMF side of usage reporting is in TOSSI Core SMF (`configuration.urr` in its configuration).

## Interfaces

| Interface | Peer | Protocol and specification |
|---|---|---|
| N4 | SMF | PFCP (TS 29.244) |
| N3 | gNB | GTP-U (TS 29.281) |
| N9 | Other UPF | GTP-U (TS 29.281) |
| N6 | Data network | IP |
| REST API | Operators, `urrmon` | HTTP, `/api/v1/...`, Swagger at `/swagger/` |
| Metrics | Prometheus | HTTP `/metrics` |

## Configuration

Settings can be given as command line options, environment variables (`UPF_...`) or a YAML file (`--config`). All
parameters and their defaults are in [docs/Configuration.md](docs/Configuration.md), and the REST API is in
[docs/api.md](docs/api.md). Frequently used options:

| Option | Use |
|---|---|
| `--iface` | Interfaces where the XDP program is attached (N3 and N6) |
| `--attach` | XDP mode: `generic`, `native` or `offload` |
| `--n3addr`, `--nodeid` | N3 address and PFCP node ID |
| `--paddr`, `--aaddr`, `--maddr` | Addresses of the PFCP server, REST API and metrics |
| `--ftup`, `--teidpool` | Let the UPF allocate F-TEIDs, and the TEID pool size |
| `--ueip`, `--ueippool` | Let the UPF allocate UE addresses, and the address pool |
| `--hbretries`, `--hbinterval`, `--hbtimeout` | PFCP heart-beat settings |

In TOSSI Core, set `core.upf.type: eupf` in the deployment. The UPF does no NAT; `deploy/tossi/n6-setup.sh` routes
the UE pool to the UPF pod and adds NAT on the node. Run it again after each restart of the UPF pod.

## Build from source

The module uses tossi-libs from a sibling folder (`replace ... => ../tossi-libs` in `go.mod`). The image build
compiles the eBPF programs with clang, llvm and libbpf inside the builder, so no local tool chain is needed:

```sh
git clone https://github.com/TOSSI-Foundation/tossi-libs
git clone https://github.com/TOSSI-Foundation/tossi-eupf
cd tossi-eupf

docker build --build-context tossilibs=../tossi-libs -t tossi/eupf:dev .
```

Build arguments `BPF_ENABLE_LOG=1` and `BPF_ENABLE_ROUTE_CACHE=1` turn on eBPF logging and the route cache.

Install on Kubernetes with the Helm chart in `.deploy/helm/eupf`:

```sh
helm install eupf .deploy/helm/eupf -n <namespace> --set image.tag=<tag>
```

Live usage dashboard:

```sh
python3 scripts/urrmon/urrmon.py --serve    # web page on port 8088
python3 scripts/urrmon/urrmon.py --watch    # terminal table
```

## Project layout

```text
cmd/api/rest/      REST API
cmd/config/        configuration (flags, environment, file)
cmd/core/          PFCP handlers, sessions, URR reports, PFD, GTP-U paths, downlink notifier
cmd/ebpf/          eBPF map access and the XDP programs (cmd/ebpf/xdp/)
cmd/logline/       TOSSI Core log format
.deploy/           Helm chart and Grafana dashboards
deploy/tossi/      TOSSI Core values, Service and N6 set-up
docs/              configuration, API and example deployments
scripts/           urrmon dashboard and Scapy PFCP test scripts
pytest/, robot/    test scenarios
```

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). This repository contains code from the
projects listed in References; their copyright notices are kept in the source files and in [NOTICE](NOTICE). The
eBPF programs in `cmd/ebpf/xdp/` declare the kernel licence string "GPL" (needed for GPL-only BPF helpers) while
their source headers say Apache-2.0; this is inherited from upstream and is explained in [NOTICE](NOTICE).

## References

| Project | Use in this repository | Licence |
|---|---|---|
| [eUPF](https://github.com/edgecomllc/eupf) (Edgecom LLC) | Upstream project this UPF is forked from; its README is kept as [README-upstream.md](README-upstream.md) | Apache-2.0 |
| [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) | Logger | Apache-2.0 |
| [tossi-smf](https://github.com/TOSSI-Foundation/tossi-smf) | SMF that installs the URRs over N4 | Apache-2.0 |
| [cilium/ebpf](https://github.com/cilium/ebpf) | Loading eBPF programs and maps | MIT |
| [go-pfcp](https://github.com/wmnsk/go-pfcp) | PFCP messages and IEs | MIT |
| [Gin](https://github.com/gin-gonic/gin) | REST API | MIT |
| [gin-swagger](https://github.com/swaggo/gin-swagger) | Swagger UI of the REST API | MIT |
| [Viper](https://github.com/spf13/viper) and [pflag](https://github.com/spf13/pflag) | Configuration and command line | MIT, BSD-3-Clause |
| [gopacket](https://github.com/google/gopacket) | GTP-U echo packets for path monitoring | BSD-3-Clause |
| [roaring](https://github.com/RoaringBitmap/roaring) | ID allocation bitmaps | Apache-2.0 |
| [ipnetgen](https://github.com/korylprince/ipnetgen) | UE address pool | MIT |
| [Prometheus Go client](https://github.com/prometheus/client_golang) | Metrics | Apache-2.0 |
| [zerolog](https://github.com/rs/zerolog) and [zap](https://go.uber.org/zap) | Logging | MIT |
| 3GPP TS 29.244 | Interface between the Control Plane and the User Plane nodes (PFCP) | Specification |
| 3GPP TS 29.281 | GTP-U | Specification |
