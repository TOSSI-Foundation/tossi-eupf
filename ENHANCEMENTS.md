# eUPF-enhanced — enhancement log

This fork adds missing UPF features to **[edgecomllc/eupf](https://github.com/edgecomllc/eupf)**,
bringing it closer to a full TS 29.244 UPF (the gaps versus SD-Core's `omec-project/upf` /
OAI-UPF). Every enhancement is developed on its own branch, built, deployed on a **live SD-Core
(RKE2) cluster**, and verified end-to-end before commit.

- **Forked from:** `edgecomllc/eupf` @ `241af93`
- **Upstream remote:** `upstream` → github.com/edgecomllc/eupf
- **This fork:** `origin` → github.com/Shiva-Marshall/eUPF-enhanced
- **Author:** Shiva-Marshall

---

## How to read this doc
For each enhancement: **what** it adds, **why**, the **exact files and what changed in each**, how
to **build/deploy/verify**, and the **verification evidence**.

## Build / deploy / verify (common to all)
```bash
# build (self-contained; clang/llvm/libbpf/go all inside the image)
docker build -t eupf:dev-<feature> .
# load into the RKE2 cluster's containerd
docker save eupf:dev-<feature> | sudo /var/lib/rancher/rke2/bin/ctr -n k8s.io images import -
# deploy
kubectl -n aether-5gc set image deploy/eupf eupf=docker.io/library/eupf:dev-<feature>
kubectl -n aether-5gc patch deploy eupf --type=json \
  -p='[{"op":"replace","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"}]'
# after rollout: re-point node route to the new pod IP + restart upf-adapter then smf to re-associate
# unit tests run inside the build toolchain image:
docker run --rm -v $PWD:/app -w /app golang:1.22.7-bullseye sh -c \
  'apt-get update -q && apt-get install -y -q clang llvm gcc-multilib libbpf-dev && \
   go generate ./cmd/... ; go test ./cmd/core/ -run <TestName> -v'
```

---

## Status summary

| # | Enhancement | Branch | Commit | Status | Verified |
|---|---|---|---|:--:|:--:|
| 1 | PFCP Association Release (TS 29.244 §6.2.8) | `feat/association-release` | `cf12b57` | ✅ done | unit tests + live datapath |
| 2 | URR packet counting + `/api/v1/urr_map` | `feat/urr-packet-count` | `a4e4e7a` | ✅ done | live counter test + datapath |
| 3 | URR thresholds + Session Report Request | _planned_ | — | ⏳ | — |
| 4 | End Marker sending | _planned_ | — | ⏳ | — |
| 5 | PFD Management (basic IP/port) | _planned_ | — | ⏳ | — |

---

## 1. PFCP Association Release  ·  `feat/association-release`  ·  `cf12b57`

**What:** eUPF now implements the PFCP Association Release procedure (TS 29.244 §6.2.8). It handles
an `Association Release Request`, tears down the peer's association and all its sessions, and replies
with an `Association Release Response`.

**Why:** Upstream eUPF ignored this message — a peer's association could only be removed by heartbeat
timeout. SD-Core / OAI send Association Release for graceful teardown (it's in the gap list vs
`omec-project/upf`, which has `handleAssociationReleaseRequest`).

**Files changed (exactly what, and where):**

| File | Change |
|---|---|
| `cmd/core/pfcp_handlers.go` | **New** `HandlePfcpAssociationReleaseRequest()`. Validates Node ID (missing→`MandatoryIEMissing`, invalid→`MandatoryIEIncorrect`); unknown peer→`NoEstablishedPFCPAssociation`; on a known peer calls the existing `conn.DeleteAssociation(addr)` (deletes all its sessions + removes the association) and returns `AssociationReleaseResponse{NodeID, Cause=RequestAccepted}`. |
| `cmd/core/pfcp_connection.go` | Registered the handler in `pfcpHandlers`: `message.MsgTypeAssociationReleaseRequest: HandlePfcpAssociationReleaseRequest`. |
| `cmd/core/association_release_test.go` | **New** unit tests `TestAssociationRelease` (setup→release→assert Accepted + Node ID + association removed) and `TestAssociationReleaseUnknownPeer` (→`NoEstablishedPFCPAssociation`). |
| `docs/eupf_3gpp_compatibility.md` | Marked Association Release procedure + Request/Response messages `Y`. |

**Verification:**
- `go test ./cmd/core -run TestAssociationRelease -v` → **PASS** (both tests).
- Built image deployed on live SD-Core (RKE2); UE `ping 8.8.8.8` = **0% loss** (regression).

---

## 2. URR packet counting + `/api/v1/urr_map`  ·  `feat/urr-packet-count`  ·  `a4e4e7a`

**What:** eUPF's URR measurement now counts **packets** (uplink & downlink) in addition to bytes,
and the full URR map is exposed over a new REST endpoint for inspection.

**Why:** Upstream `struct urr_info` held only byte volume (`ul`/`dl`) — no packet count (the `MNOP`
gap vs `omec-project/upf`, whose BESS FlowMeasure counts packets + bytes). Packet metering is needed
for several charging models.

**Files changed (exactly what, and where):**

| File | Change |
|---|---|
| `cmd/ebpf/xdp/urr.h` | Added `ul_pkts`, `dl_pkts` to `struct urr_info`; `update_urr()` now `+= 1` on the packet counter for whichever direction carried the packet (non-zero byte count = one packet). |
| `cmd/ebpf/pdr.go` | Extended Go `UrrInfo` (`UplinkPackets`, `DownlinkPackets`) to mirror the new C struct layout (used for map Put/Update/read). |
| `cmd/ebpf/utils.go` | **New** `UrrMapElement` struct + `ListUrrMapContents()` (dumps every URR slot: ul/dl volume + ul/dl packets). |
| `cmd/api/rest/urr_map.go` | **New** `listUrrMapContent()` REST handler. |
| `cmd/api/rest/handler.go` | Registered route group `GET /api/v1/urr_map`. |

**Verification (live cluster):**
```
GET /api/v1/urr_map  → slot0 ul_pkts=4  dl_pkts=4
send 20 pings (0% loss)
GET /api/v1/urr_map  → slot0 ul_pkts=44 dl_pkts=44     (+40/+40, deterministic)
```
(×2 per packet here because the SMF installs no explicit URR, so `urr1_id==urr2_id==0` and
`update_urr` is called twice/packet; with a distinct URR it's 1×.) Byte volumes scaled too.

**Scope note:** this is the datapath measurement + read path. Advertising the **MNOP** UP-function
feature flag and emitting packet counts inside PFCP **Usage Report** IEs is a follow-up — so the
compat doc's `MNOP` row is intentionally left `N`.

---

## Roadmap (next, in order)
3. **URR thresholds + unsolicited Session Report Request** — biggest correctness win; eBPF ring-buffer
   event on threshold → Go sends `SessionReportRequest`. Enables quotas / online charging.
4. **End Marker sending** — send GTP-U End Marker on FAR path-switch (handover cleanliness).
5. **PFD Management (basic)** — handle PFD Management Request; map app-id → IP/port filter (reuse the
   SDF matcher). DPI-based app detection is out of scope for XDP.

*(Buffering/paging and GBR are deliberately deferred — they require a slow-path buffer / egress
scheduler that works against eUPF's XDP fast-path model; see EUPF-FEATURE-SUPPORT analysis.)*
