<!--
SPDX-FileCopyrightText: 2026 TOSSI Foundation
SPDX-License-Identifier: Apache-2.0
-->

# eUPF-enhanced - enhancement log

This fork adds missing UPF features to **[edgecomllc/eupf](https://github.com/edgecomllc/eupf)**,
bringing it closer to a full TS 29.244 UPF (the gaps versus SD-Core's `omec-project/upf` /
OAI-UPF). **Single-branch model:** all enhancements land directly on `main` (one commit per
feature) - no per-feature branches. Each feature is built, deployed on a **live SD-Core (RKE2)
cluster**, and verified end-to-end before its commit.

- **Forked from:** `edgecomllc/eupf` @ `241af93`
- **Upstream remote:** `upstream` → github.com/edgecomllc/eupf
- **This fork:** `origin` → github.com/TOSSI-Foundation/eUPF
- **Author:** TOSSI Foundation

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

All on branch **`main`**.

| # | Enhancement | Commit | Status | Verified |
|---|---|---|:--:|:--:|
| 1 | PFCP Association Release (TS 29.244 §6.2.8) | `cf12b57` | ✅ done | unit tests + live datapath |
| 2 | URR packet counting + `/api/v1/urr_map` | `a4e4e7a` | ✅ done | live counter test + datapath |
| 3 | URR thresholds → Session Report Request | `7ebcf52` | ✅ done | live threshold detect + unit test (report on wire) |
| 4 | URR volume quota enforcement (block at limit) | `7ebcf52` | ✅ done | live: traffic blocked at quota, resumes on reset |
| 5 | GTP-U path monitoring (RTT/loss/state + `/api/v1/gtp_paths`) | `fe6b461` | ✅ done | live: gNB auto-added, state=up, 37 echoes 0 lost |
| 6 | PFD Management (app-id → flow descriptions + `/api/v1/pfds`) | `fe6b461` | ✅ done | unit test + live endpoint |
| 7 | PFD datapath enforcement (PDR app-id → SDF filter) | `b2a82d7` | ✅ done | unit test + live datapath (0% loss regression) |
| 8 | URR time threshold + Duration Measurement (TIMTH) | `c73d3e7` | ✅ done | unit test (TIMTH report on wire) + live datapath |
| 9 | Enrich Session Deletion final Usage Report (packets + duration) | `77cf389` | ✅ done | unit test (packets 30/10/20 + duration on wire) + live delete |
| F1 | Fix: reserve URR id 0 as "no URR" sentinel (no slot-0 leak / double-count) | `0abc3cb` | ✅ done | unit test + live (slot0 stays 0 under traffic) |
| F2 | Fix: wire URR ids into eBPF PDR map (URR metering was dead for real URRs) | `fb53d0a` | ✅ done | real-XDP datapath test (meter+quota+unblock) + live end-to-end with real SMF URR |
| F3 | Fix: apply URR to SDF-filtered PDRs (URR silently un-metered for real SMF URRs) | `612947c` | ✅ done | real-XDP SDF test + **live end-to-end**: SMF URR metered, 5 MB quota enforced, resumes on reset |
| 10 | Downlink buffering → Downlink Data Report (paging trigger) | `eb77aa8` | ✅ done | real-XDP test (BUFF→drop+event) + live (BUFF→100% loss + DDN sent; restore→resumes) |
| T1 | Tooling: `scripts/urrmon` - live per-UE URR usage dashboard (web) + terminal table | - | ✅ done | live: 4 concurrent UEs metered, OK/THRESHOLD/CAPPED, 1 GB quota tracked |
| 11 | End Marker sending | _planned_ | ⏳ | - |

**With 1-4 + 8 done and F2 wiring them into the datapath, eUPF supports the full URR
lifecycle for real (SMF-installed) URRs: measure (bytes+packets) → threshold report
(volume + time) → quota report + enforcement → final report on deletion (9). 5-7 add
GTP path OAM and PFD Management + app-id datapath enforcement.**

> **F2 is the critical one:** before it, the Go→eBPF PDR conversion dropped the URR id, so a
> real URR was never metered - URR only ever "worked" via the accidental slot-0 path that F1
> closed. F2 is what makes the entire URR feature (2-4, 8, 9) actually function end to end.

---

## 1. PFCP Association Release  ·  `cf12b57`

**What:** eUPF now implements the PFCP Association Release procedure (TS 29.244 §6.2.8). It handles
an `Association Release Request`, tears down the peer's association and all its sessions, and replies
with an `Association Release Response`.

**Why:** Upstream eUPF ignored this message - a peer's association could only be removed by heartbeat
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

## 2. URR packet counting + `/api/v1/urr_map`  ·  `a4e4e7a`

**What:** eUPF's URR measurement now counts **packets** (uplink & downlink) in addition to bytes,
and the full URR map is exposed over a new REST endpoint for inspection.

**Why:** Upstream `struct urr_info` held only byte volume (`ul`/`dl`) - no packet count (the `MNOP`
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
feature flag and emitting packet counts inside PFCP **Usage Report** IEs is a follow-up - so the
compat doc's `MNOP` row is intentionally left `N`.

---

## 3 + 4. URR thresholds → Session Report Request, and volume-quota enforcement

**What:** URRs now carry a **total-volume threshold** and **total-volume quota**. When the
datapath crosses the threshold it flags the URR and a Go poller sends a PFCP **Session Report
Request** (Usage Report, VOLTH trigger). When it crosses the quota it flags QUOTA_REACHED - the
datapath then **drops** further traffic for that URR (XDP_DROP) and a report is sent (VOLQU trigger).
This closes the URR loop: measure → report → enforce.

**Why:** upstream eUPF counted volume but never reported or enforced anything (no Session Report,
no quota). This is the core of online charging / data caps.

**Design note:** detection is in the eBPF fast path (just sets a flag); the report is sent by a
1-second Go poller of those flags - chosen over a BPF ring buffer for reliability (no new ringbuf
infra in the XDP program). Same functional result; ring buffer can be a later optimization.

**Files changed:**

| File | Change |
|---|---|
| `cmd/ebpf/xdp/urr.h` | `struct urr_info` += `vol_threshold`, `vol_quota`, `flags`; `update_urr()` sets `URR_FLAG_VOLTH_REACHED`/`URR_FLAG_QUOTA_REACHED` when total volume crosses; new `urr_quota_exhausted()` helper. |
| `cmd/ebpf/xdp/n3n6_entrypoint.c` | Before forwarding (both downlink sites + uplink), `if urr_quota_exhausted(urr1||urr2) return XDP_DROP` - quota enforcement. |
| `cmd/ebpf/pdr.go` | `UrrInfo` += `VolThreshold/VolQuota/Flags/Pad`; `UrrFlag*` consts. |
| `cmd/ebpf/utils.go` | `UrrMapElement` += limits/flags; `SetUrrLimits()` (set threshold/quota, clear flags, keep counters). |
| `cmd/api/rest/urr_map.go`, `handler.go` | **New** `PUT /api/v1/urr_map/:id` to set threshold/quota (test + ops). |
| `cmd/core/pfcp_session_handlers.go` | `updateUrr()` now parses Volume Threshold + Volume Quota IEs from Create URR. |
| `cmd/core/urr_report.go` | **New** `StartUrrReporter()` (poll flags) + `sendUrrReport()` (find owning session → build & send `SessionReportRequest` with Usage Report: URR ID, UR-SEQN, VOLTH/VOLQU trigger, Volume Measurement incl. packets). |
| `cmd/core/urr_report_test.go` | **New** `TestUrrReportSend` - captures the emitted PFCP report on a loopback socket, asserts it's a valid `SessionReportRequest`. |
| `cmd/main.go` | Start the reporter after the PFCP connection. |
| `docs/eupf_3gpp_compatibility.md` | Session Report procedure + Session Report Request → `Y`. |

**Verification (live cluster + unit test):**
- Quota: `PUT /urr_map/0 {vol_quota:500000}` → drove 3 MB → slot0 `flags=2`, vol=500,864 → **ping 100% blocked**; reset `vol_quota:0` → **ping resumes 0% loss**.
- Threshold: `PUT {vol_threshold:200000}` → drove 1 MB → slot0 `flags=1`, **traffic NOT blocked** (threshold reports only).
- Report path: `go test -run TestUrrReportSend` → **PASS** - a real `SessionReportRequest` (SEID, Usage Report, VOLQU trigger, Volume Measurement) received & parsed on the wire.

*Caveat:* end-to-end receipt at SD-Core's SMF isn't shown here because its `upf-adapter` doesn't
process unsolicited Session Reports (same component that can't parse heartbeats); the report is
proven constructed + transmitted correctly by the unit test.

## 5. GTP-U path monitoring

**What:** eUPF already *sent* periodic GTP Echo and measured RTT but only logged it. Now it tracks
per-gNB **state (up/down), last RTT, echoes sent/lost, consecutive misses**, auto-registers each gNB
(from the downlink FAR's Outer Header Creation address), and exposes it at **`GET /api/v1/gtp_paths`**.
A path is marked DOWN after 3 consecutive missed echoes.

**Files:** `cmd/core/gtp_path_manager.go` (GtpPathStatus + per-peer stats + `Paths()` + default-manager
accessors), `cmd/core/pfcp_session_handlers.go` (auto-add gNB via `AddGtpPeerForMonitoring`),
`cmd/main.go` (`SetDefaultGtpPathManager`), `cmd/api/rest/gtp_paths.go` + `handler.go` (route).

**Verified live:** UE attached → gNB `10.200.0.2:2152` auto-added → `state=up, echo_sent=37,
echo_lost=0`.

## 6. PFD Management

**What:** eUPF now implements the PFCP **PFD Management procedure** (TS 29.244 6.2.5): it accepts a
PFD Management Request, parses **application-id → flow descriptions**, stores them (a request replaces
the set), replies with a PFD Management Response, and exposes them at **`GET /api/v1/pfds`**. Same
level as SD-Core's `omec-project/upf` `pfcpiface/pfd.go`. It also advertises the **PFDM** UP-function
feature. *(Datapath app-id matching in PDRs is a documented follow-up; this is the control-plane store.)*

**Files:** `cmd/core/pfd.go` (handler + `AppPFD` store + `GetAppPFDs`), `cmd/core/pfd_test.go`,
`cmd/core/pfcp_connection.go` (register handler + `appPFDs` field + PFDM feature bit),
`cmd/api/rest/pfd.go` + `handler.go` (route), compat doc (PFD Management + PFDM → Y).

**Verified:** `go test -run TestPFDManagement` → PASS (app-id + flow desc stored, cause Accepted);
live `GET /api/v1/pfds` endpoint returns the stored set.

## 7. PFD datapath enforcement (PDR app-id → SDF filter)

**What:** Feature 6 stored `application-id → flow descriptions` (control plane). This wires that
store into the **datapath**: when a PDR's PDI names an **Application ID** but carries no explicit SDF
Filter, eUPF resolves the app-id through the PFD store, parses the first flow description into an
**SDF filter**, and installs it - so the eBPF matcher enforces the operator-provisioned application
rules exactly like an explicit SDF filter. This is the piece that was flagged as a follow-up in
feature 6, now closed.

**Why:** PFD Management alone is inert until PDRs are actually matched against the provisioned
filters. SD-Core's `omec-project/upf` resolves app-ids to filters at PDR install; without this eUPF
would accept PFDs and ignore them. (DPI-based detection - TLS SNI etc. - remains out of scope for XDP;
this covers the 5-tuple flow-description form, which is what SD-Core provisions.)

**Files changed:**

| File | Change |
|---|---|
| `cmd/core/pfd.go` | **New** `SetPFDResolver()` + package `pfdResolver` hook; `conn.FlowDescsForApp(appID)` (looks up stored flow descriptions); `resolveAppPFDFilter(pdi)` - finds the Application ID IE in a PDI, resolves it to flow descriptions, and returns the first as a parsed `*ebpf.SdfFilter` (via `ParseSdfFilter`). |
| `cmd/core/pdr_creation_context.go` | In `extractPDR`, after the explicit-SDF block: if the PDR has no SDF filter, call `resolveAppPFDFilter(pdi)` and use the resolved filter if one is found. |
| `cmd/main.go` | `core.SetPFDResolver(pfcpConn.FlowDescsForApp)` - wire the connection's PFD store into the resolver. |
| `cmd/core/pfd_test.go` | **New** `TestPFDDatapathEnforcement` - provisions app-id → flow, builds a PDI referencing that app-id, asserts `resolveAppPFDFilter` returns an SDF filter equal to parsing the flow directly; unknown app-id resolves to nil. |

**Verification:**
- `go test ./cmd/core -run TestPFDDatapathEnforcement -v` → **PASS** (app-id → SDF filter; unknown → nil).
- Built + deployed live on RKE2; UE `ping 8.8.8.8` = **0% loss** (regression - resolution path installed, forwarding intact).

## 8. URR time threshold + Duration Measurement (TIMTH)

**What:** URRs now honour a **Time Threshold** (report after N seconds of the URR being installed) and
every Usage Report carries a **Duration Measurement** (elapsed wall-clock since install). When a
URR's time threshold elapses, the Go reporter emits a PFCP **Session Report Request** with the TIMTH
trigger + Duration Measurement, once per threshold. This complements the volume threshold/quota
(features 3+4) so eUPF reports on **both** volume and time triggers.

**Why:** Time-based reporting is the other half of usage reporting (validity time / periodic
time-based charging). Upstream eUPF measured neither time nor duration; volume-only URR is
incomplete for charging models keyed on session time.

**Design note:** time is tracked in Go (wall-clock from `StartTime` set at URR install), not in the
eBPF datapath - the fast path has no timers, and duration is a control-plane concept. The existing
1-second URR poller (feature 3) scans for elapsed time thresholds each tick.

**Files changed:**

| File | Change |
|---|---|
| `cmd/core/session.go` | `SUrrInfo` += `StartTime` (set to `time.Now()` in `NewUrr`), `TimeThresholdSec`, `TimeReported`; new `SetUrrTimeThreshold(id, sec)`. |
| `cmd/core/pfcp_session_handlers.go` | On Create URR (establishment + modification), parse the **Time Threshold** IE (`urr.TimeThreshold()`) and record it via `SetUrrTimeThreshold`. |
| `cmd/core/urr_report.go` | `emitUsageReport()` now always adds a **Duration Measurement** IE (elapsed since `StartTime`); `sendUrrVolumeReport` (renamed from `sendUrrReport`) computes duration; **new** `sendUrrTimeReports()` scans sessions for elapsed time thresholds and fires a TIMTH report once each; `StartUrrReporter` calls it every tick. |
| `cmd/core/urr_report_test.go` | Renamed `sendUrrReport`→`sendUrrVolumeReport`; **new** `TestUrrTimeReport` - URR installed 5s ago with a 1s threshold → asserts a TIMTH `SessionReportRequest` with a Duration Measurement IE, and that a second poll does **not** re-report. |

**Verification:**
- `go test ./cmd/core -run 'TestUrrTimeReport|TestUrrReportSend' -v` → **PASS** - TIMTH report captured on the wire with Duration Measurement present; fires exactly once.
- Built + deployed live on RKE2; UE `ping 8.8.8.8` = **0% loss** (regression).

## 9. Enrich the Session Deletion final Usage Report (packets + duration)  ·  `77cf389`

**What:** On session teardown, eUPF returns a final Usage Report in the Session Deletion Response.
That report previously carried **byte volumes only** (Volume Measurement flags `0x7`, packet fields
hardcoded `0`, no duration). Now that URR tracks ul/dl **packet** counts (feature 2) and per-URR
install time (feature 8), the final report includes them: Volume Measurement flags `0x3F`
(`TOVOL|ULVOL|DLVOL|TONOP|ULNOP|DLNOP`) with the packet counts, plus a **Duration Measurement** -
consistent with the threshold/quota/TIMTH Session Reports.

**Why:** a complete final usage record (bytes + packets + session duration) for charging at session
end, matching what the in-session reports already emit.

**Files changed:**

| File | Change |
|---|---|
| `cmd/core/pfcp_session_handlers.go` | In the deletion handler's URR loop, emit `VolumeMeasurement(0x3F, …, totalPkts, ulPkts, dlPkts)` + `NewDurationMeasurement(time.Since(StartTime))`. |
| `cmd/core/urr_deletion_report_test.go` | **New** `TestSessionDeletionFinalReport` - wire-encodes the Session Deletion Response and asserts the Usage Report carries packet counts (30/10/20) and a Duration Measurement. |

**Verification:**
- `go test ./cmd/core -run TestSessionDeletionFinalReport -v` → **PASS** (vol 3000, packets 30/10/20, duration present).
- Live on RKE2: real UE deregister → eUPF processed the Session Deletion cleanly (no panic), UE re-attached, ping **0% loss**. *(This SMF installs no URR, so the report body is empty live - the packet+duration content is proven by the unit test.)*

## F1. Fix: reserve URR id 0 as the "no URR" sentinel  ·  `0abc3cb`

**What:** A PDR that references no URR leaves `urr1_id`/`urr2_id` at `0`, and the URR id allocator
previously handed out `0` to the *first* real URR - so id `0` meant both "no URR" and "first URR".
Because the datapath calls `update_urr(urr1_id)` **and** `update_urr(urr2_id)` per packet, all
no-URR / single-URR traffic was metered into shared slot `0`, and with quota enforcement (features
3+4) a quota flag on slot `0` would `XDP_DROP` **unrelated** sessions' traffic. This reserves id `0`
as a pure sentinel.

**Why:** correctness - cross-session counter pollution and quota leakage. It only "worked" in the
live test because SD-Core's SMF currently installs no explicit URRs (everything funnelled to slot 0);
the moment a real URR is installed it would collide with the no-URR sentinel.

**Files changed:**

| File | Change |
|---|---|
| `cmd/ebpf/objects.go` | `NewIdTrackerReservingZero()` (URR allocator never yields `0`); `IdTracker.reserveZero` flag makes `Release(0)` a no-op so a stray release can't reintroduce the sentinel; URR tracker now built with it. |
| `cmd/ebpf/xdp/urr.h` | `update_urr()` and `urr_quota_exhausted()` early-return when `urr_id == 0` - the sentinel is never measured nor enforced. |
| `cmd/ebpf/idtracker_test.go` | **New** `TestIdTrackerReservingZero` (id 0 never allocated, `Release(0)` stays reserved) + `TestIdTrackerBaseline` (documents the plain tracker yields 0). |

**Verification:**
- `go test ./cmd/ebpf -run TestIdTracker -v` → **PASS** (both).
- Live on RKE2: with the pre-fix image, 20 no-URR pings accumulated into URR slot 0
  (`1136/784 bytes, 8/8 pkts`); with the fix, **30 pings left slot 0 at `0/0/0/0`** and ping stayed
  **0% loss** (forwarding intact).

## F2. Fix: wire URR ids into the eBPF PDR map  ·  `fb53d0a`

**What:** The Go→eBPF PDR conversion copied `FarId`/`QerId` into the map struct but **silently
dropped `Urr1Id`/`Urr2Id`**, even though the map struct (and the datapath, which reads
`pdr->urr1_id`) has those fields. So for every PDR the datapath saw `urr1_id == urr2_id == 0`.

**Why this is critical:** with the fields always `0`, `update_urr(0)` is a no-op (the F1 sentinel),
so a **real, SMF-installed URR (id ≥ 1) was never metered and its quota never enforced**. URR only
ever *appeared* to work through the accidental `urr_id==0 → slot 0` path - the exact bug F1 closed.
In other words, before F2 the entire URR feature (2-4, 8, 9) was dead for real URRs. This was
uncovered by writing a real-datapath test with a URR id ≥ 1 (metering read back as 0).

**Files changed:**

| File | Change |
|---|---|
| `cmd/ebpf/pdr.go` | Copy `Urr1Id`/`Urr2Id` in **both** conversion paths: `ToIpEntrypointPdrInfo` (no-SDF PDR) and `CombinePdrWithSdf` (SDF PDR - both the default branch and the `SdfRules` branch). |
| `cmd/ebpf/urr_datapath_test.go` | **New** `TestUrrDatapathMeteringAndQuota` - installs a PDR referencing a real URR (id 1) and drives packets through the **compiled XDP program**, asserting via deterministic map state: (1) volume+packet metering, (2) quota enforcement (`XDP_DROP`, counter frozen = real quota drop not a route drop), (3) unblock after reset, (4) the F1 id-0 sentinel still holds. |

**Verification:**
- `go test ./cmd/ebpf -run TestUrrDatapathMeteringAndQuota -v` → **PASS** - real XDP program: 1 DL packet → `urr1 vol=60 pkts=1`; quota=10 → flag set → next packet `XDP_DROP` (counter frozen at 1); reset → metered again; slot-0 quota ignored.
- Two `TestEntrypoint` DL-forward subtests are flaky in the BPF test container (`bpf_fib_lookup` → `NO_NEIGH`); confirmed **pre-existing** (reproduced on the original code with this change stashed), unrelated to F2.
- Deployed live on RKE2: ping **0% loss**, `xdp drop=0`.
- **Now validated live end-to-end** (see F3): with a URR-enabled SD-Core SMF, a real UE's downlink
  is metered into the SMF-installed URR - proving the wiring works with real PFCP signalling, not
  just the unit test.

## F3. Fix: apply URR to SDF-filtered PDRs  ·  `612947c`

**What:** The SMF installs every PDR with a (match-all) **SDF filter**. eUPF stores an SDF PDR's rules
under `pdr.sdf_rules` and, on SDF match, switches `far_id`/`qer_id` to the `sdf_rules` copies - **but
it did not do the same for the URR ids**. The URR id lived in `pdr.sdf_rules.urr1_id` while the
datapath metered from the top-level `pdr->urr1_id` (== 0 for an SDF PDR) → `update_urr(0)` no-op →
**no metering and no quota enforcement**.

**Why F2 didn't catch it:** F2's `TestUrrDatapathMeteringAndQuota` used a PDR **without** an SDF
filter (top-level URR id). The real SMF always attaches an SDF filter, so the URR id goes into
`sdf_rules` - a path the F2 test never exercised. Uncovered only when a real (modified) SMF installed
a URR and live metering read back as 0.

**Files changed:**

| File | Change |
|---|---|
| `cmd/ebpf/xdp/n3n6_entrypoint.c` | In all three handlers (N6 IPv4, N6 IPv6, N3 uplink): add local `urr1_id`/`urr2_id` (init from `pdr->urr…`), **switch them to `pdr->sdf_rules.urr…` on SDF match** (like `far_id`/`qer_id`), and use the locals in `urr_quota_exhausted()` + `update_urr()`. |
| `cmd/ebpf/pdr.go` | `CombinePdrWithSdf`: also keep the PDR-level URR at the **top level** (`pdrToStore.Urr1Id = sdfPdr.Urr1Id`), so it is metered whether or not an SDF sub-rule matches (belt-and-suspenders with the datapath switch). |
| `cmd/ebpf/urr_datapath_test.go` | **New** `TestUrrDatapathSdfPdr` - installs a DL PDR **with** a match-all SDF filter referencing URR 1, sends a DL packet, asserts the URR meters (`dlPkts=1`). Fails on the old code, passes with the fix. |

**Verification:**
- `go test ./cmd/ebpf -run TestUrrDatapathSdfPdr -v` → **PASS** (`dlVol=60 dlPkts=1`); it **fails** on
  the pre-fix binary (`dlPkts=0`). `TestUrrDatapathMeteringAndQuota` (no-SDF) still passes.
- **Live end-to-end** on RKE2 with a URR-enabled SD-Core SMF (see the SMF's `URR-SUPPORT.md`):
  the DL PDR carried `Urr1Id=1`; a real UE download **metered** into URR slot 1
  (`dl_vol` 196 → 5,242,915), crossed the **5 MiB quota** → `flags=3` (VOLTH+VOLQU) → subsequent
  downloads **blocked (0 bytes)**; resetting the quota **resumed** the download (5 MB).

## 10. Downlink buffering → Downlink Data Report (paging trigger)  ·  `eb77aa8`

**What:** When a downlink FAR is marked **BUFF** (the SMF does this while the UE is CM-IDLE), eUPF
now notifies the SMF so it can page the UE, instead of silently dropping. Because the XDP fast path
cannot hold packets, this is **notify-and-drop**: the datapath emits the UE address on a ring buffer
and drops the packet; the Go control plane debounces and sends a PFCP **Session Report Request** with
a **Downlink Data Report** (`ReportType` DLDR + `DownlinkDataReport(PDRID)`). Mirrors SD-Core UPF's
`pfcpiface/notifier.go` → DDN (`handleDigestReport`). Holding packets in a userspace AF_XDP buffer for
lossless first-packet delivery is a documented follow-up (roadmap 12).

**Why:** idle-mode UE support - the largest remaining functional gap vs SD-Core. Upstream eUPF just
dropped BUFF traffic (the datapath only ever forwarded `FORW`), so an idle UE's downlink was lost with
no paging. eUPF now drives the paging trigger.

**Design note:** notify-and-drop is spec-acceptable (0-packet buffering; the peer retransmits after
the UE is paged) and fits XDP without a slow-path packet store. SD-Core buffers in BESS because BESS
is already userspace; eUPF pays an XDP→userspace handoff only for this rare idle-UE case, leaving the
fast path for active traffic untouched.

**Files changed:**

| File | Change |
|---|---|
| `cmd/ebpf/xdp/buffer.h` | **New** `dl_notify_ringbuf` + `notify_dl_buffer_ip4/ip6()` + `dl_notify_event`. |
| `cmd/ebpf/xdp/n3n6_entrypoint.c` | DL handlers (v4+v6): before the FORW check, `if (far->action & FAR_BUFF) { notify_dl_buffer(...); return XDP_DROP; }`. |
| `cmd/core/dl_notifier.go` | **New** `StartDlDataNotifier()` (ring-buffer consumer, per-UE debounce) + `sendDownlinkDataReport()` (find session by UE IP → emit DLDR). |
| `cmd/main.go` | Start the notifier after the PFCP connection. |
| `cmd/ebpf/dl_buffer_datapath_test.go` | **New** `TestDlBufferNotify` - real XDP: BUFF → drop + ring event with UE IP; FORW → no event. |

**Verification:**
- `go test ./cmd/ebpf -run TestDlBufferNotify -v` → **PASS**.
- Live on RKE2 (REST override): flip the connected UE's DL FAR to BUFF → UE `ping 8.8.8.8` = **100%
  loss** and eUPF logs `Downlink Data Report sent: UE=192.168.178.33 pdr=2 seid=… -> <smf>`; restore
  FORW → ping **resumes 0% loss**.
- **Real-PFCP end-to-end** (a purpose-built go-pfcp SMF-in-a-box client): Association Setup →
  Session Establishment with a DL PDR + FAR `ApplyAction=BUFF|NOCP` → eUPF installs it (`far_map`
  action=12); inject a DL packet toward the UE IP → eUPF drops it and the **client receives the PFCP
  Session Report Request with DownlinkDataReport present** (`SEID=0xC0FFEE`). This proves the whole
  path on the wire - real PFCP install of the BUFF FAR + datapath detection + DDN emitted **and
  received** by the SMF stand-in.

*Caveat:* full end-to-end paging isn't reproducible in this lab - UERANSIM can't enter CM-IDLE / be
paged (`nr-cli` has no idle/AN-release command) and the upf-adapter may not relay the report. The eUPF
side (detect buffered DL → emit DDN) is proven; the SMF/paging half is environmental.

## Roadmap (next, in order)
11. **End Marker sending** - send GTP-U End Marker on FAR path-switch (handover cleanliness).
    eUPF already *receives* End Markers; only *sending* is missing.
12. **Downlink buffering: userspace packet store (AF_XDP)** - upgrade feature 10 from notify-and-drop
    to lossless store-and-flush (hold first N packets, replay on FORW). Larger XDP→userspace work.

*(GBR/APR and Ethernet PDU sessions are deliberately deferred - they belong to the radio plane /
BESS userspace scheduler and fight eUPF's XDP fast-path model; see EUPF-FEATURE-SUPPORT analysis.)*
