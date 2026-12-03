#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Build imsi-map.json ({ ue_ip: imsi }) from the running UERANSIM UEs, so the
# dashboard can label subscribers by IMSI instead of raw IP. Re-run after (re)attach,
# since UE IPs change per session. Needs the UEs running in the 'ran' netns.
set -u
NRCLI=${NRCLI:-/home/ubuntu/UERANSIM/build/nr-cli}
NETNS=${NETNS:-ran}
OUT="$(dirname "$0")/imsi-map.json"
nrcli(){ sudo ip netns exec "$NETNS" "$NRCLI" "$@" 2>/dev/null; }

python3 - "$OUT" <<PY
import subprocess, json, re, sys
def nrcli(*a):
    try: return subprocess.check_output(["sudo","ip","netns","exec","$NETNS","$NRCLI",*a],
                                         stderr=subprocess.DEVNULL, timeout=8).decode()
    except Exception: return ""
imsis=[l.strip() for l in nrcli("--dump").splitlines() if l.strip().startswith("imsi-")]
m={}
for im in imsis:
    ip=re.search(r'address:\s*([0-9.]+)', nrcli(im,"--exec","ps-list"))
    if ip: m[ip.group(1)]=im
open(sys.argv[1],"w").write(json.dumps(m,indent=2))
print("wrote %d subscriber labels -> %s" % (len(m), sys.argv[1]))
for ip,i in sorted(m.items()): print("  %-16s %s" % (ip,i))
PY
