#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""
urrmon - live per-subscriber 5G data-usage dashboard for eUPF.

Polls eUPF's REST API (/api/v1/urr_map + /api/v1/pfcp_sessions), keeps a rolling
time-series per subscriber, and shows subscriber detail + status + data-usage-over-time:

    urrmon.py --serve [--port 8088]     # NMS-style web dashboard (http://<host>:8088)
    urrmon.py --watch [--interval 5]    # live terminal table

eUPF API URL: --eupf http://<ip>:8080, or $EUPF_API, or auto-resolved via kubectl.
Optional IMSI labels: --imsi-map <file.json> ({"192.169.117.113":"imsi-...07500"}),
or an imsi-map.json next to this script. Pure Python stdlib - no dependencies.
"""
import argparse, collections, json, os, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG_VOLTH = 0x01  # volume threshold reached
FLAG_VOLQU = 0x02  # volume quota reached (capped)

# light-mode categorical palette (validated order) - color follows the subscriber
SERIES_COLORS = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100",
                 "#e87ba4", "#008300", "#4a3aa7", "#e34948"]

HISTORY_LEN = 300        # samples kept per subscriber (~40 min at 8s)
SAMPLE_INTERVAL = 8.0    # seconds between eUPF polls (single sampler => OOM-safe)
ACTIVE_WINDOW = 20.0     # traffic within this many seconds => "Active"


def resolve_eupf():
    if os.environ.get("EUPF_API"):
        return os.environ["EUPF_API"].rstrip("/")
    try:
        env = dict(os.environ)
        env.setdefault("KUBECONFIG", "/home/ubuntu/.kube/config")
        env.setdefault("PATH", env.get("PATH", "") + ":/var/lib/rancher/rke2/bin")
        ip = subprocess.check_output(
            ["kubectl", "-n", "tossi-core", "get", "pod",
             "-l", "app.kubernetes.io/name=eupf",
             "--field-selector", "status.phase=Running",
             "-o", "jsonpath={.items[0].status.podIP}"],
            stderr=subprocess.DEVNULL, env=env).decode().strip()
        if ip:
            return "http://%s:8080" % ip
    except Exception:
        pass
    return None


def get_json(url, timeout=8):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def load_imsi_map(path):
    if not path:
        cand = os.path.join(os.path.dirname(os.path.abspath(__file__)), "imsi-map.json")
        path = cand if os.path.exists(cand) else None
    if path and os.path.exists(path):
        try:
            with open(path) as f:
                return {k: v for k, v in json.load(f).items()}
        except Exception as e:
            sys.stderr.write("warn: could not read imsi-map %s: %s\n" % (path, e))
    return {}


def collect(eupf):
    """Join urr_map + pfcp_sessions -> one row per subscriber (UE) with a URR.

    Cheap first: /pfcp_sessions tells us which URR ids are in use; only then hit the
    expensive /urr_map (whole map). Never call this concurrently - the sampler thread
    is the single caller.
    """
    sessions = get_json(eupf + "/api/v1/pfcp_sessions", timeout=6)
    if not sessions:            # eUPF returns JSON null when it holds no sessions
        return []
    active = {p.get("PdrInfo", {}).get("Urr1Id", 0)
              for s in sessions for _, p in s.get("PDRs", {}).items()
              if p.get("Ipv4") and p.get("PdrInfo", {}).get("Urr1Id", 0)}
    if not active:
        return []
    urr = {u["id"]: u for u in (get_json(eupf + "/api/v1/urr_map", timeout=14) or [])}
    rows = []
    for s in sessions:
        for _, p in s.get("PDRs", {}).items():
            ip = p.get("Ipv4")
            uid = p.get("PdrInfo", {}).get("Urr1Id", 0)
            if not ip or not uid:
                continue
            u = urr.get(uid)
            if not u:
                continue
            dl = u.get("downlink_volume", 0)
            ul = u.get("uplink_volume", 0)
            total = dl + ul
            quota = u.get("vol_quota", 0)
            flags = u.get("flags", 0)
            status = ("CAPPED" if flags & FLAG_VOLQU else
                      "THRESHOLD" if flags & FLAG_VOLTH else
                      "OK" if quota else "no-quota")
            rows.append({
                "ue_ip": ip, "urr_id": uid, "seid": s.get("LocalSEID"),
                "dl": dl, "ul": ul, "total": total,
                "quota": quota, "threshold": u.get("vol_threshold", 0),
                "flags": flags, "pct": round((total / quota * 100.0) if quota else 0.0, 1),
                "status": status,
            })
    rows.sort(key=lambda r: r["ue_ip"])
    return rows


class Store:
    """Rolling per-subscriber history + latest snapshot, filled by one sampler thread."""

    def __init__(self, eupf, imsi_map):
        self.eupf = eupf
        self.imsi_map = imsi_map
        self.lock = threading.Lock()
        self.hist = collections.defaultdict(lambda: collections.deque(maxlen=HISTORY_LEN))
        self.rows = []
        self.err = None
        self.ts = 0.0
        self.color_ix = {}   # ip -> stable color index (assigned on first sight)

    def _color(self, ip):
        if ip not in self.color_ix:
            self.color_ix[ip] = len(self.color_ix)
        return SERIES_COLORS[self.color_ix[ip] % len(SERIES_COLORS)]

    def run(self):
        while True:
            try:
                rows, err = collect(self.eupf), None
            except Exception as e:
                rows, err = None, str(e)
            now = time.time()
            with self.lock:
                self.ts, self.err = now, err
                if rows is not None:
                    self.rows = rows
                    for r in rows:
                        self.hist[r["ue_ip"]].append((now, r["total"], r["dl"], r["ul"]))
            time.sleep(SAMPLE_INTERVAL)

    def snapshot(self):
        with self.lock:
            now = self.ts
            subs = []
            for r in self.rows:
                ip = r["ue_ip"]
                h = list(self.hist[ip])
                active = False
                if len(h) >= 2:
                    for t, tot, _, _ in reversed(h):
                        if now - t > ACTIVE_WINDOW:
                            break
                        if tot < h[-1][1]:      # total grew within the window
                            active = True
                            break
                subs.append({
                    "id": self.imsi_map.get(ip, ip), "imsi": self.imsi_map.get(ip),
                    "ip": ip, "urr_id": r["urr_id"], "color": self._color(ip),
                    "dl": r["dl"], "ul": r["ul"], "total": r["total"],
                    "quota": r["quota"], "threshold": r["threshold"],
                    "pct": r["pct"], "status": r["status"], "active": active,
                    "history": [[round(t, 1), tot] for t, tot, _, _ in h],
                })
            return {
                "ts": now, "eupf": self.eupf, "error": self.err,
                "subscribers": subs,
                "summary": {
                    "count": len(subs),
                    "active": sum(1 for s in subs if s["active"]),
                    "capped": sum(1 for s in subs if s["status"] == "CAPPED"),
                    "total_dl": sum(s["dl"] for s in subs),
                    "total_ul": sum(s["ul"] for s in subs),
                    "total_bytes": sum(s["total"] for s in subs),
                },
            }


# ---------------- terminal ----------------
def mb(b):
    return "%.1f" % (b / 1048576.0)


def bar(pct, width=22):
    n = int(min(max(pct, 0), 100) / 100 * width)
    return "#" * n + "-" * (width - n)


def watch(eupf, interval, imsi_map):
    while True:
        try:
            rows, err = collect(eupf), None
        except Exception as e:
            rows, err = None, str(e)
        sys.stdout.write("\033[H\033[J")
        print("eUPF subscriber usage  %s   eUPF=%s   (refresh %ds, Ctrl-C)\n"
              % (time.strftime("%H:%M:%S"), eupf, interval))
        if rows is None:
            print("  error: %s" % err)
        elif not rows:
            print("  (no UE sessions with a URR installed)")
        else:
            print("  %-22s %4s  %8s %7s %8s %6s  %-22s  %s"
                  % ("Subscriber", "URR", "DL(MB)", "UL(MB)", "Quota", "Used", "Progress", "Status"))
            print("  " + "-" * 99)
            for r in rows:
                who = imsi_map.get(r["ue_ip"], r["ue_ip"])
                print("  %-22s %4d  %8s %7s %8s %5.0f%%  [%s]  %s"
                      % (who[:22], r["urr_id"], mb(r["dl"]), mb(r["ul"]),
                         (mb(r["quota"]) if r["quota"] else "-"), r["pct"],
                         bar(r["pct"]), r["status"]))
        sys.stdout.flush()
        time.sleep(interval)


# ---------------- web ----------------
PAGE = r"""<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>5G Core NMS - Subscribers</title><style>
:root{color-scheme:light;
 --plane:#f4f5f7; --surface:#ffffff; --surface2:#f7f8fa; --ink:#1a1f29; --ink2:#556; --muted:#98a0ae;
 --grid:#edeef2; --base:#d9dce3; --ring:rgba(30,40,60,.08);
 --shadow:0 1px 2px rgba(30,40,60,.05),0 3px 10px rgba(30,40,60,.05);
 --shadow-lg:0 2px 8px rgba(30,40,60,.06),0 10px 28px rgba(30,40,60,.08);
 --good:#2fae6b; --warn:#c88a12; --crit:#e05656; --accent:#3b6fd4;}
*{box-sizing:border-box}
body{background:var(--plane);color:var(--ink);margin:0;font:13.5px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
.app{display:flex;min-height:100vh}
/* ---- sidebar ---- */
.sidebar{width:224px;flex:none;background:var(--surface);border-right:1px solid var(--ring);padding:18px 14px;position:sticky;top:0;height:100vh;overflow:auto}
.brand{display:flex;gap:10px;align-items:center;font-weight:750;font-size:15px;margin:2px 6px 24px;letter-spacing:-.01em}
.brand .logo{width:32px;height:32px;border-radius:9px;background:linear-gradient(135deg,#3b6fd4,#6a4bd0);color:#fff;display:grid;place-items:center;font-size:15px;box-shadow:0 2px 6px rgba(59,111,212,.35)}
.brand small{display:block;color:var(--muted);font-weight:500;font-size:10.5px;letter-spacing:.02em}
nav a{display:flex;align-items:center;gap:11px;padding:9px 12px;border-radius:9px;color:var(--ink2);text-decoration:none;font-weight:550;font-size:13.5px;cursor:pointer;transition:.12s}
nav a:hover{background:var(--surface2);color:var(--ink)}
nav a.active{background:rgba(59,111,212,.1);color:var(--accent);font-weight:650}
nav a svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:1.8;flex:none}
.navsub{margin:2px 0 6px 8px;border-left:1.5px solid var(--grid);padding-left:6px}
.navsub a{padding:7px 12px;font-size:12.5px;justify-content:space-between;font-weight:500}
.navsub a .cnt{background:var(--surface2);border-radius:20px;padding:1px 8px;font-size:11px;color:var(--ink2);font-variant-numeric:tabular-nums}
.navlabel{color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;font-weight:700;margin:16px 12px 6px}
/* ---- main ---- */
main{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{height:58px;flex:none;display:flex;align-items:center;justify-content:space-between;padding:0 26px;background:var(--surface);border-bottom:1px solid var(--ring);position:sticky;top:0;z-index:6}
.crumb{color:var(--muted);font-size:13px}.crumb b{color:var(--ink);font-weight:650}
.topright{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:12.5px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--good);position:relative}
.dot::after{content:'';position:absolute;inset:-4px;border-radius:50%;background:var(--good);opacity:.2;animation:pulse 2s infinite}
@keyframes pulse{0%{transform:scale(.8);opacity:.4}70%{transform:scale(1.7);opacity:0}100%{opacity:0}}
.content{padding:22px 26px 48px}
h2sec{}
/* ---- stat cards ---- */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:20px}
.stat{border-radius:15px;padding:18px 20px;color:#fff;box-shadow:var(--shadow-lg);position:relative;overflow:hidden;min-height:96px}
.stat .k{font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;font-weight:650;opacity:.9}
.stat .v{font-size:34px;font-weight:760;margin-top:10px;line-height:1;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.stat .glyph{position:absolute;right:14px;top:14px;opacity:.28}.stat .glyph svg{width:34px;height:34px;stroke:#fff;fill:none;stroke-width:1.6}
.stat.blue{background:linear-gradient(135deg,#4a86e8,#3363c9)} .stat.green{background:linear-gradient(135deg,#43bd7c,#2c9d63)}
.stat.amber{background:linear-gradient(135deg,#edc05a,#e0a02b)} .stat.red{background:linear-gradient(135deg,#ec6a6a,#d84848)}
/* ---- cards ---- */
.card{background:var(--surface);border:1px solid var(--ring);border-radius:16px;padding:18px 20px 14px;margin-bottom:18px;box-shadow:var(--shadow)}
.card h3{font-size:12.5px;margin:0 0 14px;color:var(--ink2);font-weight:650;text-transform:uppercase;letter-spacing:.05em;display:flex;justify-content:space-between;align-items:center}
.card h3 .u{color:var(--muted);font-weight:500;text-transform:none;letter-spacing:0;font-size:11.5px}
.charts{display:grid;grid-template-columns:1fr;gap:0}
.seg{display:inline-flex;background:var(--surface2);border-radius:9px;padding:3px}
.seg button{background:none;border:0;color:var(--ink2);font:inherit;font-size:12px;font-weight:550;padding:5px 12px;cursor:pointer;border-radius:6px;transition:.12s}
.seg button:hover{color:var(--ink)} .seg button.on{background:var(--accent);color:#fff;font-weight:650;box-shadow:0 1px 3px rgba(59,111,212,.4)}
.legend{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 8px}
.lg{display:flex;gap:7px;align-items:center;color:var(--ink2);font-size:12px;font-weight:500}.sw{width:18px;height:3px;border-radius:2px}
svg.chart{width:100%;display:block}
/* ---- table ---- */
.tablebar{display:flex;gap:12px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
.search{position:relative;flex:1;max-width:320px}
.search input{width:100%;padding:8px 12px 8px 32px;border:1px solid var(--ring);border-radius:9px;background:var(--surface2);font:inherit;font-size:13px;color:var(--ink);outline:none}
.search input:focus{border-color:var(--accent);background:#fff;box-shadow:0 0 0 3px rgba(59,111,212,.12)}
.search svg{position:absolute;left:10px;top:9px;width:15px;height:15px;stroke:var(--muted);fill:none;stroke-width:1.9}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:11px 14px;border-bottom:1px solid var(--grid);white-space:nowrap}
th{color:var(--muted);font-weight:650;font-size:10.5px;text-transform:uppercase;letter-spacing:.04em}
tbody tr{transition:background .1s}tbody tr:hover td{background:var(--surface2)}tbody tr:last-child td{border-bottom:0}
td.num,th.num{font-variant-numeric:tabular-nums;text-align:right}
.tico{width:26px;height:26px;border-radius:7px;display:grid;place-items:center;background:var(--surface2)}.tico svg{width:15px;height:15px;stroke:var(--accent);fill:none;stroke-width:1.7}
.pill{padding:3px 11px;border-radius:20px;font-size:10.5px;font-weight:700;letter-spacing:.03em;text-transform:uppercase;display:inline-flex;gap:6px;align-items:center}
.pill .d{width:6px;height:6px;border-radius:50%}
.p-active{background:rgba(47,174,107,.13);color:#1f8a52}.p-active .d{background:var(--good)}
.p-idle{background:rgba(152,160,174,.16);color:#6b7280}.p-idle .d{background:var(--muted)}
.p-th{background:rgba(200,138,18,.15);color:#9a6a0c}.p-th .d{background:#e0a02b}
.p-cap{background:rgba(224,86,86,.13);color:#c23c3c}.p-cap .d{background:var(--crit)}
.meter{position:relative;width:150px;height:8px;background:var(--grid);border-radius:6px;overflow:hidden}
.meter>span{display:block;height:100%;border-radius:6px;transition:width .4s}.meter>i{position:absolute;top:-2px;bottom:-2px;width:2px;background:#e0a02b;opacity:.75}
.usewrap small{color:var(--muted);font-size:11px}
.who{font-weight:650}.who small{color:var(--muted);font-weight:400;display:block;font-size:11px;font-variant-numeric:tabular-nums}
.err{color:var(--crit);font-weight:500}
.tipbox{position:fixed;pointer-events:none;background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:9px 11px;font-size:12px;opacity:0;transition:opacity .1s;z-index:9;font-variant-numeric:tabular-nums;min-width:160px;box-shadow:var(--shadow-lg);color:var(--ink)}
.tipbox .tt{color:var(--muted);margin-bottom:6px;font-size:11px;font-weight:600}
.tiprow{display:flex;gap:12px;align-items:center;justify-content:space-between;margin-top:3px}.tiprow b{font-weight:650}
@media(max-width:820px){.sidebar{display:none}.stats{grid-template-columns:repeat(2,1fr)}}
</style></head><body>
<div class=app>
 <aside class=sidebar>
  <div class=brand><span class=logo>5G</span><span>Core NMS<small>eUPF · URR usage</small></span></div>
  <nav>
   <a class=active><svg viewBox="0 0 24 24"><rect x=3 y=3 width=7 height=7 rx=1.5/><rect x=14 y=3 width=7 height=7 rx=1.5/><rect x=3 y=14 width=7 height=7 rx=1.5/><rect x=14 y=14 width=7 height=7 rx=1.5/></svg>Dashboard</a>
   <div class=navlabel>Subscribers</div>
   <a id=nav-sub><svg viewBox="0 0 24 24"><circle cx=12 cy=8 r=4/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/></svg>All subscribers</a>
   <div class=navsub>
    <a data-f=active>Active <span class=cnt id=n-active>0</span></a>
    <a data-f=idle>Idle <span class=cnt id=n-idle>0</span></a>
    <a data-f=capped>Capped <span class=cnt id=n-capped>0</span></a>
   </div>
   <div class=navlabel>Monitor</div>
   <a><svg viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="M7 14l4-4 3 3 5-6"/></svg>Usage</a>
   <a><svg viewBox="0 0 24 24"><rect x=3 y=4 width=18 height=17 rx=2/><path d="M3 9h18M8 2v4M16 2v4"/></svg>Scheduler</a>
  </nav>
 </aside>
 <main>
  <header class=topbar>
   <div class=crumb>Dashboard <span style="opacity:.5">›</span> <b>Subscribers</b></div>
   <div class=topright><span class=dot></span><span id=meta>connecting…</span></div>
  </header>
  <div class=content>
   <div class=stats>
    <div class="stat blue"><div class=k>Total subscribers</div><div class=v id=t-count>-</div>
     <span class=glyph><svg viewBox="0 0 24 24"><circle cx=12 cy=8 r=4/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/></svg></span></div>
    <div class="stat green"><div class=k>Active now</div><div class=v id=t-active>-</div>
     <span class=glyph><svg viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7z"/></svg></span></div>
    <div class="stat amber"><div class=k>Idle</div><div class=v id=t-idle>-</div>
     <span class=glyph><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9/><path d="M12 7v5l3 3"/></svg></span></div>
    <div class="stat red"><div class=k>Capped</div><div class=v id=t-capped>-</div>
     <span class=glyph><svg viewBox="0 0 24 24"><circle cx=12 cy=12 r=9/><path d="M8 12h8"/></svg></span></div>
   </div>

   <div class=card>
    <h3>Data usage over time <span class=u id=rangehint>cumulative per subscriber · last 15m</span></h3>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
     <div class=legend id=legend></div>
     <div class=seg id=range><button data-r=300>5m</button><button data-r=900 class=on>15m</button><button data-r=3600>1h</button><button data-r=0>All</button></div>
    </div>
    <svg id=chart-usage class=chart></svg>
   </div>

   <div class=card>
    <h3>Throughput over time <span class=u>Mbps · downlink + uplink</span></h3>
    <svg id=chart-tput class=chart></svg>
   </div>

   <div class=card>
    <h3>Subscribers <span class=u id=tblcount></span></h3>
    <div class=tablebar>
     <div class=search><svg viewBox="0 0 24 24"><circle cx=11 cy=11 r=7/><path d="M21 21l-4-4"/></svg>
      <input id=search placeholder="Search IMSI or IP…"></div>
     <div class=seg id=statusfilter><button data-s=all class=on>All</button><button data-s=active>Active</button><button data-s=idle>Idle</button><button data-s=capped>Capped</button></div>
    </div>
    <table><thead><tr>
     <th></th><th>Subscriber</th><th>Status</th><th>Trend</th><th class=num>DL</th><th class=num>UL</th>
     <th class=num>Now</th><th class=num>Used</th><th>Usage vs quota</th></tr></thead>
    <tbody id=rows></tbody></table>
   </div>
  </div>
 </main>
</div>
<div class=tipbox id=tip></div>
<script>
const NS="http://www.w3.org/2000/svg";
const el=(t,a={})=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);return e;};
const MB=b=>b/1048576, fmtMB=b=>{const m=MB(b);return m>=1024?(m/1024).toFixed(2)+' GB':m.toFixed(1)+' MB';};
const fmtT=s=>new Date(s*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
const tail=(s,n)=>'…'+String(s).slice(-n);
const C={grid:'#edeef2',base:'#d9dce3',muted:'#98a0ae',surface:'#ffffff',cap:'#e05656',thr:'#c88a12'};
const UEICON='<svg viewBox="0 0 24 24"><rect x=7 y=2 width=10 height=20 rx=2/><path d="M11 18h2"/></svg>';
let LAST=null, RANGE=900, SEARCH='', SFILTER='all';

function niceMax(v){if(v<=0)return 1;const p=Math.pow(10,Math.floor(Math.log10(v)));const n=v/p;const s=n<=1?1:n<=2?2:n<=2.5?2.5:n<=5?5:10;return s*p;}
function statusPill(s){if(s.status==='CAPPED')return['p-cap','Capped'];if(s.status==='THRESHOLD')return['p-th','Threshold'];return s.active?['p-active','Active']:['p-idle','Idle'];}
function statusKey(s){if(s.status==='CAPPED')return'capped';return s.active?'active':'idle';}
function meterColor(s){if(s.status==='CAPPED')return'#e05656';if(s.status==='THRESHOLD'||s.pct>80)return'#e0a02b';return'#2fae6b';}
function inRange(h){return RANGE===0?h:h.filter(p=>p[0]>=(LAST.ts-RANGE));}
function curTput(s){const h=s.history;if(h.length<2)return 0;const a=h[h.length-2],b=h[h.length-1],dt=b[0]-a[0];return dt>0?Math.max(0,(b[1]-a[1])*8/(dt*1e6)):0;}
function usageSeries(subs){return subs.map(s=>({color:s.color,id:s.id,imsi:s.imsi,ip:s.ip,points:inRange(s.history).map(p=>[p[0],MB(p[1])])}));}
function tputSeries(subs){return subs.map(s=>{const h=inRange(s.history),raw=[];
 for(let i=1;i<h.length;i++){const dt=h[i][0]-h[i-1][0];if(dt>0)raw.push([h[i][0],Math.max(0,(h[i][1]-h[i-1][1])*8/(dt*1e6))]);}
 const sm=raw.map((p,i)=>{const a=raw.slice(Math.max(0,i-2),i+1);return[p[0],a.reduce((x,q)=>x+q[1],0)/a.length];});
 return {color:s.color,id:s.id,imsi:s.imsi,ip:s.ip,points:sm};});}

function drawLines(svg, series, opts){
 svg.innerHTML='';
 const W=Math.max(Math.round(svg.getBoundingClientRect().width)||900,340), H=opts.height;
 svg.setAttribute('viewBox','0 0 '+W+' '+H); svg.style.height=H+'px';
 const m={l:58,r:104,t:14,b:26};
 if(!series.some(s=>s.points.length>=2)){const tx=el('text',{x:W/2,y:H/2,fill:C.muted,'text-anchor':'middle','font-size':13});tx.textContent=opts.empty||'waiting for data…';svg.appendChild(tx);return;}
 let tmin=Infinity,tmax=-Infinity,ymax=0;
 series.forEach(s=>s.points.forEach(p=>{tmin=Math.min(tmin,p[0]);tmax=Math.max(tmax,p[0]);ymax=Math.max(ymax,p[1]);}));
 (opts.refLines||[]).forEach(r=>{if(r.v>0)ymax=Math.max(ymax,r.v);});
 ymax=niceMax(ymax*1.08)||1; if(tmax<=tmin)tmax=tmin+1;
 const X=t=>m.l+(t-tmin)/(tmax-tmin)*(W-m.l-m.r), Y=v=>H-m.b-(v/ymax)*(H-m.t-m.b);
 for(let i=0;i<=4;i++){const v=ymax*i/4,y=Y(v);svg.appendChild(el('line',{x1:m.l,y1:y,x2:W-m.r,y2:y,stroke:C.grid,'stroke-width':1}));
  const tx=el('text',{x:m.l-8,y:y+4,fill:C.muted,'text-anchor':'end','font-size':11});tx.textContent=opts.yfmt(v);svg.appendChild(tx);}
 for(let i=0;i<=4;i++){const t=tmin+(tmax-tmin)*i/4;const tx=el('text',{x:X(t),y:H-8,fill:C.muted,'font-size':11,'text-anchor':i==0?'start':i==4?'end':'middle'});tx.textContent=fmtT(t);svg.appendChild(tx);}
 svg.appendChild(el('line',{x1:m.l,y1:Y(0),x2:W-m.r,y2:Y(0),stroke:C.base,'stroke-width':1}));
 (opts.refLines||[]).forEach(r=>{if(r.v<=0)return;const y=Y(r.v);svg.appendChild(el('line',{x1:m.l,y1:y,x2:W-m.r,y2:y,stroke:r.color,'stroke-width':1,'stroke-dasharray':'5 4',opacity:.65}));
  const tx=el('text',{x:m.l+5,y:y-4,fill:r.color,'font-size':10.5,'font-weight':600});tx.textContent=r.label;svg.appendChild(tx);});
 const drawn=series.filter(s=>s.points.length>=2), pid=svg.id, defs=el('defs');svg.appendChild(defs);
 drawn.forEach((s,i)=>{const g=el('linearGradient',{id:pid+'-g'+i,x1:0,y1:0,x2:0,y2:1});
  g.appendChild(el('stop',{offset:'0%','stop-color':s.color,'stop-opacity':.16}));g.appendChild(el('stop',{offset:'100%','stop-color':s.color,'stop-opacity':0}));defs.appendChild(g);});
 drawn.forEach((s,i)=>{const ln=s.points.map(p=>X(p[0]).toFixed(1)+','+Y(p[1]).toFixed(1)).join(' L');
  svg.appendChild(el('path',{d:'M'+ln+' L'+X(s.points[s.points.length-1][0]).toFixed(1)+','+Y(0).toFixed(1)+' L'+X(s.points[0][0]).toFixed(1)+','+Y(0).toFixed(1)+' Z',fill:'url(#'+pid+'-g'+i+')'}));});
 drawn.forEach(s=>{svg.appendChild(el('path',{d:'M'+s.points.map(p=>X(p[0]).toFixed(1)+','+Y(p[1]).toFixed(1)).join(' L'),fill:'none',stroke:s.color,'stroke-width':2.2,'stroke-linejoin':'round','stroke-linecap':'round'}));});
 const ends=drawn.map(s=>({s,x:X(s.points[s.points.length-1][0]),y:Y(s.points[s.points.length-1][1])}));ends.sort((a,b)=>a.y-b.y);
 for(let i=1;i<ends.length;i++)if(ends[i].y<ends[i-1].y+13)ends[i].y=ends[i-1].y+13;
 ends.forEach(e=>{const lb=el('text',{x:Math.min(e.x+8,W-6),y:e.y+4,fill:e.s.color,'font-size':11,'font-weight':650});lb.textContent=e.s.imsi?tail(e.s.id,4):e.s.ip.split('.').slice(-1)[0];svg.appendChild(lb);});
 const cross=el('line',{y1:m.t,y2:H-m.b,stroke:C.base,'stroke-width':1,opacity:0});svg.appendChild(cross);
 const dots=drawn.map(s=>{const c=el('circle',{r:4,fill:s.color,stroke:C.surface,'stroke-width':2,opacity:0});svg.appendChild(c);return c;});
 const hit=el('rect',{x:m.l,y:m.t,width:W-m.l-m.r,height:H-m.t-m.b,fill:'transparent',style:'cursor:crosshair'});svg.appendChild(hit);
 const tip=document.getElementById('tip');
 hit.addEventListener('mousemove',ev=>{const r=svg.getBoundingClientRect();let t=tmin+((ev.clientX-r.left)/r.width*W-m.l)/(W-m.l-m.r)*(tmax-tmin);
  t=Math.max(tmin,Math.min(tmax,t));cross.setAttribute('x1',X(t));cross.setAttribute('x2',X(t));cross.setAttribute('opacity',.7);
  let html='<div class=tt>'+fmtT(t)+'</div>';
  drawn.forEach((s,i)=>{let b=s.points[0];for(const p of s.points)if(Math.abs(p[0]-t)<Math.abs(b[0]-t))b=p;
   dots[i].setAttribute('cx',X(b[0]));dots[i].setAttribute('cy',Y(b[1]));dots[i].setAttribute('opacity',1);
   html+='<div class=tiprow><span><span style="color:'+s.color+'">■</span> '+(s.imsi?tail(s.id,6):s.ip)+'</span><b>'+opts.tipfmt(b[1])+'</b></div>';});
  tip.innerHTML=html;tip.style.left=Math.min(ev.clientX+14,innerWidth-190)+'px';tip.style.top=(ev.clientY+14)+'px';tip.style.opacity=1;});
 hit.addEventListener('mouseleave',()=>{cross.setAttribute('opacity',0);dots.forEach(d=>d.setAttribute('opacity',0));tip.style.opacity=0;});
}
function drawCharts(subs){
 const quota=Math.max(0,...subs.map(s=>MB(s.quota))), thr=Math.max(0,...subs.map(s=>MB(s.threshold)));
 const refs=[]; if(thr>0)refs.push({v:thr,color:C.thr,label:'threshold'}); if(quota>0)refs.push({v:quota,color:C.cap,label:'cap'});
 drawLines(document.getElementById('chart-usage'),usageSeries(subs),{height:300,refLines:refs,yfmt:v=>v>=1024?(v/1024).toFixed(1)+'G':Math.round(v)+'M',tipfmt:v=>v>=1024?(v/1024).toFixed(2)+' GB':v.toFixed(1)+' MB'});
 drawLines(document.getElementById('chart-tput'),tputSeries(subs),{height:180,empty:'no throughput in range',yfmt:v=>v.toFixed(0),tipfmt:v=>v.toFixed(1)+' Mbps'});
}
function sparkline(s){const w=104,h=26,h2=inRange(s.history),sv=el('svg',{width:w,height:h,style:'display:block'});
 if(h2.length<2)return sv;const ys=h2.map(p=>MB(p[1])),x0=h2[0][0],x1=h2[h2.length-1][0]||x0+1,ymax=Math.max(...ys,1);
 const X=t=>x1===x0?w:2+(t-x0)/(x1-x0)*(w-4),Y=v=>h-2-v/ymax*(h-4);
 const d='M'+h2.map(p=>X(p[0]).toFixed(1)+','+Y(MB(p[1])).toFixed(1)).join(' L');
 sv.appendChild(el('path',{d:d+` L${X(x1).toFixed(1)},${h-2} L${X(x0).toFixed(1)},${h-2} Z`,fill:s.color,'fill-opacity':.13}));
 sv.appendChild(el('path',{d,fill:'none',stroke:s.color,'stroke-width':1.6}));return sv;}

function render(d){
 document.getElementById('meta').innerHTML= d.error && !d.subscribers.length ? '<span class=err>eUPF error: '+d.error+'</span>' : 'Live · '+d.subscribers.length+' subscriber(s) · '+fmtT(d.ts);
 const subs=d.subscribers;
 const capped=subs.filter(s=>s.status==='CAPPED').length, active=subs.filter(s=>s.active&&s.status!=='CAPPED').length, idle=subs.length-capped-active;
 document.getElementById('t-count').textContent=subs.length;
 document.getElementById('t-active').textContent=active;
 document.getElementById('t-idle').textContent=idle;
 document.getElementById('t-capped').textContent=capped;
 document.getElementById('n-active').textContent=active;
 document.getElementById('n-idle').textContent=idle;
 document.getElementById('n-capped').textContent=capped;
 const lg=document.getElementById('legend');lg.innerHTML='';
 subs.forEach(s=>{const w=document.createElement('div');w.className='lg';w.innerHTML='<span class=sw style="background:'+s.color+'"></span>'+(s.imsi?s.id:s.ip);lg.appendChild(w);});
 drawCharts(subs);
 // table (search + status filter applied)
 let rows=subs.filter(s=>SFILTER==='all'||statusKey(s)===SFILTER);
 if(SEARCH)rows=rows.filter(s=>(s.id+' '+s.ip).toLowerCase().includes(SEARCH));
 document.getElementById('tblcount').textContent=rows.length+' of '+subs.length;
 const tb=document.getElementById('rows');tb.innerHTML='';
 if(!rows.length){tb.innerHTML='<tr><td colspan=9 style="color:#98a0ae;padding:18px 14px">'+(subs.length?'no subscribers match the filter':'no subscribers with a URR installed')+'</td></tr>';return;}
 rows.forEach(s=>{const [cls,lab]=statusPill(s),tr=document.createElement('tr');
  const who=s.imsi?('<span class=who>'+s.id+'<small>'+s.ip+' · URR '+s.urr_id+'</small></span>'):('<span class=who>'+s.ip+'<small>URR '+s.urr_id+'</small></span>');
  const pct=Math.min(s.pct,100),thrpct=s.quota?Math.min(s.threshold/s.quota*100,100):0,now=curTput(s);
  tr.innerHTML='<td><span class=tico>'+UEICON+'</span></td><td>'+who+'</td>'
   +'<td><span class="pill '+cls+'"><span class=d></span>'+lab+'</span></td><td class=spark></td>'
   +'<td class=num>'+fmtMB(s.dl)+'</td><td class=num>'+fmtMB(s.ul)+'</td>'
   +'<td class=num>'+(now>=0.1?now.toFixed(1)+' Mbps':'-')+'</td><td class=num>'+s.pct.toFixed(0)+'%</td>'
   +'<td class=usewrap><div class=meter><span style="width:'+pct+'%;background:'+meterColor(s)+'"></span>'+(thrpct?'<i style="left:'+thrpct+'%"></i>':'')+'</div>'
     +'<small>'+fmtMB(s.total)+' / '+(s.quota?fmtMB(s.quota):'-')+'</small></td>';
  tb.appendChild(tr);tr.querySelector('.spark').appendChild(sparkline(s));});
}
document.getElementById('range').addEventListener('click',ev=>{const b=ev.target.closest('button');if(!b)return;
 RANGE=+b.dataset.r;[...ev.currentTarget.children].forEach(x=>x.classList.toggle('on',x===b));
 document.getElementById('rangehint').textContent='cumulative per subscriber · '+(RANGE?('last '+(RANGE>=3600?'1h':RANGE/60+'m')):'all');
 if(LAST)render(LAST);});
document.getElementById('statusfilter').addEventListener('click',ev=>{const b=ev.target.closest('button');if(!b)return;
 SFILTER=b.dataset.s;[...ev.currentTarget.children].forEach(x=>x.classList.toggle('on',x===b));if(LAST)render(LAST);});
document.getElementById('search').addEventListener('input',ev=>{SEARCH=ev.target.value.trim().toLowerCase();if(LAST)render(LAST);});
document.querySelectorAll('.navsub a').forEach(a=>a.addEventListener('click',()=>{
 SFILTER=a.dataset.f;document.querySelectorAll('#statusfilter button').forEach(x=>x.classList.toggle('on',x.dataset.s===SFILTER));if(LAST)render(LAST);}));
async function tick(){try{const d=await (await fetch('/data')).json();LAST=d;render(d);}catch(e){document.getElementById('meta').innerHTML='<span class=err>'+e+'</span>';}}
tick();setInterval(tick,4000);
let rz;window.addEventListener('resize',()=>{clearTimeout(rz);rz=setTimeout(()=>{if(LAST)drawCharts(LAST.subscribers);},150);});
</script></body></html>"""


def make_handler(store):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/data"):
                self._send(200, "application/json", json.dumps(store.snapshot()).encode())
            else:
                self._send(200, "text/html; charset=utf-8", PAGE.encode())
    return H


def serve(eupf, port, imsi_map):
    store = Store(eupf, imsi_map)
    threading.Thread(target=store.run, daemon=True).start()
    print("urrmon dashboard on http://0.0.0.0:%d  (eUPF=%s, %d IMSI labels)"
          % (port, eupf, len(imsi_map)))
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(store)).serve_forever()


def main():
    ap = argparse.ArgumentParser(description="Live per-subscriber eUPF data-usage dashboard")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--serve", action="store_true", help="run the web dashboard")
    g.add_argument("--watch", action="store_true", help="live terminal table")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--interval", type=int, default=5, help="--watch refresh seconds")
    ap.add_argument("--eupf", default=None, help="eUPF API base URL (else $EUPF_API or kubectl)")
    ap.add_argument("--imsi-map", default=None, help="JSON file {ue_ip: imsi} for subscriber labels")
    a = ap.parse_args()
    eupf = (a.eupf or resolve_eupf())
    if not eupf:
        sys.exit("could not resolve eUPF API URL (pass --eupf http://<ip>:8080 or set $EUPF_API)")
    eupf = eupf.rstrip("/")
    imsi_map = load_imsi_map(a.imsi_map)
    try:
        if a.serve:
            serve(eupf, a.port, imsi_map)
        else:
            watch(eupf, a.interval, imsi_map)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
