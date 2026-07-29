#!/usr/bin/env python3
"""
urrmon — live per-UE data-usage monitor for eUPF URRs.

Polls eUPF's REST API (/api/v1/urr_map + /api/v1/pfcp_sessions), joins each URR
slot to its UE IP, and shows per-UE data used vs quota — two ways:

    urrmon.py --serve [--port 8088]   # web dashboard  (http://<host>:8088)
    urrmon.py --watch [--interval 2]  # live terminal table

eUPF API URL: --eupf http://<ip>:8080, or $EUPF_API, or auto-resolved via kubectl.
Stdlib only — no dependencies.
"""
import argparse, json, os, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

FLAG_VOLTH = 0x01  # volume threshold reached
FLAG_VOLQU = 0x02  # volume quota reached (capped)


def resolve_eupf():
    if os.environ.get("EUPF_API"):
        return os.environ["EUPF_API"].rstrip("/")
    try:
        env = dict(os.environ)
        env.setdefault("KUBECONFIG", "/home/ubuntu/.kube/config")
        env.setdefault("PATH", env.get("PATH", "") + ":/var/lib/rancher/rke2/bin")
        ip = subprocess.check_output(
            ["kubectl", "-n", "aether-5gc", "get", "pod",
             "-l", "app.kubernetes.io/name=eupf",
             "--field-selector", "status.phase=Running",
             "-o", "jsonpath={.items[0].status.podIP}"],
            stderr=subprocess.DEVNULL, env=env).decode().strip()
        if ip:
            return "http://%s:8080" % ip
    except Exception:
        pass
    return None


def get_json(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)


def collect(eupf):
    """Join urr_map + pfcp_sessions -> one row per UE with a URR.

    NOTE: eUPF's /urr_map returns the WHOLE map (MAX_SESSIONS*2 slots) and is
    expensive (seconds). Never poll it faster than the response time or hammer it
    concurrently — that OOM-kills eUPF. Callers should use cached_collect().
    """
    # cheap first: which URR ids are actually in use, and their UE IPs
    sessions = get_json(eupf + "/api/v1/pfcp_sessions", timeout=5)
    active = {}
    for s in sessions:
        for _, p in s.get("PDRs", {}).items():
            ip = p.get("Ipv4")
            uid = p.get("PdrInfo", {}).get("Urr1Id", 0)
            if ip and uid:
                active[uid] = (ip, s.get("LocalSEID"))
    if not active:
        return []
    urr = {u["id"]: u for u in get_json(eupf + "/api/v1/urr_map", timeout=12)}
    rows = []
    for s in sessions:
        for _, p in s.get("PDRs", {}).items():
            ip = p.get("Ipv4")
            info = p.get("PdrInfo", {})
            uid = info.get("Urr1Id", 0)
            if not ip or not uid:          # downlink PDR that references a URR
                continue
            u = urr.get(uid)
            if not u:
                continue
            dl = u.get("downlink_volume", 0)
            ul = u.get("uplink_volume", 0)
            total = dl + ul
            quota = u.get("vol_quota", 0)
            flags = u.get("flags", 0)
            pct = (total / quota * 100.0) if quota else 0.0
            if flags & FLAG_VOLQU:
                status = "CAPPED"
            elif flags & FLAG_VOLTH:
                status = "THRESHOLD"
            elif quota:
                status = "OK"
            else:
                status = "no-quota"
            rows.append({
                "ue_ip": ip, "urr_id": uid, "seid": s.get("LocalSEID"),
                "dl": dl, "ul": ul, "total": total,
                "quota": quota, "threshold": u.get("vol_threshold", 0),
                "dl_pkts": u.get("downlink_packets", 0), "ul_pkts": u.get("uplink_packets", 0),
                "flags": flags, "pct": round(pct, 1), "status": status,
            })
    rows.sort(key=lambda r: r["ue_ip"])
    return rows


# ---- single-flight cache: eUPF's /urr_map is expensive, so poll it at most
# once per MIN_POLL seconds and never concurrently (else eUPF OOM-kills). ----
MIN_POLL = 5.0
_cache = {"rows": None, "err": None, "ts": 0.0}
_poll_lock = threading.Lock()


def cached_collect(eupf):
    now = time.time()
    if now - _cache["ts"] < MIN_POLL and (_cache["rows"] is not None or _cache["err"]):
        return _cache
    if not _poll_lock.acquire(blocking=False):
        return _cache  # another request is already polling; serve stale
    try:
        try:
            _cache["rows"], _cache["err"] = collect(eupf), None
        except Exception as e:
            _cache["err"] = str(e)
        _cache["ts"] = time.time()
        return _cache
    finally:
        _poll_lock.release()


# ---------------- terminal ----------------
def mb(b):
    return "%.1f" % (b / 1048576.0)


def bar(pct, width=22):
    n = int(min(max(pct, 0), 100) / 100 * width)
    return "#" * n + "-" * (width - n)


def watch(eupf, interval):
    while True:
        try:
            rows, err = collect(eupf), None
        except Exception as e:
            rows, err = None, str(e)
        sys.stdout.write("\033[H\033[J")  # home + clear
        print("eUPF URR usage  %s   eUPF=%s   (refresh %ds, Ctrl-C to quit)\n"
              % (time.strftime("%H:%M:%S"), eupf, interval))
        if rows is None:
            print("  error: %s" % err)
        elif not rows:
            print("  (no UE sessions with a URR installed)")
        else:
            print("  %-15s %4s  %8s %7s %8s %6s  %-22s  %s"
                  % ("UE-IP", "URR", "DL(MB)", "UL(MB)", "Quota", "Used", "Progress", "Status"))
            print("  " + "-" * 92)
            for r in rows:
                print("  %-15s %4d  %8s %7s %8s %5.0f%%  [%s]  %s"
                      % (r["ue_ip"], r["urr_id"], mb(r["dl"]), mb(r["ul"]),
                         (mb(r["quota"]) if r["quota"] else "-"), r["pct"],
                         bar(r["pct"]), r["status"]))
        sys.stdout.flush()
        time.sleep(interval)


# ---------------- web ----------------
PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>eUPF URR usage</title><style>
:root{color-scheme:dark}
body{background:#0f1419;color:#e6e6e6;font:14px system-ui,Segoe UI,Roboto,sans-serif;margin:0;padding:24px}
h1{font-size:18px;margin:0 0 4px} .sub{color:#8b98a5;font-size:12px;margin-bottom:16px}
table{border-collapse:collapse;width:100%;max-width:1000px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #22303c}
th{color:#8b98a5;font-weight:600;font-size:12px;text-transform:uppercase}
td.num{font-variant-numeric:tabular-nums}
.barwrap{background:#22303c;border-radius:4px;height:14px;width:180px;overflow:hidden}
.bar{height:100%;border-radius:4px;transition:width .4s}
.pill{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600}
.ok{background:#12351f;color:#5ee08a}.th{background:#3a2f10;color:#f5c451}.cap{background:#3a1414;color:#ff6b6b}.nq{background:#1c2732;color:#8b98a5}
.err{color:#ff6b6b}
</style></head><body>
<h1>eUPF — per-UE data usage (URR)</h1>
<div class=sub id=meta>connecting…</div>
<table><thead><tr><th>UE-IP</th><th>URR</th><th>DL</th><th>UL</th><th>Quota</th><th>Used</th><th>Progress</th><th>Status</th></tr></thead>
<tbody id=rows></tbody></table>
<script>
const MB=b=>(b/1048576).toFixed(1)+' MB';
function color(s,p){if(s=='CAPPED')return'#ff5252';if(s=='THRESHOLD')return'#f5c451';if(p>80)return'#f5c451';return'#3fb950';}
function pill(s){const c={OK:'ok',THRESHOLD:'th',CAPPED:'cap','no-quota':'nq'}[s]||'nq';return `<span class="pill ${c}">${s}</span>`;}
async function tick(){
 try{
  const d=await (await fetch('/data')).json();
  if(d.error){document.getElementById('meta').innerHTML='<span class=err>eUPF error: '+d.error+'</span>';return;}
  document.getElementById('meta').textContent='eUPF '+d.eupf+' · '+d.rows.length+' UE(s) · '+new Date(d.ts*1000).toLocaleTimeString();
  document.getElementById('rows').innerHTML=d.rows.map(r=>{
   const p=Math.min(r.pct,100);
   return `<tr>
    <td>${r.ue_ip}</td><td class=num>${r.urr_id}</td>
    <td class=num>${MB(r.dl)}</td><td class=num>${MB(r.ul)}</td>
    <td class=num>${r.quota?MB(r.quota):'—'}</td><td class=num>${r.pct}%</td>
    <td><div class=barwrap><div class=bar style="width:${p}%;background:${color(r.status,r.pct)}"></div></div></td>
    <td>${pill(r.status)}</td></tr>`;
  }).join('')|| '<tr><td colspan=8 style="color:#8b98a5">no UE sessions with a URR</td></tr>';
 }catch(e){document.getElementById('meta').innerHTML='<span class=err>'+e+'</span>';}
}
tick();setInterval(tick,4000);
</script></body></html>"""


def make_handler(eupf):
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
                c = cached_collect(eupf)
                if c["err"] and c["rows"] is None:
                    body = json.dumps({"error": c["err"]}).encode()
                else:
                    body = json.dumps({"rows": c["rows"] or [], "ts": c["ts"],
                                       "eupf": eupf, "stale_err": c["err"]}).encode()
                self._send(200, "application/json", body)
            else:
                self._send(200, "text/html; charset=utf-8", PAGE.encode())
    return H


def serve(eupf, port):
    print("urrmon serving on http://0.0.0.0:%d  (eUPF=%s)" % (port, eupf))
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(eupf)).serve_forever()


def main():
    ap = argparse.ArgumentParser(description="Live per-UE eUPF URR usage monitor")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--serve", action="store_true", help="run the web dashboard")
    g.add_argument("--watch", action="store_true", help="live terminal table")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--interval", type=int, default=5)
    ap.add_argument("--eupf", default=None, help="eUPF API base URL (else $EUPF_API or kubectl)")
    a = ap.parse_args()
    eupf = (a.eupf or resolve_eupf())
    if not eupf:
        sys.exit("could not resolve eUPF API URL (pass --eupf http://<ip>:8080 or set $EUPF_API)")
    eupf = eupf.rstrip("/")
    try:
        if a.serve:
            serve(eupf, a.port)
        else:
            watch(eupf, a.interval)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
