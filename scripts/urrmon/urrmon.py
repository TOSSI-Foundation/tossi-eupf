#!/usr/bin/env python3
"""
urrmon — live per-subscriber 5G data-usage dashboard for eUPF.

Polls eUPF's REST API (/api/v1/urr_map + /api/v1/pfcp_sessions), keeps a rolling
time-series per subscriber, and shows subscriber detail + status + data-usage-over-time:

    urrmon.py --serve [--port 8088]     # NMS-style web dashboard (http://<host>:8088)
    urrmon.py --watch [--interval 5]    # live terminal table

eUPF API URL: --eupf http://<ip>:8080, or $EUPF_API, or auto-resolved via kubectl.
Optional IMSI labels: --imsi-map <file.json> ({"192.169.117.113":"imsi-...07500"}),
or an imsi-map.json next to this script. Pure Python stdlib — no dependencies.
"""
import argparse, collections, json, os, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FLAG_VOLTH = 0x01  # volume threshold reached
FLAG_VOLQU = 0x02  # volume quota reached (capped)

# dark-mode categorical palette (validated order) — color follows the subscriber
SERIES_COLORS = ["#3987e5", "#d95926", "#199e70", "#c98500",
                 "#d55181", "#008300", "#9085e9", "#e66767"]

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
    expensive /urr_map (whole map). Never call this concurrently — the sampler thread
    is the single caller.
    """
    sessions = get_json(eupf + "/api/v1/pfcp_sessions", timeout=6)
    active = {p.get("PdrInfo", {}).get("Urr1Id", 0)
              for s in sessions for _, p in s.get("PDRs", {}).items()
              if p.get("Ipv4") and p.get("PdrInfo", {}).get("Urr1Id", 0)}
    if not active:
        return []
    urr = {u["id"]: u for u in get_json(eupf + "/api/v1/urr_map", timeout=14)}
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
<title>eUPF — Subscriber Usage</title><style>
:root{color-scheme:dark;
 --plane:#0d0d0d; --surface:#1a1a19; --ink:#fff; --ink2:#c3c2b7; --muted:#898781;
 --grid:#2c2c2a; --base:#383835; --ring:rgba(255,255,255,.10);
 --good:#0ca30c; --warn:#fab219; --crit:#d03b3b;}
*{box-sizing:border-box}
body{background:var(--plane);color:var(--ink);margin:0;padding:20px 24px 40px;
 font:14px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1{font-size:19px;margin:0 0 2px;font-weight:650}
.sub{color:var(--muted);font-size:12px;margin-bottom:18px;display:flex;gap:8px;align-items:center}
.dot{width:8px;height:8px;border-radius:50%;background:var(--good);box-shadow:0 0 0 3px rgba(12,163,12,.18)}
.tiles{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:16px}
.tile{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:14px 18px;min-width:150px}
.tile .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.tile .v{font-size:26px;font-weight:680;margin-top:4px;font-variant-numeric:tabular-nums}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:12px;padding:16px 18px;margin-bottom:16px}
.card h2{font-size:13px;margin:0 0 12px;color:var(--ink2);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.legend{display:flex;gap:16px;flex-wrap:wrap;margin:2px 0 10px}
.lg{display:flex;gap:7px;align-items:center;color:var(--ink2);font-size:12px}
.sw{width:11px;height:11px;border-radius:3px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--grid);white-space:nowrap}
th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.03em}
td.num{font-variant-numeric:tabular-nums}
.pill{padding:2px 9px;border-radius:20px;font-size:11px;font-weight:650;display:inline-flex;gap:6px;align-items:center}
.pill .d{width:7px;height:7px;border-radius:50%}
.p-active{background:rgba(12,163,12,.15);color:#5ee08a} .p-active .d{background:var(--good)}
.p-idle{background:rgba(137,135,129,.16);color:#b9b7ae} .p-idle .d{background:var(--muted)}
.p-th{background:rgba(250,178,25,.15);color:#f5c451} .p-th .d{background:var(--warn)}
.p-cap{background:rgba(208,59,59,.16);color:#ff8080} .p-cap .d{background:var(--crit)}
.meter{width:150px;height:8px;background:var(--grid);border-radius:5px;overflow:hidden}
.meter>span{display:block;height:100%;border-radius:5px}
.who{font-weight:600}.who small{color:var(--muted);font-weight:400;display:block;font-size:11px}
.err{color:#ff8080}
.tipbox{position:fixed;pointer-events:none;background:#000;border:1px solid var(--ring);border-radius:8px;
 padding:8px 10px;font-size:12px;opacity:0;transition:opacity .1s;z-index:9;font-variant-numeric:tabular-nums}
.tipbox .tt{color:var(--muted);margin-bottom:4px}
.tiprow{display:flex;gap:8px;align-items:center;justify-content:space-between}
.tiprow b{font-weight:600}
</style></head><body>
<h1>5G Subscriber Data Usage</h1>
<div class=sub><span class=dot></span><span id=meta>connecting…</span></div>

<div class=tiles>
 <div class=tile><div class=k>Subscribers</div><div class=v id=t-count>—</div></div>
 <div class=tile><div class=k>Active now</div><div class=v id=t-active>—</div></div>
 <div class=tile><div class=k>Total data</div><div class=v id=t-total>—</div></div>
</div>

<div class=card>
 <h2>Data usage over time</h2>
 <div class=legend id=legend></div>
 <svg id=chart width=100% viewBox="0 0 900 300" preserveAspectRatio=xMidYMid meet
  style="display:block;overflow:visible"></svg>
</div>

<div class=card>
 <h2>Subscribers</h2>
 <table><thead><tr>
  <th>Subscriber</th><th>Status</th><th>Trend</th><th class=num>DL</th><th class=num>UL</th>
  <th class=num>Used</th><th>Usage vs quota</th></tr></thead>
 <tbody id=rows></tbody></table>
</div>

<div class=tipbox id=tip></div>
<script>
const NS="http://www.w3.org/2000/svg";
const el=(t,a={})=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);return e;};
const MB=b=>b/1048576, fmtMB=b=>{const m=MB(b);return m>=1024?(m/1024).toFixed(2)+' GB':m.toFixed(1)+' MB';};
const fmtT=s=>new Date(s*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
let LAST=null;

function statusPill(s){
 if(s.status==='CAPPED') return ['p-cap','CAPPED'];
 if(s.status==='THRESHOLD') return ['p-th','THRESHOLD'];
 if(s.active) return ['p-active','Active'];
 return ['p-idle','Idle'];
}
function meterColor(s){
 if(s.status==='CAPPED')return'#d03b3b'; if(s.status==='THRESHOLD'||s.pct>80)return'#fab219'; return'#0ca30c';
}

function sparkline(s){
 const w=120,h=28,h2=s.history; const sv=el('svg',{width:w,height:h,style:'display:block'});
 if(h2.length<2){return sv;}
 const ys=h2.map(p=>MB(p[1]));
 const x0=h2[0][0],x1=h2[h2.length-1][0]||x0+1, ymax=Math.max(...ys,1);
 const X=t=>x1===x0?w:2+(t-x0)/(x1-x0)*(w-4), Y=v=>h-2-v/ymax*(h-4);
 let d="M"+h2.map(p=>X(p[0]).toFixed(1)+","+Y(MB(p[1])).toFixed(1)).join(" L");
 const area=d+` L${X(x1).toFixed(1)},${h-2} L${X(x0).toFixed(1)},${h-2} Z`;
 sv.appendChild(el('path',{d:area,fill:s.color,'fill-opacity':.14}));
 sv.appendChild(el('path',{d,fill:'none',stroke:s.color,'stroke-width':1.5}));
 return sv;
}

function drawChart(subs){
 const svg=document.getElementById('chart'); svg.innerHTML='';
 const W=900,H=300,m={l:52,r:64,t:12,b:26};
 const series=subs.filter(s=>s.history.length>=2);
 if(!series.length){const tx=el('text',{x:W/2,y:H/2,fill:'#898781','text-anchor':'middle'});
  tx.textContent='waiting for traffic…';svg.appendChild(tx);return;}
 let tmin=Infinity,tmax=-Infinity,ymax=0,quota=0;
 series.forEach(s=>{s.history.forEach(p=>{tmin=Math.min(tmin,p[0]);tmax=Math.max(tmax,p[0]);ymax=Math.max(ymax,MB(p[1]));});
                    if(s.quota)quota=MB(s.quota);});
 if(quota) ymax=Math.max(ymax,quota);
 ymax=ymax<=0?1:ymax*1.08; if(tmax<=tmin)tmax=tmin+1;
 const X=t=>m.l+(t-tmin)/(tmax-tmin)*(W-m.l-m.r);
 const Y=v=>H-m.b-(v/ymax)*(H-m.t-m.b);
 const steps=4;
 for(let i=0;i<=steps;i++){const v=ymax*i/steps,y=Y(v);
  svg.appendChild(el('line',{x1:m.l,y1:y,x2:W-m.r,y2:y,stroke:'#2c2c2a','stroke-width':1}));
  const tx=el('text',{x:m.l-8,y:y+4,fill:'#898781','text-anchor':'end','font-size':11});
  tx.textContent=(v>=1024?(v/1024).toFixed(1)+'G':Math.round(v)+'M');svg.appendChild(tx);}
 [tmin,(tmin+tmax)/2,tmax].forEach((t,i)=>{const tx=el('text',{x:X(t),y:H-8,fill:'#898781','font-size':11,
  'text-anchor':i==0?'start':i==2?'end':'middle'});tx.textContent=fmtT(t);svg.appendChild(tx);});
 svg.appendChild(el('line',{x1:m.l,y1:Y(0),x2:W-m.r,y2:Y(0),stroke:'#383835','stroke-width':1}));
 if(quota){const y=Y(quota);
  svg.appendChild(el('line',{x1:m.l,y1:y,x2:W-m.r,y2:y,stroke:'#d03b3b','stroke-width':1,'stroke-dasharray':'4 4','opacity':.7}));
  const cl=el('text',{x:W-m.r+4,y:y+4,fill:'#ff8080','font-size':11});cl.textContent='cap';svg.appendChild(cl);}
 series.forEach(s=>{
  let d="M"+s.history.map(p=>X(p[0]).toFixed(1)+","+Y(MB(p[1])).toFixed(1)).join(" L");
  svg.appendChild(el('path',{d,fill:'none',stroke:s.color,'stroke-width':2,'stroke-linejoin':'round','stroke-linecap':'round'}));
  if(series.length<=4){const last=s.history[s.history.length-1];
   const lb=el('text',{x:X(last[0])+6,y:Y(MB(last[1]))+4,fill:s.color,'font-size':11,'font-weight':600});
   lb.textContent=s.imsi?('…'+String(s.id).slice(-5)):s.ip.split('.').slice(-1)[0];svg.appendChild(lb);}
 });
 const cross=el('line',{y1:m.t,y2:H-m.b,stroke:'#c3c2b7','stroke-width':1,opacity:0});svg.appendChild(cross);
 const dots=series.map(s=>{const c=el('circle',{r:3.5,fill:s.color,stroke:'#1a1a19','stroke-width':1.5,opacity:0});svg.appendChild(c);return c;});
 const hit=el('rect',{x:m.l,y:m.t,width:W-m.l-m.r,height:H-m.t-m.b,fill:'transparent',style:'cursor:crosshair'});svg.appendChild(hit);
 const tip=document.getElementById('tip');
 hit.addEventListener('mousemove',ev=>{
  const r=svg.getBoundingClientRect(),sx=(ev.clientX-r.left)/r.width*W;
  const t=tmin+(sx-m.l)/(W-m.l-m.r)*(tmax-tmin);
  cross.setAttribute('x1',X(t));cross.setAttribute('x2',X(t));cross.setAttribute('opacity',.8);
  let html='<div class=tt>'+fmtT(t)+'</div>';
  series.forEach((s,i)=>{let best=s.history[0];for(const p of s.history)if(Math.abs(p[0]-t)<Math.abs(best[0]-t))best=p;
   dots[i].setAttribute('cx',X(best[0]));dots[i].setAttribute('cy',Y(MB(best[1])));dots[i].setAttribute('opacity',1);
   html+='<div class=tiprow><span style="color:'+s.color+'">■</span> <span>'+(s.imsi?('…'+String(s.id).slice(-6)):s.ip)+'</span> <b>'+fmtMB(best[1])+'</b></div>';});
  tip.innerHTML=html;tip.style.left=(ev.clientX+14)+'px';tip.style.top=(ev.clientY+14)+'px';tip.style.opacity=1;
 });
 hit.addEventListener('mouseleave',()=>{cross.setAttribute('opacity',0);dots.forEach(d=>d.setAttribute('opacity',0));tip.style.opacity=0;});
}

function render(d){
 document.getElementById('meta').innerHTML= d.error && !d.subscribers.length
   ? '<span class=err>eUPF error: '+d.error+'</span>'
   : 'eUPF '+d.eupf+' · updated '+fmtT(d.ts);
 document.getElementById('t-count').textContent=d.summary.count;
 document.getElementById('t-active').textContent=d.summary.active;
 document.getElementById('t-total').textContent=fmtMB(d.summary.total_bytes);
 const lg=document.getElementById('legend');lg.innerHTML='';
 d.subscribers.forEach(s=>{const w=document.createElement('div');w.className='lg';
  w.innerHTML='<span class=sw style="background:'+s.color+'"></span>'+(s.imsi?s.id:s.ip);lg.appendChild(w);});
 drawChart(d.subscribers);
 const tb=document.getElementById('rows');tb.innerHTML='';
 if(!d.subscribers.length){tb.innerHTML='<tr><td colspan=7 style="color:#898781">no subscribers with a URR</td></tr>';return;}
 d.subscribers.forEach(s=>{
  const [cls,lab]=statusPill(s); const tr=document.createElement('tr');
  const who=s.imsi?('<span class=who>'+s.id+'<small>'+s.ip+'</small></span>')
                  :('<span class=who>'+s.ip+'<small>URR '+s.urr_id+'</small></span>');
  const pct=Math.min(s.pct,100);
  tr.innerHTML='<td>'+who+'</td>'
   +'<td><span class="pill '+cls+'"><span class=d></span>'+lab+'</span></td>'
   +'<td class=spark></td>'
   +'<td class=num>'+fmtMB(s.dl)+'</td><td class=num>'+fmtMB(s.ul)+'</td>'
   +'<td class=num>'+s.pct.toFixed(0)+'%</td>'
   +'<td><div class=meter><span style="width:'+pct+'%;background:'+meterColor(s)+'"></span></div>'
     +'<small style="color:#898781">'+fmtMB(s.total)+' / '+(s.quota?fmtMB(s.quota):'—')+'</small></td>';
  tb.appendChild(tr); tr.querySelector('.spark').appendChild(sparkline(s));
 });
}

async function tick(){
 try{const d=await (await fetch('/data')).json();LAST=d;render(d);}
 catch(e){document.getElementById('meta').innerHTML='<span class=err>'+e+'</span>';}
}
tick();setInterval(tick,4000);
window.addEventListener('resize',()=>{if(LAST)drawChart(LAST.subscribers);});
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
