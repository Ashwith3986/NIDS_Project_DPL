import threading
import time
import json
from datetime import datetime
from collections import defaultdict, deque
from http.server import HTTPServer, BaseHTTPRequestHandler
import scapy.arch.windows as w

# ── Shared dashboard state ────────────────────
dashboard_data = {
    'total_packets'  : 0,
    'normal_packets' : 0,
    'attack_packets' : 0,
    'skipped_packets': 0,
    'blocked_count'  : 0,
    'alerts'         : [],
    'attack_types'   : defaultdict(int),
    'interfaces'     : [],
    'blocked_ips'    : [],
    'packets_timeline': deque(maxlen=30),
    'start_time'     : datetime.now().isoformat(),
}
data_lock = threading.Lock()

def update_dashboard(alert_msg=None, attack_type=None,
                     blocked=False, src_ip=None):
    import detect as _detect
    with data_lock:
        dashboard_data['total_packets']   = \
            _detect.stats['total']
        dashboard_data['normal_packets']  = \
            _detect.stats['normal']
        dashboard_data['attack_packets']  = \
            _detect.stats['attack']
        dashboard_data['skipped_packets'] = \
            _detect.stats['skipped']
        dashboard_data['blocked_count']   = \
            _detect.stats.get('blocked', 0)
        if alert_msg:
            dashboard_data['alerts'].insert(0, {
                'time'   : datetime.now().strftime(
                               '%H:%M:%S'),
                'message': alert_msg,
                'blocked': blocked,
                'src_ip' : src_ip or 'unknown'
            })
            dashboard_data['alerts'] = \
                dashboard_data['alerts'][:50]
        if attack_type:
            dashboard_data['attack_types'][
                attack_type] += 1
        if blocked and src_ip:
            if src_ip not in \
                    dashboard_data['blocked_ips']:
                dashboard_data['blocked_ips'].append(
                    src_ip)

# ── HTML Page ─────────────────────────────────
HTML_PAGE = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NIDS Live Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.0/chart.umd.min.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0a0c14;color:#e2e8f0;min-height:100vh;}
.header{background:#0f1225;border-bottom:1px solid #1e2a45;padding:14px 28px;display:flex;align-items:center;justify-content:space-between;}
.logo{font-size:22px;font-weight:700;color:#60a5fa;}.logo span{color:#f87171;}
.subtitle{font-size:12px;color:#4a5568;margin-top:2px;}
.live-badge{display:flex;align-items:center;gap:6px;background:#0d2a1a;border:1px solid #1a4731;border-radius:20px;padding:5px 12px;}
.dot{width:8px;height:8px;border-radius:50%;background:#34d399;animation:pulse 2s infinite;}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:0.5;transform:scale(0.85)}}
.live-text{font-size:12px;color:#34d399;}
.header-time{font-size:12px;color:#4a5568;}
.stats-row{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;padding:20px 28px 0;}
.stat-card{background:#0f1225;border:1px solid #1e2a45;border-radius:14px;padding:18px 20px;position:relative;overflow:hidden;transition:transform .2s;}
.stat-card:hover{transform:translateY(-2px);}
.stat-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;}
.stat-card.blue::before{background:#3b82f6;}
.stat-card.green::before{background:#10b981;}
.stat-card.red::before{background:#ef4444;}
.stat-card.purple::before{background:#8b5cf6;}
.stat-card.amber::before{background:#f59e0b;}
.stat-num{font-size:32px;font-weight:700;margin-bottom:4px;line-height:1;transition:all .3s;}
.stat-lbl{font-size:12px;color:#6b7280;text-transform:uppercase;letter-spacing:0.5px;}
.c-blue{color:#60a5fa;}.c-green{color:#34d399;}.c-red{color:#f87171;}.c-amber{color:#fbbf24;}.c-purple{color:#a78bfa;}
.main-grid{display:grid;grid-template-columns:1.4fr 1fr;gap:14px;padding:14px 28px 0;}
.panel{background:#0f1225;border:1px solid #1e2a45;border-radius:14px;padding:18px 20px;}
.panel-title{font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:0.8px;margin-bottom:14px;display:flex;align-items:center;gap:8px;}
.panel-title::before{content:'';display:block;width:3px;height:14px;border-radius:2px;}
.pt-red::before{background:#ef4444;}.pt-blue::before{background:#3b82f6;}.pt-green::before{background:#10b981;}.pt-amber::before{background:#f59e0b;}.pt-purple::before{background:#8b5cf6;}
.alert-item{padding:10px 12px;margin-bottom:8px;background:#160d0d;border:1px solid #3b1515;border-radius:8px;font-size:11.5px;color:#fca5a5;word-break:break-all;line-height:1.6;cursor:pointer;transition:border-color .2s;}
.alert-item:hover{border-color:#ef4444;}
.alert-item.blocked{background:#0d1a0d;border-color:#14532d;color:#86efac;}
.alert-meta{display:flex;align-items:center;gap:8px;margin-bottom:4px;}
.alert-time{color:#fbbf24;font-weight:600;font-size:11px;}
.alert-tag{font-size:10px;padding:1px 7px;border-radius:10px;font-weight:500;}
.tag-attack{background:#3b1515;color:#f87171;}.tag-blocked{background:#14532d;color:#34d399;}
.no-data{color:#374151;font-size:13px;text-align:center;padding:24px;border:1px dashed #1e2a45;border-radius:8px;}
.chart-wrap{position:relative;height:200px;}
.bottom-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;padding:14px 28px 28px;}
.iface-wrap{display:flex;flex-wrap:wrap;gap:8px;}
.iface-tag{background:#0d1f3c;color:#60a5fa;border:1px solid #1e3a5f;border-radius:8px;padding:5px 12px;font-size:12px;display:flex;align-items:center;gap:6px;}
.iface-dot{width:6px;height:6px;border-radius:50%;background:#34d399;}
.blocked-ip{display:flex;align-items:center;justify-content:space-between;padding:8px 10px;margin-bottom:6px;background:#0d1a0d;border:1px solid #14532d;border-radius:8px;font-size:12px;}
.blocked-ip .ip{color:#86efac;font-family:monospace;}
.blocked-badge{font-size:10px;background:#14532d;color:#34d399;padding:2px 8px;border-radius:10px;}
.unblock-btn{font-size:10px;background:#3b1515;color:#f87171;border:1px solid #742a2a;border-radius:6px;padding:2px 8px;cursor:pointer;}
.unblock-btn:hover{background:#742a2a;}
.model-row{display:flex;justify-content:space-between;font-size:12px;color:#6b7280;padding:5px 0;border-bottom:0.5px solid #1e2a45;}
.model-row:last-child{border-bottom:none;}
.model-val{color:#a78bfa;}
.rate-display{text-align:center;padding:8px 0;}
.rate-num{font-size:52px;font-weight:700;color:#34d399;line-height:1;}
.rate-pct{font-size:24px;color:#6b7280;}
.rate-lbl{font-size:12px;color:#6b7280;margin-top:6px;}
.rate-bar-wrap{background:#1e2a45;border-radius:10px;height:8px;margin-top:14px;overflow:hidden;}
.rate-bar{height:100%;border-radius:10px;background:#10b981;transition:width .5s;}
.export-btn{background:#0d1f3c;color:#60a5fa;border:1px solid #1e3a5f;border-radius:8px;padding:8px 16px;font-size:12px;cursor:pointer;width:100%;margin-top:10px;}
.export-btn:hover{background:#1e3a5f;}
.footer{text-align:center;padding:14px;font-size:11px;color:#374151;border-top:1px solid #1e2a45;}
</style>
</head>
<body>

<div class="header">
  <div>
    <div class="logo">NIDS <span>LIVE</span></div>
    <div class="subtitle">ANN + CNN Pipeline — Real-time Detection</div>
  </div>
  <div class="live-badge">
    <div class="dot"></div>
    <span class="live-text">Live monitoring</span>
  </div>
  <div class="header-time" id="clock"></div>
</div>

<div class="stats-row">
  <div class="stat-card blue">
    <div class="stat-num c-blue" id="total">0</div>
    <div class="stat-lbl">Total packets</div>
  </div>
  <div class="stat-card green">
    <div class="stat-num c-green" id="normal">0</div>
    <div class="stat-lbl">Normal traffic</div>
  </div>
  <div class="stat-card red">
    <div class="stat-num c-red" id="attack">0</div>
    <div class="stat-lbl">Attacks detected</div>
  </div>
  <div class="stat-card purple">
    <div class="stat-num c-purple" id="blocked">0</div>
    <div class="stat-lbl">IPs blocked</div>
  </div>
  <div class="stat-card amber">
    <div class="stat-num c-amber" id="skipped">0</div>
    <div class="stat-lbl">Skipped (benign)</div>
  </div>
</div>

<div class="main-grid">
  <div>
    <!-- Live chart -->
    <div class="panel" style="margin-bottom:14px;">
      <div class="panel-title pt-blue">Live packet rate</div>
      <div class="chart-wrap">
        <canvas id="packetChart"></canvas>
      </div>
    </div>
    <!-- Alerts -->
    <div class="panel">
      <div class="panel-title pt-red">
        Recent alerts
        <button class="export-btn" style="width:auto;margin:0;padding:4px 12px;" onclick="exportCSV()">Export CSV</button>
      </div>
      <div id="alertsPanel">
        <div class="no-data">No alerts yet — network looks clean</div>
      </div>
    </div>
  </div>
  <div style="display:flex;flex-direction:column;gap:14px;">
    <div class="panel">
      <div class="panel-title pt-green">Detection rate</div>
      <div class="rate-display">
        <div class="rate-num"><span id="rate">0</span><span class="rate-pct">%</span></div>
        <div class="rate-lbl">of flagged traffic confirmed attacks</div>
        <div class="rate-bar-wrap"><div class="rate-bar" id="rateBar" style="width:0%"></div></div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-title pt-red">Attack type breakdown</div>
      <div class="chart-wrap" style="height:180px;">
        <canvas id="attackChart"></canvas>
      </div>
    </div>
  </div>
</div>

<div class="bottom-grid">
  <div class="panel">
    <div class="panel-title pt-blue">Monitored interfaces</div>
    <div class="iface-wrap" id="ifacePanel">
      <div class="no-data">Detecting...</div>
    </div>
  </div>
  <div class="panel">
    <div class="panel-title pt-green">Blocked IPs</div>
    <div id="blockedPanel">
      <div class="no-data">No IPs blocked yet</div>
    </div>
  </div>
  <div class="panel">
    <div class="panel-title pt-purple">Model info</div>
    <div class="model-row"><span>Architecture</span><span class="model-val">CNN + ANN Pipeline</span></div>
    <div class="model-row"><span>Active models</span><span class="model-val">3</span></div>
    <div class="model-row"><span>Ensemble weights</span><span class="model-val">20 / 20 / 60</span></div>
    <div class="model-row"><span>Alert threshold</span><span class="model-val">0.80</span></div>
    <div class="model-row"><span>Block threshold</span><span class="model-val" style="color:#f87171;">0.95</span></div>
    <div class="model-row"><span>Training data</span><span class="model-val">CICIDS2017</span></div>
    <div class="model-row"><span>Total layers</span><span class="model-val">39</span></div>
  </div>
</div>

<div class="footer">
  NIDS — Real-time Network Intrusion Detection |
  ANN + CNN Pipeline | Updates every 2 seconds
</div>

<script>
// ── Clock ─────────────────────────────────
function updateClock(){
  document.getElementById('clock').textContent =
    'Started: __START__ | ' +
    new Date().toLocaleTimeString();
}
setInterval(updateClock, 1000);
updateClock();

// ── Packet rate chart ─────────────────────
const pCtx = document.getElementById('packetChart').getContext('2d');
const pLabels = Array(30).fill('');
const pData   = Array(30).fill(0);
const aData   = Array(30).fill(0);
const packetChart = new Chart(pCtx, {
  type: 'line',
  data: {
    labels: pLabels,
    datasets: [
      { label: 'Normal', data: pData,
        borderColor: '#34d399', backgroundColor: 'rgba(52,211,153,0.1)',
        fill: true, tension: 0.4, pointRadius: 0, borderWidth: 2 },
      { label: 'Attack', data: aData,
        borderColor: '#f87171', backgroundColor: 'rgba(248,113,113,0.1)',
        fill: true, tension: 0.4, pointRadius: 0, borderWidth: 2 }
    ]
  },
  options: {
    responsive: true, maintainAspectRatio: false,
    animation: { duration: 300 },
    plugins: { legend: { labels: { color: '#9ca3af', font: { size: 11 } } } },
    scales: {
      x: { ticks: { color: '#4b5563' }, grid: { color: '#1e2a45' } },
      y: { ticks: { color: '#4b5563' }, grid: { color: '#1e2a45' }, beginAtZero: true }
    }
  }
});

// ── Attack type chart ─────────────────────
const aCtx = document.getElementById('attackChart').getContext('2d');
const attackChart = new Chart(aCtx, {
  type: 'doughnut',
  data: {
    labels: [],
    datasets: [{ data: [],
      backgroundColor: ['#ef4444','#f59e0b','#3b82f6','#8b5cf6','#10b981','#f87171'],
      borderWidth: 0 }]
  },
  options: {
    responsive: true, maintainAspectRatio: false,
    plugins: {
      legend: { position: 'right', labels: { color: '#9ca3af', font: { size: 11 }, boxWidth: 12 } }
    }
  }
});

// ── State ─────────────────────────────────
let prevTotal  = 0;
let prevNormal = 0;
let allAlerts  = [];

// ── Fetch and update ──────────────────────
async function fetchData() {
  try {
    const res  = await fetch('/api');
    const data = await res.json();

    // Stat cards
    animateNum('total',   data.total);
    animateNum('normal',  data.normal);
    animateNum('attack',  data.attack);
    animateNum('blocked', data.blocked);
    animateNum('skipped', data.skipped);

    // Detection rate
    const flagged = data.normal + data.attack;
    const rate    = flagged > 0
      ? Math.round(data.attack / flagged * 100) : 0;
    document.getElementById('rate').textContent = rate;
    document.getElementById('rateBar').style.width = rate + '%';

    // Packet rate chart
    const now  = new Date().toLocaleTimeString(
      [], {hour:'2-digit', minute:'2-digit', second:'2-digit'});
    pLabels.push(now);    pLabels.shift();
    pData.push(data.normal - prevNormal);
    pData.shift();
    aData.push(data.attack);
    aData.shift();
    prevNormal = data.normal;
    packetChart.update();

    // Attack type chart
    if(data.attack_types &&
       Object.keys(data.attack_types).length > 0){
      attackChart.data.labels =
        Object.keys(data.attack_types);
      attackChart.data.datasets[0].data =
        Object.values(data.attack_types);
      attackChart.update();
    }

    // Alerts
    if(data.alerts && data.alerts.length > 0){
      allAlerts = data.alerts;
      renderAlerts(allAlerts);
    }

    // Blocked IPs
    renderBlocked(data.blocked_ips || []);

    // Interfaces
    renderIfaces(data.interfaces || []);

  } catch(e) { console.error('Fetch error:', e); }
}

function animateNum(id, target) {
  const el  = document.getElementById(id);
  const cur = parseInt(el.textContent) || 0;
  if(cur === target) return;
  const diff = target - cur;
  const step = Math.ceil(Math.abs(diff) / 10);
  const val  = cur + (diff > 0 ? step : -step);
  el.textContent = val;
  if(val !== target)
    setTimeout(() => animateNum(id, target), 30);
}

function renderAlerts(alerts) {
  const panel = document.getElementById('alertsPanel');
  if(!alerts || alerts.length === 0){
    panel.innerHTML =
      '<div class="no-data">No alerts yet</div>';
    return;
  }
  panel.innerHTML = alerts.slice(0,10).map(a => `
    <div class="alert-item ${a.blocked?'blocked':''}">
      <div class="alert-meta">
        <span class="alert-time">${a.time}</span>
        <span class="alert-tag ${a.blocked?'tag-blocked':'tag-attack'}">
          ${a.blocked?'BLOCKED':'ATTACK'}
        </span>
        <span style="font-size:11px;color:#6b7280;">
          ${a.src_ip||'unknown'}
        </span>
      </div>
      ${a.message}
    </div>`).join('');
}

function renderBlocked(ips) {
  const panel = document.getElementById('blockedPanel');
  if(!ips || ips.length === 0){
    panel.innerHTML =
      '<div class="no-data">No IPs blocked yet</div>';
    return;
  }
  panel.innerHTML = ips.slice(0,8).map(ip => `
    <div class="blocked-ip">
      <span class="ip">${ip}</span>
      <button class="unblock-btn"
        onclick="unblockIP('${ip}')">
        Unblock
      </button>
    </div>`).join('');
}

function renderIfaces(ifaces) {
  const panel = document.getElementById('ifacePanel');
  if(!ifaces || ifaces.length === 0){
    panel.innerHTML =
      '<div class="no-data">Detecting...</div>';
    return;
  }
  panel.innerHTML = ifaces.map(i => `
    <div class="iface-tag">
      <div class="iface-dot"></div>${i}
    </div>`).join('');
}

async function unblockIP(ip) {
  try {
    await fetch('/unblock?ip=' +
      encodeURIComponent(ip));
    fetchData();
  } catch(e) { console.error(e); }
}

function exportCSV() {
  if(!allAlerts || allAlerts.length === 0){
    alert('No alerts to export yet.');
    return;
  }
  const rows = [
    ['Time','Source IP','Message','Blocked']
  ];
  allAlerts.forEach(a => {
    rows.push([
      a.time,
      a.src_ip || 'unknown',
      '"' + (a.message||'').replace(/"/g,'""') + '"',
      a.blocked ? 'Yes' : 'No'
    ]);
  });
  const csv  = rows.map(r => r.join(',')).join('\\n');
  const blob = new Blob([csv],
    {type:'text/csv;charset=utf-8;'});
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = 'nids_alerts_' +
    new Date().toISOString().slice(0,10) + '.csv';
  a.click();
  URL.revokeObjectURL(url);
}

// ── Poll every 2 seconds ──────────────────
fetchData();
setInterval(fetchData, 2000);
</script>
</body>
</html>'''

def build_html(data):
    start_str = datetime.fromisoformat(
        data['start_time']
    ).strftime('%H:%M:%S')
    return HTML_PAGE.replace('__START__', start_str)

# ── HTTP Server ───────────────────────────────
class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api':
            import detect as _detect
            with data_lock:
                atypes = dict(
                    dashboard_data['attack_types'])
                payload = {
                    'total'      : _detect.stats['total'],
                    'normal'     : _detect.stats['normal'],
                    'attack'     : _detect.stats['attack'],
                    'skipped'    : _detect.stats['skipped'],
                    'blocked'    : _detect.stats.get(
                                       'blocked', 0),
                    'alerts'     : dashboard_data[
                                       'alerts'][:20],
                    'attack_types': atypes,
                    'blocked_ips': dashboard_data[
                                       'blocked_ips'],
                    'interfaces' : dashboard_data[
                                       'interfaces'],
                }
            self.send_response(200)
            self.send_header('Content-type',
                             'application/json')
            self.send_header('Access-Control-Allow-Origin',
                             '*')
            self.end_headers()
            self.wfile.write(
                json.dumps(payload).encode())

        elif self.path.startswith('/unblock'):
            from urllib.parse import urlparse, parse_qs
            params = parse_qs(
                urlparse(self.path).query)
            ip = params.get('ip', [None])[0]
            if ip:
                try:
                    import detect as _detect
                    _detect.unblock_ip(ip)
                    with data_lock:
                        if ip in dashboard_data[
                                'blocked_ips']:
                            dashboard_data[
                                'blocked_ips'].remove(ip)
                except Exception as e:
                    print(f"Unblock error: {e}")
            self.send_response(200)
            self.send_header('Content-type',
                             'text/plain')
            self.end_headers()
            self.wfile.write(b'OK')

        else:
            with data_lock:
                html = build_html(
                    dict(dashboard_data))
            self.send_response(200)
            self.send_header('Content-type',
                             'text/html')
            self.end_headers()
            self.wfile.write(html.encode())

    def log_message(self, format, *args):
        pass

# ── Interface detection ───────────────────────
def get_active_interfaces():
    try:
        from scapy.all import get_if_list
        scapy_ifaces  = set(get_if_list())
        all_ifaces    = w.get_windows_if_list()
        skip_keywords = [
            'loopback', 'pseudo', 'npcap', 'wfp',
            'filter', 'scheduler', 'miniport',
            'virtual', 'bluetooth', 'teredo',
            '6to4', 'isatap', 'kernel', 'debugger',
            'ip-https', 'microsoft ip'
        ]
        active = []
        for iface in all_ifaces:
            name     = iface['name']
            name_low = name.lower()
            if any(k in name_low
                   for k in skip_keywords):
                continue
            if name not in scapy_ifaces:
                continue
            active.append(name)
        return active if active else ['Wi-Fi']
    except Exception:
        return ['Wi-Fi']

# ── Dashboard server ──────────────────────────
def run_dashboard():
    server = HTTPServer(('localhost', 8080),
                        DashboardHandler)
    print("\n" + "="*50)
    print("  NIDS DASHBOARD RUNNING")
    print("  Open your browser and go to:")
    print("  http://localhost:8080")
    print("="*50 + "\n")
    server.serve_forever()

# ── NIDS on all interfaces ────────────────────
def run_nids_all_interfaces():
    from detect import start_detection
    interfaces = get_active_interfaces()
    dashboard_data['interfaces'] = interfaces
    print(f"\n[*] Monitoring "
          f"{len(interfaces)} interfaces:")
    for iface in interfaces:
        print(f"    - {iface}")
    threads = []
    for iface in interfaces:
        t = threading.Thread(
            target=start_detection,
            args=(iface,),
            daemon=True
        )
        t.start()
        threads.append(t)
        print(f"[*] Started: {iface}")
    return threads

# ── Entry point ───────────────────────────────
if __name__ == '__main__':
    dash_thread = threading.Thread(
        target=run_dashboard, daemon=True)
    dash_thread.start()

    nids_threads = run_nids_all_interfaces()

    print("\n[*] Press Ctrl+C to stop everything.\n")

    try:
        while True:
            time.sleep(2)
            import detect as _detect
            with data_lock:
                dashboard_data['total_packets']  = \
                    _detect.stats['total']
                dashboard_data['normal_packets'] = \
                    _detect.stats['normal']
                dashboard_data['attack_packets'] = \
                    _detect.stats['attack']
                dashboard_data['skipped_packets']= \
                    _detect.stats['skipped']
                dashboard_data['blocked_count']  = \
                    _detect.stats.get('blocked', 0)
    except KeyboardInterrupt:
        print("\n[*] Shutting down NIDS "
              "and dashboard...")