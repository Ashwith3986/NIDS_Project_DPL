import ipaddress
import os
import random
import threading
import time
from collections import defaultdict
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf

import shared

# ── Working directory fix ─────────────────────
_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(_DIR)
print(f"[*] Working directory: {_DIR}")

# ── Load bagging ensemble models ──────────────
print("[*] Loading Deep Defender models...")

N_ANN_BAGS = int(joblib.load('n_ann_bags.pkl')) \
    if os.path.exists('n_ann_bags.pkl') else 3
N_CNN_BAGS = int(joblib.load('n_cnn_bags.pkl')) \
    if os.path.exists('n_cnn_bags.pkl') else 2

ann_bags = []
for i in range(N_ANN_BAGS):
    path = f'ann_bag_{i}.h5'
    if os.path.exists(path):
        ann_bags.append(tf.keras.models.load_model(path))
        print(f"[*] Loaded: {path}")

cnn_bags = []
for i in range(N_CNN_BAGS):
    path = f'cnn_bag_{i}.h5'
    if os.path.exists(path):
        cnn_bags.append(tf.keras.models.load_model(path))
        print(f"[*] Loaded: {path}")

pipeline = tf.keras.models.load_model('pipeline_model.h5')
scaler = joblib.load('scaler.pkl')
INPUT_DIM = int(joblib.load('input_dim.pkl'))
FEATURE_NAMES = joblib.load('feature_names.pkl') \
    if os.path.exists('feature_names.pkl') else None

print(f"[*] Ensemble: "
      f"{len(ann_bags)} ANN + "
      f"{len(cnn_bags)} CNN + "
      f"1 Pipeline = "
      f"{len(ann_bags) + len(cnn_bags) + 1} models")
print(f"[*] Input dim: {INPUT_DIM}")

# ── Config ────────────────────────────────────
LOG_FILE = 'alerts.log'
BLOCKED_LOG = 'blocked_ips.log'
THRESHOLD = 0.50
BLOCK_THRESHOLD = 0.75
WHITELIST_IPS = set()
WHITELIST_PORTS = set()
OWN_IPS = {'127.0.0.1', '192.168.10.50'}
RATE_LIMIT_SEC = 1.5
ENABLE_BLOCKING = True
SIMULATE_FIREWALL = True  # Dataset replay mode: log/track blocks without modifying OS firewall
REPLAY_DELAY_SEC = 0.14   # ~7 flows/sec for smooth live dashboard & UI streaming

# ── Stop signal & shared state ────────────────
_stop_event = threading.Event()
STOP_SNIFF = False

last_alert = defaultdict(lambda: datetime.min)
blocked_ips = set()
stats = shared.stats
_state_lock = threading.Lock()
_tf_lock = threading.Lock()

# ── Realistic IP pools for dataset replay ─────
_INTERNAL_CLIENTS = [f"192.168.10.{i}" for i in range(10, 45)]
_BENIGN_SERVERS = [
    "172.217.112.4", "13.107.137.11", "104.16.132.229",
    "151.101.1.69", "172.64.148.235", "52.96.166.226",
]
_PROTECTED_SERVER = "192.168.10.50"

_ATTACK_IP_POOLS = {
    'DDoS attacks-LOIC-HTTP': [f"185.220.101.{i}" for i in range(1, 200)],
    'DoS attacks-GoldenEye': [f"45.155.205.{i}" for i in range(1, 80)],
    'DoS attacks-Slowloris': [f"91.240.118.{i}" for i in range(1, 50)],
    'Brute Force -Web': [f"198.51.100.{i}" for i in range(10, 35)],
    'Brute Force -XSS': [f"203.0.113.{i}" for i in range(10, 30)],
}
_DEFAULT_ATTACK_IPS = [f"185.220.102.{i}" for i in range(1, 100)]

_PROTO_MAP = {
    6: 'TCP',
    17: 'UDP',
    1: 'ICMP',
}

_cached_dataset_rows = None
_dataset_lock = threading.Lock()


# ── Dataset Loader ────────────────────────────
def _find_dataset_path(preferred=None):
    if preferred:
        clean = preferred.replace("Dataset: ", "").strip()
        if os.path.exists(clean):
            return clean
    for candidate in shared.DATASET_CANDIDATES:
        if os.path.exists(candidate):
            return candidate
    return None


def load_dataset_rows(dataset_path=None):
    """Load a balanced, shuffled replay stream from local CICIDS2018 CSV files."""
    global _cached_dataset_rows
    with _dataset_lock:
        if _cached_dataset_rows is not None and dataset_path is None:
            return _cached_dataset_rows

        path = _find_dataset_path(dataset_path)
        if not path:
            raise FileNotFoundError(
                "No CICIDS2018 dataset CSV found in the project directory."
            )

        print(f"[*] Loading replay dataset: {path}")
        fn = list(FEATURE_NAMES) if FEATURE_NAMES is not None else []
        header_cols = pd.read_csv(path, nrows=0, low_memory=False).columns.tolist()

        label_col = 'Label' if 'Label' in header_cols else None
        if label_col is None:
            for c in header_cols:
                if c.strip().lower() in ('label', 'class', 'attack', 'category'):
                    label_col = c
                    break

        use_cols = [c for c in fn if c in header_cols]
        for extra in ('Dst Port', label_col):
            if extra and extra in header_cols and extra not in use_cols:
                use_cols.append(extra)

        parts = []
        max_rows_cap = 25000
        total_collected = 0
        for chunk in pd.read_csv(path, usecols=use_cols, chunksize=100000, low_memory=False):
            chunk.replace([np.inf, -np.inf], np.nan, inplace=True)
            chunk.dropna(inplace=True)
            if chunk.empty:
                continue

            if label_col:
                ben_mask = chunk[label_col].astype(str).str.strip() == 'Benign'
                ben = chunk[ben_mask]
                atk = chunk[~ben_mask]
                if len(ben) > 1800:
                    ben = ben.sample(n=1800, random_state=42)
                if len(atk) > 1200:
                    atk = atk.sample(n=1200, random_state=42)
                sampled = pd.concat([ben, atk])
            else:
                sampled = chunk.sample(n=min(3000, len(chunk)), random_state=42)

            parts.append(sampled)
            total_collected += len(sampled)
            if total_collected >= max_rows_cap:
                break

        if not parts:
            raise ValueError(f"Dataset {path} produced no valid rows after cleaning.")

        df = pd.concat(parts, ignore_index=True)

        # Extract metadata before building feature matrix
        labels = (
            df[label_col].astype(str).str.strip().tolist()
            if label_col else ['Unknown'] * len(df)
        )
        dst_ports = (
            pd.to_numeric(df['Dst Port'], errors='coerce').fillna(80).astype(int).tolist()
            if 'Dst Port' in df.columns else [80] * len(df)
        )
        protocols = (
            pd.to_numeric(df['Protocol'], errors='coerce').fillna(6).astype(int).tolist()
            if 'Protocol' in df.columns else [6] * len(df)
        )
        fwd_bytes = (
            pd.to_numeric(df['TotLen Fwd Pkts'], errors='coerce').fillna(0).astype(int).tolist()
            if 'TotLen Fwd Pkts' in df.columns else [64] * len(df)
        )
        bwd_bytes = (
            pd.to_numeric(df['TotLen Bwd Pkts'], errors='coerce').fillna(0).astype(int).tolist()
            if 'TotLen Bwd Pkts' in df.columns else [0] * len(df)
        )

        # Build aligned 77-feature numpy array matching scaler / model input
        if fn:
            feat_df = df.reindex(columns=fn, fill_value=0)
        else:
            drop_cols = [c for c in ('Dst Port', 'Timestamp', label_col) if c and c in df.columns]
            feat_df = df.drop(columns=drop_cols)
        feat_df = feat_df.apply(pd.to_numeric, errors='coerce').fillna(0.0)
        X = feat_df.values.astype(np.float32)

        if X.shape[1] < INPUT_DIM:
            X = np.pad(X, ((0, 0), (0, INPUT_DIM - X.shape[1])))
        elif X.shape[1] > INPUT_DIM:
            X = X[:, :INPUT_DIM]

        rows = []
        rng = random.Random(42)
        for idx in range(len(X)):
            lbl = labels[idx]
            proto_num = protocols[idx]
            proto_str = _PROTO_MAP.get(proto_num, 'OTHER')
            dport = dst_ports[idx]
            total_len = max(40, min(65535, int(fwd_bytes[idx]) + int(bwd_bytes[idx]) + 54))

            if lbl == 'Benign':
                src_ip = rng.choice(_INTERNAL_CLIENTS)
                dst_ip = rng.choice(_BENIGN_SERVERS)
            else:
                pool = _ATTACK_IP_POOLS.get(lbl, _DEFAULT_ATTACK_IPS)
                src_ip = rng.choice(pool)
                dst_ip = _PROTECTED_SERVER

            rows.append({
                'features': X[idx],
                'label_name': lbl,
                'protocol': proto_str,
                'dst_port': dport,
                'pkt_len': total_len,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
            })

        rng.shuffle(rows)
        print(f"[*] Prepared {len(rows)} replay flows from {path}")
        if dataset_path is None:
            _cached_dataset_rows = rows
        return rows


# ── Push to shared queue ──────────────────────
def push_to_ui(time_str, label, attack_prob,
               src_ip='N/A', dst_ip='N/A',
               protocol='OTHER', pkt_len=64,
               attack_type=None, blocked=False,
               summary=''):
    try:
        shared.packet_queue.put_nowait({
            'time': time_str,
            'status': label,
            'confidence': float(attack_prob),
            'summary': summary or f"{protocol} {src_ip} -> {dst_ip}",
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'protocol': protocol,
            'pkt_len': int(pkt_len),
            'attack_type': attack_type or ('INTRUSION DETECTED' if label == 'ATTACK' else 'Normal'),
            'blocked': bool(blocked),
        })
    except Exception:
        pass


# ── IP Blocking ───────────────────────────────
def _valid_ip(ip_address):
    try:
        ipaddress.ip_address(str(ip_address))
        return True
    except ValueError:
        return False


def block_ip(ip_address):
    if not ip_address or not _valid_ip(ip_address):
        return False
    with _state_lock:
        if (ip_address in blocked_ips or
                ip_address in WHITELIST_IPS or
                ip_address in OWN_IPS or
                ip_address in ('unknown', 'N/A')):
            return False

    try:
        if not SIMULATE_FIREWALL:
            import subprocess
            for direction, prefix in [('in', 'DD_BLOCK'), ('out', 'DD_BLOCK_OUT')]:
                res = subprocess.run(
                    [
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={prefix}_{ip_address}',
                        f'dir={direction}',
                        'action=block',
                        f'remoteip={ip_address}',
                        'enable=yes',
                    ],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    return False

        with _state_lock:
            blocked_ips.add(ip_address)
        with shared.stats_lock:
            shared.stats['blocked'] += 1
        msg = f"[BLOCKED] {datetime.now()} | {ip_address} blocked"
        print(f"\n{'#'*60}\n{msg}\n{'#'*60}\n")
        with open(BLOCKED_LOG, 'a') as f:
            f.write(msg + '\n')
        return True
    except Exception as e:
        print(f"[ERROR] block_ip: {e}")
        return False


def unblock_ip(ip_address):
    if not ip_address or not _valid_ip(ip_address):
        return
    try:
        if not SIMULATE_FIREWALL:
            import subprocess
            for prefix in ['DD_BLOCK', 'DD_BLOCK_OUT']:
                subprocess.run(
                    [
                        'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                        f'name={prefix}_{ip_address}',
                    ],
                    capture_output=True,
                    text=True,
                )
        with _state_lock:
            blocked_ips.discard(ip_address)
        print(f"[UNBLOCKED] {ip_address}")
    except Exception as e:
        print(f"[ERROR] unblock_ip: {e}")


def unblock_all():
    with _state_lock:
        ips = list(blocked_ips)
    for ip in ips:
        unblock_ip(ip)
    if ips:
        print("[*] All blocked IPs cleared")


# ── Rate limiter ──────────────────────────────
def is_rate_limited(src_ip):
    now = datetime.now()
    with _state_lock:
        diff = (now - last_alert[src_ip]).total_seconds()
        if diff < RATE_LIMIT_SEC:
            return True
        last_alert[src_ip] = now
        return False


# ── Weighted bagging ensemble ─────────────────
def bagging_predict(feat_scaled):
    ann_probs = []
    cnn_probs = []
    feat_arr = np.asarray(feat_scaled, dtype=np.float32)
    cnn_input = feat_arr.reshape(1, INPUT_DIM, 1)

    with _tf_lock:
        t_ann = tf.convert_to_tensor(feat_arr)
        t_cnn = tf.convert_to_tensor(cnn_input)

        for m in ann_bags:
            try:
                p = float(m(t_ann, training=False).numpy()[0, 1])
                ann_probs.append(p)
            except Exception as e:
                print(f"[WARN] ANN: {e}")

        for m in cnn_bags:
            try:
                p = float(m(t_cnn, training=False).numpy()[0, 1])
                cnn_probs.append(p)
            except Exception as e:
                print(f"[WARN] CNN: {e}")

        pipeline_prob = None
        try:
            pipeline_prob = float(pipeline(t_cnn, training=False).numpy()[0, 1])
        except Exception as e:
            print(f"[WARN] Pipeline: {e}")

    if not ann_probs and not cnn_probs and pipeline_prob is None:
        return 0.0

    ann_avg = float(np.mean(ann_probs)) if ann_probs else 0.0
    cnn_avg = float(np.mean(cnn_probs)) if cnn_probs else 0.0
    pipe_val = pipeline_prob if pipeline_prob is not None else 0.0

    max_confidence = max(ann_avg, cnn_avg, pipe_val)
    if max_confidence > 0.85:
        return max_confidence

    return 0.25 * ann_avg + 0.25 * cnn_avg + 0.50 * pipe_val


# ── Alert ─────────────────────────────────────
def alert_flow(src_ip, dst_ip, dst_port, protocol, confidence, attack_type):
    if is_rate_limited(src_ip):
        return False

    summary = f"{protocol} {src_ip} > {dst_ip}:{dst_port}"
    msg = (
        f"[ALERT] {datetime.now()} | "
        f"{attack_type} | "
        f"Confidence: {confidence:.2f} | "
        f"Source: {src_ip} | "
        f"{summary}"
    )
    print(f"\n{'='*60}\n{msg}")

    was_blocked = False
    if ENABLE_BLOCKING and confidence >= BLOCK_THRESHOLD:
        was_blocked = block_ip(src_ip)
        if was_blocked:
            print(f"  BLOCKED: {src_ip}")
    print(f"{'='*60}\n")

    with open(LOG_FILE, 'a') as f:
        f.write(msg + '\n')

    try:
        from dashboard import update_dashboard
        update_dashboard(
            alert_msg=msg,
            attack_type=attack_type,
            blocked=was_blocked,
            src_ip=src_ip,
        )
    except Exception:
        pass
    return was_blocked


# ── Flow processor ────────────────────────────
def process_dataset_row(row):
    if _stop_event.is_set() or shared._stop_event.is_set() or STOP_SNIFF:
        return

    src_ip = row['src_ip']
    dst_ip = row['dst_ip']
    dst_port = row['dst_port']
    protocol = row['protocol']
    pkt_len = row['pkt_len']
    dataset_label = row['label_name']

    with shared.stats_lock:
        shared.stats['total'] += 1

    # Skip whitelisted or already-blocked IPs (simulates firewall drop)
    with _state_lock:
        is_blocked_src = src_ip in blocked_ips
    if src_ip in WHITELIST_IPS or dst_ip in WHITELIST_IPS or dst_port in WHITELIST_PORTS or is_blocked_src:
        with shared.stats_lock:
            shared.stats['skipped'] += 1
        return

    feat = row['features'].reshape(1, -1)
    feat_scaled = scaler.transform(feat)
    attack_prob = bagging_predict(feat_scaled)

    label = 'ATTACK' if attack_prob >= THRESHOLD else 'Normal'
    time_str = datetime.now().strftime('%H:%M:%S')
    color = '\033[91m' if label == 'ATTACK' else '\033[92m'

    if label == 'ATTACK':
        atk_type = dataset_label if dataset_label != 'Benign' else f"SUSPICIOUS {protocol} ({dst_port})"
        print(f"{color}[{time_str}] ATTACK [{atk_type}] (p={attack_prob:.3f}) {src_ip}→{dst_ip}:{dst_port}\033[0m")
        with shared.stats_lock:
            shared.stats['attack'] += 1
        was_blocked = alert_flow(src_ip, dst_ip, dst_port, protocol, attack_prob, atk_type)
    else:
        atk_type = 'Normal'
        was_blocked = False
        print(f"{color}[{time_str}] Normal (p={attack_prob:.3f}) {src_ip}→{dst_ip}:{dst_port}\033[0m")
        with shared.stats_lock:
            shared.stats['normal'] += 1

    push_to_ui(
        time_str,
        label,
        attack_prob,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        pkt_len=pkt_len,
        attack_type=atk_type,
        blocked=was_blocked,
        summary=f"{protocol} {src_ip} > {dst_ip}:{dst_port}",
    )


# ── Stats ─────────────────────────────────────
def print_stats():
    print(f"\n{'─'*50}")
    print(f"  Total   : {shared.stats['total']}")
    print(f"  Normal  : {shared.stats['normal']}")
    print(f"  Attacks : {shared.stats['attack']}")
    print(f"  Skipped : {shared.stats['skipped']}")
    print(f"  Blocked : {shared.stats['blocked']}")
    print(f"{'─'*50}\n")


# ── Main dataset replay loop ──────────────────
def start_detection(interface=None, packet_count=0):
    _stop_event.clear()
    shared._stop_event.clear()

    source_label = interface or shared.get_active_interfaces()[0]
    print(f"\n[*] Deep Defender Dataset Replay on: {source_label}")
    print(f"[*] Threshold : {THRESHOLD}")
    print(f"[*] Replay streaming...\n")

    try:
        rows = load_dataset_rows(interface)
        processed = 0
        idx = 0
        while not (_stop_event.is_set() or shared._stop_event.is_set() or STOP_SNIFF):
            if idx >= len(rows):
                random.shuffle(rows)
                idx = 0
            process_dataset_row(rows[idx])
            idx += 1
            processed += 1
            if packet_count > 0 and processed >= packet_count:
                break
            time.sleep(REPLAY_DELAY_SEC)
    except Exception as e:
        print(f"[ERROR] Dataset Replay Failure: {e}")
    finally:
        print(f"\n[*] Shutting down NIDS Dataset Replay...")
        print_stats()
        if ENABLE_BLOCKING:
            try:
                unblock_all()
            except Exception:
                pass
