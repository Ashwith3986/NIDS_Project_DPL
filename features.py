import threading
from collections import defaultdict, deque
from datetime import datetime
import numpy as np
from scapy.all import IP, TCP, UDP, ICMP

MAX_FLOW_PACKETS = 500


def _pkt_time(pkt):
    try:
        if hasattr(pkt, 'time') and pkt.time is not None:
            return float(pkt.time)
    except Exception:
        pass
    return datetime.now().timestamp()


def _payload_len(pkt):
    if pkt.haslayer(TCP):
        return len(pkt[TCP].payload)
    if pkt.haslayer(UDP):
        return len(pkt[UDP].payload)
    if pkt.haslayer(IP):
        return max(0, len(pkt[IP].payload))
    return len(pkt)


def _header_len(pkt):
    if pkt.haslayer(TCP):
        return int(pkt[TCP].dataofs) * 4 if pkt[TCP].dataofs else 20
    if pkt.haslayer(UDP):
        return 8
    if pkt.haslayer(ICMP):
        return 8
    return 0


class FlowTracker:
    def __init__(self, timeout_seconds=120):
        self.flows = defaultdict(self._new_flow)
        self.timeout = timeout_seconds
        self._lock = threading.Lock()
        self._packet_counter = 0

    @staticmethod
    def _new_flow():
        return {
            'packets': deque(maxlen=MAX_FLOW_PACKETS),
            'fwd_packets': deque(maxlen=MAX_FLOW_PACKETS),
            'bwd_packets': deque(maxlen=MAX_FLOW_PACKETS),
            'start_time': None,
            'last_time': None,
            'fwd_ip': None,
            'fwd_port': None,
            'proto': 0,
            'init_win_fwd': -1,
            'init_win_bwd': -1,
        }

    def get_flow_key(self, pkt):
        if not pkt.haslayer(IP):
            return None
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = int(pkt[IP].proto)
        sport = dport = 0
        if pkt.haslayer(TCP):
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
        if (src, sport) < (dst, dport):
            return (src, sport, dst, dport, proto)
        return (dst, dport, src, sport, proto)

    def add_packet(self, pkt):
        key = self.get_flow_key(pkt)
        if key is None:
            return None
        now_dt = datetime.now()
        src = pkt[IP].src
        sport = 0
        if pkt.haslayer(TCP):
            sport = int(pkt[TCP].sport)
        elif pkt.haslayer(UDP):
            sport = int(pkt[UDP].sport)

        with self._lock:
            self._packet_counter += 1
            if self._packet_counter % 500 == 0:
                self._cleanup_old_flows_unlocked(now_dt)

            flow = self.flows[key]
            if flow['last_time'] is not None and (now_dt - flow['last_time']).total_seconds() > self.timeout:
                flow = self._new_flow()
                self.flows[key] = flow

            if flow['start_time'] is None:
                flow['start_time'] = now_dt
                flow['fwd_ip'] = src
                flow['fwd_port'] = sport
                flow['proto'] = int(pkt[IP].proto)

            flow['last_time'] = now_dt
            flow['packets'].append(pkt)

            is_fwd = (src == flow['fwd_ip'] and sport == flow['fwd_port'])
            if is_fwd:
                flow['fwd_packets'].append(pkt)
                if flow['init_win_fwd'] == -1 and pkt.haslayer(TCP):
                    flow['init_win_fwd'] = int(pkt[TCP].window)
            else:
                flow['bwd_packets'].append(pkt)
                if flow['init_win_bwd'] == -1 and pkt.haslayer(TCP):
                    flow['init_win_bwd'] = int(pkt[TCP].window)
            return key

    def is_flow_ready(self, key, min_packets=2):
        with self._lock:
            return len(self.flows[key]['packets']) >= min_packets

    def get_flow(self, key):
        with self._lock:
            flow = self.flows[key]
            return {
                'packets': list(flow['packets']),
                'fwd_packets': list(flow['fwd_packets']),
                'bwd_packets': list(flow['bwd_packets']),
                'start_time': flow['start_time'],
                'last_time': flow['last_time'],
                'fwd_ip': flow['fwd_ip'],
                'fwd_port': flow['fwd_port'],
                'proto': flow['proto'],
                'init_win_fwd': flow['init_win_fwd'],
                'init_win_bwd': flow['init_win_bwd'],
            }

    def _cleanup_old_flows_unlocked(self, now_dt):
        expired = [
            k for k, v in self.flows.items()
            if v['last_time'] and (now_dt - v['last_time']).total_seconds() > self.timeout
        ]
        for k in expired:
            del self.flows[k]

    def cleanup_old_flows(self):
        with self._lock:
            self._cleanup_old_flows_unlocked(datetime.now())


flow_tracker = FlowTracker()


def safe_div(a, b):
    return float(a) / float(b) if b != 0 else 0.0


def get_lengths(packets):
    return [_payload_len(p) for p in packets] if packets else [0]


def get_times(packets):
    return [_pkt_time(p) for p in packets]


def iat_features(packets):
    """Return IAT (total, mean, std, max, min) in microseconds."""
    if len(packets) < 2:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    times = get_times(packets)
    iats = np.maximum(0.0, np.diff(times) * 1e6)
    if len(iats) == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    return (
        float(np.sum(iats)),
        float(np.mean(iats)),
        float(np.std(iats)),
        float(np.max(iats)),
        float(np.min(iats)),
    )


def extract_flow_features(flow):
    """
    Extracts exactly 77 features matching CICIDS2018 feature_names.pkl order
    (after dropping Dst Port, Timestamp, Label).
    """
    pkts = flow['packets']
    fwd_pkts = flow['fwd_packets']
    bwd_pkts = flow['bwd_packets']

    if not pkts:
        return np.zeros(77, dtype=np.float32)

    proto = float(flow.get('proto', 0))
    if proto == 0 and pkts[0].haslayer(IP):
        proto = float(pkts[0][IP].proto)

    # Duration in microseconds using packet timestamps
    pkt_times = get_times(pkts)
    if len(pkt_times) >= 2:
        duration = max(0.0, (pkt_times[-1] - pkt_times[0]) * 1e6)
    else:
        duration = 0.0
    duration_sec = max(duration / 1e6, 1e-6)

    # Packet counts
    fwd_count = len(fwd_pkts)
    bwd_count = len(bwd_pkts)

    # Transport payload lengths (matching CICFlowMeter TotLen / Pkt Len)
    fwd_lens = get_lengths(fwd_pkts)
    bwd_lens = get_lengths(bwd_pkts)
    all_lens = get_lengths(pkts)

    fwd_len_total = float(sum(fwd_lens)) if fwd_pkts else 0.0
    bwd_len_total = float(sum(bwd_lens)) if bwd_pkts else 0.0
    total_bytes = fwd_len_total + bwd_len_total

    fwd_len_max = float(max(fwd_lens)) if fwd_pkts else 0.0
    fwd_len_min = float(min(fwd_lens)) if fwd_pkts else 0.0
    fwd_len_mean = float(np.mean(fwd_lens)) if fwd_pkts else 0.0
    fwd_len_std = float(np.std(fwd_lens)) if fwd_pkts else 0.0

    bwd_len_max = float(max(bwd_lens)) if bwd_pkts else 0.0
    bwd_len_min = float(min(bwd_lens)) if bwd_pkts else 0.0
    bwd_len_mean = float(np.mean(bwd_lens)) if bwd_pkts else 0.0
    bwd_len_std = float(np.std(bwd_lens)) if bwd_pkts else 0.0

    all_len_min = float(min(all_lens))
    all_len_max = float(max(all_lens))
    all_len_mean = float(np.mean(all_lens))
    all_len_std = float(np.std(all_lens))
    all_len_var = float(np.var(all_lens))
    avg_pkt_size = safe_div(total_bytes, len(pkts))

    # Flow rates
    flow_bytes_s = safe_div(total_bytes, duration_sec)
    flow_pkts_s = safe_div(len(pkts), duration_sec)
    fwd_pkts_s = safe_div(fwd_count, duration_sec)
    bwd_pkts_s = safe_div(bwd_count, duration_sec)

    # IAT features (microseconds)
    (flow_iat_tot, flow_iat_mean, flow_iat_std,
     flow_iat_max, flow_iat_min) = iat_features(pkts)
    (fwd_iat_tot, fwd_iat_mean, fwd_iat_std,
     fwd_iat_max, fwd_iat_min) = iat_features(fwd_pkts)
    (bwd_iat_tot, bwd_iat_mean, bwd_iat_std,
     bwd_iat_max, bwd_iat_min) = iat_features(bwd_pkts)

    # Binary TCP flags (0/1 in CICIDS2018) and header stats
    fin = syn = rst = psh = ack = urg = ece = 0
    cwe = 0
    fwd_psh = bwd_psh = fwd_urg = bwd_urg = 0
    fwd_hdr = bwd_hdr = 0
    act_data_fwd = 0
    min_seg_fwd = 0

    for pkt in fwd_pkts:
        hdr_len = _header_len(pkt)
        fwd_hdr += hdr_len
        if hdr_len > 0:
            min_seg_fwd = hdr_len if min_seg_fwd == 0 else min(min_seg_fwd, hdr_len)
        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            if flags & 0x001: fin = 1
            if flags & 0x002: syn = 1
            if flags & 0x004: rst = 1
            if flags & 0x008:
                psh = 1
                fwd_psh = 1
            if flags & 0x010: ack = 1
            if flags & 0x020: urg = 1
            if flags & 0x040: ece = 1
            if len(pkt[TCP].payload) > 0:
                act_data_fwd += 1

    for pkt in bwd_pkts:
        bwd_hdr += _header_len(pkt)
        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            if flags & 0x001: fin = 1
            if flags & 0x002: syn = 1
            if flags & 0x004: rst = 1
            if flags & 0x008: psh = 1
            if flags & 0x010: ack = 1
            if flags & 0x020: urg = 1
            if flags & 0x040: ece = 1

    init_win_fwd = float(flow.get('init_win_fwd', -1))
    init_win_bwd = float(flow.get('init_win_bwd', -1))

    # Down/Up ratio (integer in CICIDS2018)
    down_up = float(bwd_count // fwd_count) if fwd_count > 0 else 0.0

    # Build 77-feature vector matching feature_names.pkl order
    features = np.array([
        proto,              # 0: Protocol
        duration,           # 1: Flow Duration
        fwd_count,          # 2: Tot Fwd Pkts
        bwd_count,          # 3: Tot Bwd Pkts
        fwd_len_total,      # 4: TotLen Fwd Pkts
        bwd_len_total,      # 5: TotLen Bwd Pkts
        fwd_len_max,        # 6: Fwd Pkt Len Max
        fwd_len_min,        # 7: Fwd Pkt Len Min
        fwd_len_mean,       # 8: Fwd Pkt Len Mean
        fwd_len_std,        # 9: Fwd Pkt Len Std
        bwd_len_max,        # 10: Bwd Pkt Len Max
        bwd_len_min,        # 11: Bwd Pkt Len Min
        bwd_len_mean,       # 12: Bwd Pkt Len Mean
        bwd_len_std,        # 13: Bwd Pkt Len Std
        flow_bytes_s,       # 14: Flow Byts/s
        flow_pkts_s,        # 15: Flow Pkts/s
        flow_iat_mean,      # 16: Flow IAT Mean
        flow_iat_std,       # 17: Flow IAT Std
        flow_iat_max,       # 18: Flow IAT Max
        flow_iat_min,       # 19: Flow IAT Min
        fwd_iat_tot,        # 20: Fwd IAT Tot
        fwd_iat_mean,       # 21: Fwd IAT Mean
        fwd_iat_std,        # 22: Fwd IAT Std
        fwd_iat_max,        # 23: Fwd IAT Max
        fwd_iat_min,        # 24: Fwd IAT Min
        bwd_iat_tot,        # 25: Bwd IAT Tot
        bwd_iat_mean,       # 26: Bwd IAT Mean
        bwd_iat_std,        # 27: Bwd IAT Std
        bwd_iat_max,        # 28: Bwd IAT Max
        bwd_iat_min,        # 29: Bwd IAT Min
        fwd_psh,            # 30: Fwd PSH Flags
        bwd_psh,            # 31: Bwd PSH Flags
        fwd_urg,            # 32: Fwd URG Flags
        bwd_urg,            # 33: Bwd URG Flags
        fwd_hdr,            # 34: Fwd Header Len
        bwd_hdr,            # 35: Bwd Header Len
        fwd_pkts_s,         # 36: Fwd Pkts/s
        bwd_pkts_s,         # 37: Bwd Pkts/s
        all_len_min,        # 38: Pkt Len Min
        all_len_max,        # 39: Pkt Len Max
        all_len_mean,       # 40: Pkt Len Mean
        all_len_std,        # 41: Pkt Len Std
        all_len_var,        # 42: Pkt Len Var
        fin,                # 43: FIN Flag Cnt
        syn,                # 44: SYN Flag Cnt
        rst,                # 45: RST Flag Cnt
        psh,                # 46: PSH Flag Cnt
        ack,                # 47: ACK Flag Cnt
        urg,                # 48: URG Flag Cnt
        cwe,                # 49: CWE Flag Count
        ece,                # 50: ECE Flag Cnt
        down_up,            # 51: Down/Up Ratio
        avg_pkt_size,       # 52: Pkt Size Avg
        fwd_len_mean,       # 53: Fwd Seg Size Avg
        bwd_len_mean,       # 54: Bwd Seg Size Avg
        0.0,                # 55: Fwd Byts/b Avg
        0.0,                # 56: Fwd Pkts/b Avg
        0.0,                # 57: Fwd Blk Rate Avg
        0.0,                # 58: Bwd Byts/b Avg
        0.0,                # 59: Bwd Pkts/b Avg
        0.0,                # 60: Bwd Blk Rate Avg
        fwd_count,          # 61: Subflow Fwd Pkts
        fwd_len_total,      # 62: Subflow Fwd Byts
        bwd_count,          # 63: Subflow Bwd Pkts
        bwd_len_total,      # 64: Subflow Bwd Byts
        init_win_fwd,       # 65: Init Fwd Win Byts
        init_win_bwd,       # 66: Init Bwd Win Byts
        act_data_fwd,       # 67: Fwd Act Data Pkts
        min_seg_fwd,        # 68: Fwd Seg Size Min
        0.0,                # 69: Active Mean
        0.0,                # 70: Active Std
        0.0,                # 71: Active Max
        0.0,                # 72: Active Min
        0.0,                # 73: Idle Mean
        0.0,                # 74: Idle Std
        0.0,                # 75: Idle Max
        0.0,                # 76: Idle Min
    ], dtype=np.float32)

    features = np.nan_to_num(features, nan=0.0, posinf=0.0, neginf=0.0)
    return features


def extract_features(pkt):
    key = flow_tracker.add_packet(pkt)
    if key is None:
        return None
    if flow_tracker.is_flow_ready(key, min_packets=2):
        flow = flow_tracker.get_flow(key)
        return extract_flow_features(flow)
    return None


def extract_bytes_payload(pkt, max_bytes=100):
    try:
        raw = bytes(pkt)[:max_bytes]
    except Exception:
        raw = b''
    padded = raw.ljust(max_bytes, b'\x00')
    return np.frombuffer(padded, dtype=np.uint8).astype(np.float32) / 255.0
