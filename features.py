import numpy as np
from collections import defaultdict
from datetime import datetime
from scapy.all import IP, TCP, UDP, ICMP

class FlowTracker:
    def __init__(self, timeout_seconds=120):
        self.flows = defaultdict(lambda: {
            'packets'   : [],
            'start_time': None,
            'last_time' : None,
            'fwd_packets': [],
            'bwd_packets': [],
        })
        self.timeout = timeout_seconds

    def get_flow_key(self, pkt):
        if not pkt.haslayer(IP):
            return None
        src   = pkt[IP].src
        dst   = pkt[IP].dst
        proto = pkt[IP].proto
        sport = dport = 0
        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        if (src, sport) < (dst, dport):
            return (src, sport, dst, dport, proto)
        return (dst, dport, src, sport, proto)

    def add_packet(self, pkt):
        key = self.get_flow_key(pkt)
        if key is None:
            return None
        now  = datetime.now()
        flow = self.flows[key]
        if flow['start_time'] is None:
            flow['start_time'] = now
        flow['last_time'] = now
        flow['packets'].append(pkt)
        if pkt.haslayer(IP):
            if pkt[IP].src == key[0]:
                flow['fwd_packets'].append(pkt)
            else:
                flow['bwd_packets'].append(pkt)
        return key

    def is_flow_ready(self, key, min_packets=2):
        return len(
            self.flows[key]['packets']) >= min_packets

    def get_flow(self, key):
        return self.flows[key]

    def cleanup_old_flows(self):
        now     = datetime.now()
        expired = [
            k for k, v in self.flows.items()
            if v['last_time'] and
            (now - v['last_time']).seconds >
            self.timeout
        ]
        for k in expired:
            del self.flows[k]

flow_tracker = FlowTracker()

def safe_div(a, b):
    return float(a) / float(b) \
        if b != 0 else 0.0

def get_lengths(packets):
    return [len(p) for p in packets] \
        if packets else [0]

def get_times(packets):
    return [float(p.time)
            if hasattr(p, 'time') else 0.0
            for p in packets]

def iat_features(packets):
    if len(packets) < 2:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    times = get_times(packets)
    iats  = np.diff(times)
    if len(iats) == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    return (float(np.sum(iats)),
            float(np.mean(iats)),
            float(np.std(iats)),
            float(np.max(iats)),
            float(np.min(iats)))

def extract_flow_features(flow):
    """
    Extracts exactly 78 features matching
    CICIDS2017 column order:
     Destination Port, Flow Duration,
     Total Fwd Packets, Total Backward Packets,
     Total Length of Fwd Packets,
     Total Length of Bwd Packets,
     Fwd Packet Length Max/Min/Mean/Std,
     Bwd Packet Length Max/Min/Mean/Std,
     Flow Bytes/s, Flow Packets/s,
     Flow IAT Mean/Std/Max/Min,
     Fwd IAT Total/Mean/Std/Max/Min,
     Bwd IAT Total/Mean/Std/Max/Min,
     Fwd PSH Flags, Bwd PSH Flags,
     Fwd URG Flags, Bwd URG Flags,
     Fwd Header Length, Bwd Header Length,
     Fwd Packets/s, Bwd Packets/s,
     Min Packet Length, Max Packet Length,
     Packet Length Mean/Std/Variance,
     FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Count,
     Down/Up Ratio, Average Packet Size,
     Avg Fwd/Bwd Segment Size,
     Fwd Header Length.1,
     Fwd/Bwd Avg Bytes/Bulk,
     Fwd/Bwd Avg Packets/Bulk,
     Fwd/Bwd Avg Bulk Rate,
     Subflow Fwd/Bwd Packets/Bytes,
     Init_Win_bytes_forward/backward,
     act_data_pkt_fwd, min_seg_size_forward,
     Active Mean/Std/Max/Min,
     Idle Mean/Std/Max/Min
    """
    pkts     = flow['packets']
    fwd_pkts = flow['fwd_packets']
    bwd_pkts = flow['bwd_packets']

    if not pkts:
        return np.zeros(78, dtype=np.float32)

    # ── Duration ─────────────────────────────
    if flow['start_time'] and flow['last_time']:
        duration = (
            flow['last_time'] -
            flow['start_time']
        ).total_seconds() * 1e6
    else:
        duration = 0.0

    duration_sec = max(duration / 1e6, 1e-9)

    # ── Counts ────────────────────────────────
    fwd_count = len(fwd_pkts)
    bwd_count = len(bwd_pkts)

    # ── Lengths ───────────────────────────────
    fwd_lens = get_lengths(fwd_pkts)
    bwd_lens = get_lengths(bwd_pkts)
    all_lens = get_lengths(pkts)

    fwd_len_total = float(sum(fwd_lens))
    bwd_len_total = float(sum(bwd_lens))
    total_bytes   = float(sum(all_lens))

    fwd_len_max  = float(max(fwd_lens))
    fwd_len_min  = float(min(fwd_lens))
    fwd_len_mean = float(np.mean(fwd_lens))
    fwd_len_std  = float(np.std(fwd_lens))

    bwd_len_max  = float(max(bwd_lens))
    bwd_len_min  = float(min(bwd_lens))
    bwd_len_mean = float(np.mean(bwd_lens))
    bwd_len_std  = float(np.std(bwd_lens))

    all_len_min  = float(min(all_lens))
    all_len_max  = float(max(all_lens))
    all_len_mean = float(np.mean(all_lens))
    all_len_std  = float(np.std(all_lens))
    all_len_var  = float(np.var(all_lens))
    avg_pkt_size = safe_div(total_bytes,
                            len(pkts))

    # ── Flow rates ────────────────────────────
    flow_bytes_s = safe_div(
        total_bytes, duration_sec)
    flow_pkts_s  = safe_div(
        len(pkts), duration_sec)
    fwd_pkts_s   = safe_div(
        fwd_count, duration_sec)
    bwd_pkts_s   = safe_div(
        bwd_count, duration_sec)

    # ── IAT features ─────────────────────────
    (flow_iat_tot,
     flow_iat_mean,
     flow_iat_std,
     flow_iat_max,
     flow_iat_min) = iat_features(pkts)

    (fwd_iat_tot,
     fwd_iat_mean,
     fwd_iat_std,
     fwd_iat_max,
     fwd_iat_min)  = iat_features(fwd_pkts)

    (bwd_iat_tot,
     bwd_iat_mean,
     bwd_iat_std,
     bwd_iat_max,
     bwd_iat_min)  = iat_features(bwd_pkts)

    # ── TCP Flags ─────────────────────────────
    fin = syn = rst = psh = ack = urg = 0
    cwe = ece = 0
    fwd_psh = bwd_psh = 0
    fwd_urg = bwd_urg = 0
    fwd_hdr = bwd_hdr = 0
    init_win_fwd = init_win_bwd = 0
    act_data_fwd = 0
    min_seg_fwd  = 0

    for pkt in pkts:
        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            if flags & 0x001: fin += 1
            if flags & 0x002: syn += 1
            if flags & 0x004: rst += 1
            if flags & 0x008: psh += 1
            if flags & 0x010: ack += 1
            if flags & 0x020: urg += 1
            if flags & 0x040: ece += 1
            if flags & 0x080: cwe += 1
            hdr_len = pkt[TCP].dataofs * 4 \
                if pkt[TCP].dataofs else 20
            payload_len = len(pkt[TCP].payload)
            if pkt[IP].src == pkts[0][IP].src \
                    if pkts[0].haslayer(IP) \
                    else False:
                fwd_psh += 1 \
                    if flags & 0x008 else 0
                fwd_urg += 1 \
                    if flags & 0x020 else 0
                fwd_hdr += hdr_len
                if payload_len > 0:
                    act_data_fwd += 1
                if min_seg_fwd == 0:
                    min_seg_fwd = hdr_len
                else:
                    min_seg_fwd = min(
                        min_seg_fwd, hdr_len)
            else:
                bwd_psh += 1 \
                    if flags & 0x008 else 0
                bwd_urg += 1 \
                    if flags & 0x020 else 0
                bwd_hdr += hdr_len
            if pkts.index(pkt) == 0:
                init_win_fwd = pkt[TCP].window
            if pkts.index(pkt) == \
                    len(pkts) - 1:
                init_win_bwd = pkt[TCP].window

    # ── Down/Up ratio ─────────────────────────
    down_up = safe_div(bwd_count, fwd_count)

    # ── Destination port ──────────────────────
    dst_port = 0
    if pkts[0].haslayer(TCP):
        dst_port = pkts[0][TCP].dport
    elif pkts[0].haslayer(UDP):
        dst_port = pkts[0][UDP].dport

    # ── Build feature vector ──────────────────
    # Exactly 78 features in CICIDS2017 order
    features = np.array([
        dst_port,           # Destination Port
        duration,           # Flow Duration
        fwd_count,          # Total Fwd Packets
        bwd_count,          # Total Bwd Packets
        fwd_len_total,      # Total Length Fwd
        bwd_len_total,      # Total Length Bwd
        fwd_len_max,        # Fwd Pkt Len Max
        fwd_len_min,        # Fwd Pkt Len Min
        fwd_len_mean,       # Fwd Pkt Len Mean
        fwd_len_std,        # Fwd Pkt Len Std
        bwd_len_max,        # Bwd Pkt Len Max
        bwd_len_min,        # Bwd Pkt Len Min
        bwd_len_mean,       # Bwd Pkt Len Mean
        bwd_len_std,        # Bwd Pkt Len Std
        flow_bytes_s,       # Flow Bytes/s
        flow_pkts_s,        # Flow Packets/s
        flow_iat_mean,      # Flow IAT Mean
        flow_iat_std,       # Flow IAT Std
        flow_iat_max,       # Flow IAT Max
        flow_iat_min,       # Flow IAT Min
        fwd_iat_tot,        # Fwd IAT Total
        fwd_iat_mean,       # Fwd IAT Mean
        fwd_iat_std,        # Fwd IAT Std
        fwd_iat_max,        # Fwd IAT Max
        fwd_iat_min,        # Fwd IAT Min
        bwd_iat_tot,        # Bwd IAT Total
        bwd_iat_mean,       # Bwd IAT Mean
        bwd_iat_std,        # Bwd IAT Std
        bwd_iat_max,        # Bwd IAT Max
        bwd_iat_min,        # Bwd IAT Min
        fwd_psh,            # Fwd PSH Flags
        bwd_psh,            # Bwd PSH Flags
        fwd_urg,            # Fwd URG Flags
        bwd_urg,            # Bwd URG Flags
        fwd_hdr,            # Fwd Header Length
        bwd_hdr,            # Bwd Header Length
        fwd_pkts_s,         # Fwd Packets/s
        bwd_pkts_s,         # Bwd Packets/s
        all_len_min,        # Min Packet Length
        all_len_max,        # Max Packet Length
        all_len_mean,       # Packet Length Mean
        all_len_std,        # Packet Length Std
        all_len_var,        # Packet Length Var
        fin,                # FIN Flag Count
        syn,                # SYN Flag Count
        rst,                # RST Flag Count
        psh,                # PSH Flag Count
        ack,                # ACK Flag Count
        urg,                # URG Flag Count
        cwe,                # CWE Flag Count
        ece,                # ECE Flag Count
        down_up,            # Down/Up Ratio
        avg_pkt_size,       # Avg Packet Size
        fwd_len_mean,       # Avg Fwd Segment
        bwd_len_mean,       # Avg Bwd Segment
        fwd_hdr,            # Fwd Header Len.1
        0.0,                # Fwd Avg Bytes/Bulk
        0.0,                # Fwd Avg Pkts/Bulk
        0.0,                # Fwd Avg Bulk Rate
        0.0,                # Bwd Avg Bytes/Bulk
        0.0,                # Bwd Avg Pkts/Bulk
        0.0,                # Bwd Avg Bulk Rate
        fwd_count,          # Subflow Fwd Pkts
        fwd_len_total,      # Subflow Fwd Bytes
        bwd_count,          # Subflow Bwd Pkts
        bwd_len_total,      # Subflow Bwd Bytes
        init_win_fwd,       # Init Win Fwd
        init_win_bwd,       # Init Win Bwd
        act_data_fwd,       # act_data_pkt_fwd
        min_seg_fwd,        # min_seg_size_fwd
        0.0,                # Active Mean
        0.0,                # Active Std
        0.0,                # Active Max
        0.0,                # Active Min
        0.0,                # Idle Mean
        0.0,                # Idle Std
        0.0,                # Idle Max
        0.0,                # Idle Min
    ], dtype=np.float32)

    features = np.nan_to_num(
        features,
        nan=0.0, posinf=0.0, neginf=0.0)
    return features

def extract_features(pkt):
    key = flow_tracker.add_packet(pkt)
    if key is None:
        return None
    if flow_tracker.is_flow_ready(
            key, min_packets=2):
        flow = flow_tracker.get_flow(key)
        return extract_flow_features(flow)
    return None

def extract_bytes_payload(pkt, max_bytes=100):
    try:
        raw = bytes(pkt)[:max_bytes]
    except Exception:
        raw = b''
    padded = raw.ljust(max_bytes, b'\x00')
    return np.frombuffer(
        padded,
        dtype=np.uint8).astype(
        np.float32) / 255.0
