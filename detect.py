import numpy as np
import joblib
import tensorflow as tf
import subprocess
import sys
import os
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP
from datetime import datetime
from collections import defaultdict
from features import extract_features
import shared

# ── Load models ──────────────────────────────
ann      = tf.keras.models.load_model('ann_model.h5')
cnn      = tf.keras.models.load_model('cnn_model.h5')
pipeline = tf.keras.models.load_model(
    'pipeline_model.h5')
scaler    = joblib.load('scaler.pkl')
INPUT_DIM = joblib.load('input_dim.pkl')

# ── Config ───────────────────────────────────
LOG_FILE        = 'alerts.log'
BLOCKED_LOG     = 'blocked_ips.log'
THRESHOLD       = 0.80
BLOCK_THRESHOLD = 0.95
WHITELIST_IPS   = set()
WHITELIST_PORTS = {80, 443, 53, 67, 68, 123,
                   1900, 5353, 5355}
RATE_LIMIT_SEC  = 10
ENABLE_BLOCKING = True

# ── State ─────────────────────────────────────
# Use shared.stats so ui.py reads same object
last_alert  = defaultdict(lambda: datetime.min)
blocked_ips = set()
stats       = shared.stats

# ── Push packet to shared queue ───────────────
def push_to_ui(time_str, label,
               attack_prob, pkt):
    """Write directly to shared queue.
    ui.py reads from the same queue object."""
    try:
        shared.packet_queue.put_nowait({
            'time'      : time_str,
            'status'    : label,
            'confidence': attack_prob,
            'summary'   : pkt.summary(),
            'src_ip'    : (pkt[IP].src
                           if pkt.haslayer(IP)
                           else 'N/A'),
            'dst_ip'    : (pkt[IP].dst
                           if pkt.haslayer(IP)
                           else 'N/A'),
            'protocol'  : ('TCP'
                           if pkt.haslayer(TCP)
                           else 'UDP'
                           if pkt.haslayer(UDP)
                           else 'ICMP'
                           if pkt.haslayer(ICMP)
                           else 'OTHER'),
            'pkt_len'   : len(pkt),
        })
    except Exception:
        pass

# ── IP Blocking ───────────────────────────────
def block_ip(ip_address):
    if ip_address in blocked_ips:
        return
    if ip_address in WHITELIST_IPS:
        return
    if ip_address == 'unknown':
        return
    try:
        cmd_in = (
            f'netsh advfirewall firewall add rule '
            f'name="NIDS_BLOCK_{ip_address}" '
            f'dir=in action=block '
            f'remoteip={ip_address} enable=yes'
        )
        cmd_out = (
            f'netsh advfirewall firewall add rule '
            f'name="NIDS_BLOCK_OUT_{ip_address}" '
            f'dir=out action=block '
            f'remoteip={ip_address} enable=yes'
        )
        subprocess.run(cmd_in,  shell=True,
                       capture_output=True)
        subprocess.run(cmd_out, shell=True,
                       capture_output=True)
        blocked_ips.add(ip_address)
        shared.stats['blocked'] += 1
        msg = (f"[BLOCKED] {datetime.now()} | "
               f"IP {ip_address} blocked")
        print(f"\n{'#'*65}\n{msg}\n{'#'*65}\n")
        with open(BLOCKED_LOG, 'a') as f:
            f.write(msg + '\n')
    except Exception as e:
        print(f"[ERROR] Could not block "
              f"{ip_address}: {e}")

def unblock_ip(ip_address):
    try:
        subprocess.run(
            f'netsh advfirewall firewall delete '
            f'rule name="NIDS_BLOCK_{ip_address}"',
            shell=True, capture_output=True)
        subprocess.run(
            f'netsh advfirewall firewall delete '
            f'rule name="NIDS_BLOCK_OUT_'
            f'{ip_address}"',
            shell=True, capture_output=True)
        blocked_ips.discard(ip_address)
        print(f"[UNBLOCKED] {ip_address}")
    except Exception as e:
        print(f"[ERROR] Unblock failed: {e}")

def unblock_all():
    for ip in list(blocked_ips):
        unblock_ip(ip)
    print("[*] All NIDS firewall rules removed")

# ── Packet filtering ──────────────────────────
def should_skip(pkt):
    if not pkt.haslayer(IP):
        return True
    src = pkt[IP].src
    dst = pkt[IP].dst
    if src.startswith('127.'):
        return True
    if dst == '255.255.255.255':
        return True
    return False

# ── Rate limiter ──────────────────────────────
def is_rate_limited(src_ip):
    now  = datetime.now()
    diff = (now -
            last_alert[src_ip]).total_seconds()
    if diff < RATE_LIMIT_SEC:
        return True
    last_alert[src_ip] = now
    return False

# ── Attack identification ─────────────────────
def identify_attack_type(pkt):
    if pkt.haslayer(ARP):
        return "ARP SPOOFING"
    if pkt.haslayer(TCP):
        flags = pkt[TCP].flags
        dport = pkt[TCP].dport
        if flags == 0x02:
            return "SYN FLOOD / PORT SCAN"
        if flags == 0x01: return "FIN SCAN"
        if flags == 0x29: return "XMAS SCAN"
        if flags == 0x00: return "NULL SCAN"
        if dport == 21:   return "FTP ATTACK"
        if dport == 22:   return "SSH BRUTE FORCE"
        if dport == 23:   return "TELNET ATTACK"
        if dport == 3389: return "RDP ATTACK"
        if dport in {1433, 3306, 5432}:
            return "DATABASE ATTACK"
    if pkt.haslayer(ICMP):
        if pkt[ICMP].type == 8:
            return "ICMP FLOOD / PING SWEEP"
    if pkt.haslayer(UDP):
        if pkt[UDP].dport in {137, 138, 139}:
            return "NETBIOS SCAN"
    return "INTRUSION DETECTED"

# ── Alert + blocking ──────────────────────────
def alert(pkt, confidence):
    src_ip = (pkt[IP].src
              if pkt.haslayer(IP) else 'unknown')
    if is_rate_limited(src_ip):
        return
    attack_type = identify_attack_type(pkt)
    msg = (f"[ALERT] {datetime.now()} | "
           f"{attack_type} | "
           f"Confidence: {confidence:.2f} | "
           f"Source: {src_ip} | "
           f"{pkt.summary()}")
    print(f"\n{'='*65}\n{msg}")
    if ENABLE_BLOCKING and \
            confidence >= BLOCK_THRESHOLD:
        block_ip(src_ip)
        print(f"  ACTION: {src_ip} auto-blocked")
    print(f"{'='*65}\n")
    with open(LOG_FILE, 'a') as f:
        f.write(msg + '\n')
    try:
        from dashboard import update_dashboard
        update_dashboard(
            alert_msg=msg,
            attack_type=attack_type,
            blocked=(ENABLE_BLOCKING and
                     confidence >= BLOCK_THRESHOLD),
            src_ip=src_ip
        )
    except Exception:
        pass

# ── Packet processor ──────────────────────────
def process_packet(pkt):
    shared.stats['total'] += 1
    if should_skip(pkt):
        shared.stats['skipped'] += 1
        return
    try:
        feat = extract_features(pkt)
        if feat is None:
            return

        feat = feat.reshape(1, -1)
        if feat.shape[1] < INPUT_DIM:
            feat = np.pad(
                feat,
                ((0, 0),
                 (0, INPUT_DIM - feat.shape[1])))
        elif feat.shape[1] > INPUT_DIM:
            feat = feat[:, :INPUT_DIM]

        feat_scaled   = scaler.transform(feat)
        cnn_input     = feat_scaled.reshape(
                            1, INPUT_DIM, 1)
        ann_pred      = ann.predict(
                            feat_scaled,
                            verbose=0)[0]
        cnn_pred      = cnn.predict(
                            cnn_input,
                            verbose=0)[0]
        pipeline_pred = pipeline.predict(
                            cnn_input,
                            verbose=0)[0]

        final       = (0.2 * ann_pred +
                       0.2 * cnn_pred +
                       0.6 * pipeline_pred)
        attack_prob = float(final[1])

        label    = ('ATTACK'
                    if attack_prob >= THRESHOLD
                    else 'Normal')
        color    = ('\033[91m'
                    if label == 'ATTACK'
                    else '\033[92m')
        reset    = '\033[0m'
        time_str = datetime.now().strftime(
                       '%H:%M:%S')

        print(f"{color}[{time_str}] "
              f"{label} (p={attack_prob:.3f}) | "
              f"{pkt.summary()}{reset}")

        if label == 'ATTACK':
            shared.stats['attack'] += 1
        else:
            shared.stats['normal'] += 1

        push_to_ui(time_str, label,
                   attack_prob, pkt)

        if attack_prob >= THRESHOLD:
            alert(pkt, attack_prob)

    except Exception:
        pass

# ── Stats printer ─────────────────────────────
def print_stats():
    print(f"\n{'─'*50}")
    print(f"  Total    : {shared.stats['total']}")
    print(f"  Normal   : {shared.stats['normal']}")
    print(f"  Attacks  : {shared.stats['attack']}")
    print(f"  Skipped  : {shared.stats['skipped']}")
    print(f"  Blocked  : {shared.stats['blocked']}")
    print(f"{'─'*50}\n")

# ── Main detection loop ───────────────────────
def start_detection(interface=None,
                    packet_count=0):
    print(f"\n[*] Starting NIDS on: "
          f"{interface or 'default'}")
    print(f"[*] Threshold : {THRESHOLD}")
    print(f"[*] Log file  : {LOG_FILE}")
    print("[*] Press Ctrl+C to stop.\n")
    try:
        sniff(iface=interface,
              prn=process_packet,
              store=False,
              count=packet_count)
    except KeyboardInterrupt:
        print("\n[*] Stopping NIDS...")
        print_stats()
        if ENABLE_BLOCKING:
            unblock_all()