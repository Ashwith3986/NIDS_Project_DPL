import threading
from detect import start_detection
from scapy.all import get_if_list
import scapy.arch.windows as w

def get_active_interfaces():
    try:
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

def start_all_interfaces():
    interfaces = get_active_interfaces()
    print(f"\n[*] Detected {len(interfaces)} "
          f"active interfaces:")
    for iface in interfaces:
        print(f"    - {iface}")
    print()
    threads = []
    for iface in interfaces:
        t = threading.Thread(
            target=start_detection,
            args=(iface,),
            daemon=True
        )
        t.start()
        threads.append(t)
        print(f"[*] Started monitoring: {iface}")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[*] Stopping all interfaces...")

if __name__ == '__main__':
    start_all_interfaces()