import threading
import shared
from detect import start_detection, unblock_all
import detect


def get_active_interfaces():
    return shared.get_active_interfaces()


def start_all_interfaces():
    interfaces = get_active_interfaces()
    print(f"\n[*] Detected {len(interfaces)} active interfaces:")
    for iface in interfaces:
        print(f"    - {iface}")
    print()

    threads = []
    for iface in interfaces:
        t = threading.Thread(
            target=start_detection,
            args=(iface,),
            daemon=True,
        )
        t.start()
        threads.append(t)
        print(f"[*] Started monitoring: {iface}")

    try:
        while any(t.is_alive() for t in threads):
            for t in threads:
                t.join(timeout=0.5)
    except KeyboardInterrupt:
        print("\n[*] Stopping all interfaces...")
        detect._stop_event.set()
        detect.STOP_SNIFF = True
        shared._stop_event.set()
        for t in threads:
            t.join(timeout=2.0)
        unblock_all()


if __name__ == '__main__':
    start_all_interfaces()
