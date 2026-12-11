from queue import Queue
import os
import threading

# Global stop signal for clean shutdowns
_stop_event = threading.Event()

# Communication link between detect.py and ui.py
packet_queue = Queue(maxsize=1000)

# Thread-safe lock for shared statistics
stats_lock = threading.Lock()

# Real-time statistics counters
stats = {
    'total': 0,
    'normal': 0,
    'attack': 0,
    'skipped': 0,
    'blocked': 0,
}

DATASET_CANDIDATES = [
    'deep_defender_training_data.csv',
    '02-15-2018.csv',
    '02-22-2018.csv',
    '02-20-2018.csv',
]


def get_active_interfaces():
    """Return active local dataset replay sources instead of live network adapters."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    for name in DATASET_CANDIDATES:
        if os.path.exists(os.path.join(base_dir, name)):
            return [f"Dataset: {name}"]
    return ["Dataset: CICIDS2018"]
