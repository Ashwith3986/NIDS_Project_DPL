from queue import Queue

# Single shared state imported by both
# detect.py and ui.py — solves the
# module instance problem
packet_queue = Queue(maxsize=1000)

stats = {
    'total'  : 0,
    'normal' : 0,
    'attack' : 0,
    'skipped': 0,
    'blocked': 0,
}