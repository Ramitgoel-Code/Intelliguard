"""
IntelliGuard Threat Logger
Persists detected threats to JSON and CSV files for forensic analysis
"""

import os
import json
import csv
import threading
from datetime import datetime
from collections import deque

LOG_DIR = 'logs'
MAX_MEMORY = 1000  # max threats to keep in memory


class ThreatLogger:
    def __init__(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        self._lock = threading.Lock()
        self._memory = deque(maxlen=MAX_MEMORY)
        self._session_id = datetime.now().strftime('%Y%m%d_%H%M%S')
        self._json_path = os.path.join(LOG_DIR, f'threats_{self._session_id}.json')
        self._csv_path = os.path.join(LOG_DIR, f'threats_{self._session_id}.csv')
        self._csv_initialized = False

    def log(self, threat: dict):
        with self._lock:
            self._memory.appendleft(threat)
            self._write_json(threat)
            self._write_csv(threat)

    def _write_json(self, threat):
        try:
            existing = []
            if os.path.exists(self._json_path):
                with open(self._json_path, 'r') as f:
                    try:
                        existing = json.load(f)
                    except Exception:
                        existing = []
            existing.insert(0, threat)
            with open(self._json_path, 'w') as f:
                json.dump(existing[:MAX_MEMORY], f, indent=2, default=str)
        except Exception as e:
            print(f'[Logger] JSON write error: {e}')

    def _write_csv(self, threat):
        try:
            fields = ['id', 'timestamp', 'src_ip', 'dst_ip', 'country',
                      'attack_type', 'label', 'severity', 'confidence',
                      'anomaly_score', 'status', 'src_port', 'dst_port',
                      'packet_size', 'packets_per_second']
            file_exists = os.path.exists(self._csv_path)
            with open(self._csv_path, 'a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
                if not file_exists:
                    writer.writeheader()
                writer.writerow({k: threat.get(k, '') for k in fields})
        except Exception as e:
            print(f'[Logger] CSV write error: {e}')

    def get_recent(self, n=100):
        with self._lock:
            return list(self._memory)[:n]

    def get_stats(self):
        with self._lock:
            threats = list(self._memory)
            sev_count = {}
            type_count = {}
            for t in threats:
                s = t.get('severity', 'unknown')
                sev_count[s] = sev_count.get(s, 0) + 1
                tp = t.get('attack_type', 'Unknown')
                type_count[tp] = type_count.get(tp, 0) + 1
            return {
                'total': len(threats),
                'by_severity': sev_count,
                'by_type': type_count,
                'log_files': {
                    'json': self._json_path,
                    'csv': self._csv_path
                }
            }

    def get_log_files(self):
        files = []
        for f in sorted(os.listdir(LOG_DIR), reverse=True):
            path = os.path.join(LOG_DIR, f)
            files.append({
                'name': f,
                'path': path,
                'size': os.path.getsize(path),
                'modified': datetime.fromtimestamp(os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S')
            })
        return files
