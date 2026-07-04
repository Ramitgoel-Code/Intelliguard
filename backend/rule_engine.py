"""
IntelliGuard Rule Engine
Signature-based detection rules that complement the ML model
"""

import re
from datetime import datetime


RULES = [
    {
        'id': 'R001',
        'name': 'SYN Flood Detection',
        'description': 'High rate of SYN packets with no ACK — possible SYN flood',
        'condition': lambda f: f.get('flags_syn') == 1 and f.get('flags_ack') == 0 and f.get('packets_per_second', 0) > 1000,
        'severity': 'critical',
        'category': 'DDOS_SYN_FLOOD',
    },
    {
        'id': 'R002',
        'name': 'Port Scan Detection',
        'description': 'Single source scanning more than 100 unique ports',
        'condition': lambda f: f.get('unique_ports_scanned', 0) > 100,
        'severity': 'medium',
        'category': 'PORT_SCAN',
    },
    {
        'id': 'R003',
        'name': 'Brute Force SSH',
        'description': 'More than 20 failed auth attempts on port 22',
        'condition': lambda f: f.get('dst_port') == 22 and f.get('failed_auth_count', 0) > 20,
        'severity': 'high',
        'category': 'BRUTE_FORCE_SSH',
    },
    {
        'id': 'R004',
        'name': 'Data Exfiltration',
        'description': 'Sustained high-bandwidth outbound transfer (>100k bytes/sec)',
        'condition': lambda f: f.get('bytes_per_second', 0) > 100000 and f.get('payload_entropy', 0) > 7.0,
        'severity': 'critical',
        'category': 'DATA_EXFILTRATION',
    },
    {
        'id': 'R005',
        'name': 'DNS Tunneling',
        'description': 'Unusually large DNS payloads with high entropy',
        'condition': lambda f: f.get('dst_port') == 53 and f.get('payload_length', 0) > 300 and f.get('payload_entropy', 0) > 6.5,
        'severity': 'high',
        'category': 'DNS_TUNNELING',
    },
    {
        'id': 'R006',
        'name': 'Lateral Movement (SMB)',
        'description': 'Internal host accessing SMB ports with multiple failures',
        'condition': lambda f: f.get('dst_port') in (445, 139) and f.get('failed_auth_count', 0) > 5 and f.get('unique_ports_scanned', 0) > 3,
        'severity': 'high',
        'category': 'LATERAL_MOVEMENT',
    },
    {
        'id': 'R007',
        'name': 'UDP Flood',
        'description': 'High rate UDP traffic flooding destination',
        'condition': lambda f: f.get('protocol_udp') == 1 and f.get('packets_per_second', 0) > 2000,
        'severity': 'high',
        'category': 'DDOS_UDP_FLOOD',
    },
    {
        'id': 'R008',
        'name': 'High Entropy Payload',
        'description': 'Encrypted/obfuscated payload with entropy > 7.5',
        'condition': lambda f: f.get('payload_entropy', 0) > 7.5 and f.get('payload_length', 0) > 500,
        'severity': 'medium',
        'category': 'DATA_EXFILTRATION',
    },
]


class RuleEngine:
    def __init__(self):
        self.rules = RULES
        self.match_count = 0
        self.rule_hits = {r['id']: 0 for r in RULES}

    def evaluate(self, features: dict) -> list:
        """Return list of matched rules for given features."""
        matched = []
        for rule in self.rules:
            try:
                if rule['condition'](features):
                    self.match_count += 1
                    self.rule_hits[rule['id']] += 1
                    matched.append({
                        'rule_id': rule['id'],
                        'name': rule['name'],
                        'description': rule['description'],
                        'severity': rule['severity'],
                        'category': rule['category'],
                        'timestamp': datetime.now().isoformat()
                    })
            except Exception:
                pass
        return matched

    def get_stats(self):
        return {
            'total_rules': len(self.rules),
            'total_matches': self.match_count,
            'rule_hits': self.rule_hits,
            'rules': [{'id': r['id'], 'name': r['name'], 'severity': r['severity']} for r in self.rules]
        }

    def add_rule(self, rule_dict: dict):
        """Add a new rule at runtime (without condition lambda for persistence)."""
        self.rules.append(rule_dict)
        self.rule_hits[rule_dict['id']] = 0
