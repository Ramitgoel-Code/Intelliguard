"""
IntelliGuard Packet Analyzer
Handles real packet capture (via scapy) and simulation mode
"""

import time
import random
import threading
import math
import socket
from datetime import datetime
from collections import defaultdict, deque

# Connection tracking for feature extraction
connection_tracker = defaultdict(lambda: {
    'count': 0, 'failed_auth': 0, 'ports': set(), 'last_seen': time.time()
})

# Rolling stats (last 60 seconds)
traffic_stats = deque(maxlen=60)

ATTACK_SCENARIOS = [
    {
        'name': 'SQL Injection',
        'label': 'SQL_INJECTION',
        'description': 'Multi-vector SQL injection attack targeting authentication bypass',
        'vector': 'HTTP POST /api/login with malformed payload containing UNION SELECT',
        'recommendations': [
            'Block IP range in WAF',
            'Update WAF rules for SQL patterns',
            'Enable prepared statements in DB layer',
            'Patch CVE-2024-1337'
        ],
        'features': {
            'packet_size': 820, 'ttl': 64, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 45231, 'dst_port': 80, 'flags_syn': 0, 'flags_ack': 1,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 750,
            'packets_per_second': 8, 'bytes_per_second': 6500, 'connection_duration': 4,
            'same_src_count': 22, 'same_dst_count': 55, 'unique_ports_scanned': 1,
            'failed_auth_count': 4, 'payload_entropy': 6.3
        }
    },
    {
        'name': 'DDoS SYN Flood',
        'label': 'DDOS_SYN_FLOOD',
        'description': 'SYN flood generating 45,000 req/sec from distributed botnet',
        'vector': 'TCP SYN packets with spoofed source IPs causing half-open connection exhaustion',
        'recommendations': [
            'Activate SYN cookies on firewall',
            'Rate limit to 100 conn/IP/sec',
            'Blackhole route attacking /24 subnet',
            'Contact upstream ISP for scrubbing'
        ],
        'features': {
            'packet_size': 60, 'ttl': 32, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 54321, 'dst_port': 443, 'flags_syn': 1, 'flags_ack': 0,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 0,
            'packets_per_second': 5200, 'bytes_per_second': 312000, 'connection_duration': 0.1,
            'same_src_count': 1, 'same_dst_count': 5100, 'unique_ports_scanned': 1,
            'failed_auth_count': 0, 'payload_entropy': 0.4
        }
    },
    {
        'name': 'Port Scan',
        'label': 'PORT_SCAN',
        'description': 'Systematic port scan covering all 65535 ports for service enumeration',
        'vector': 'TCP SYN scan across full port range, nmap-style stealth scan (-sS)',
        'recommendations': [
            'Block source IP immediately',
            'Enable port knocking on sensitive services',
            'Alert on >100 unique ports from single IP',
            'Review exposed services'
        ],
        'features': {
            'packet_size': 64, 'ttl': 64, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 43210, 'dst_port': 8080, 'flags_syn': 1, 'flags_ack': 0,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 0,
            'packets_per_second': 210, 'bytes_per_second': 13500, 'connection_duration': 0.4,
            'same_src_count': 110, 'same_dst_count': 110, 'unique_ports_scanned': 520,
            'failed_auth_count': 0, 'payload_entropy': 1.1
        }
    },
    {
        'name': 'Brute Force SSH',
        'label': 'BRUTE_FORCE_SSH',
        'description': 'Automated credential stuffing against SSH using leaked password database',
        'vector': 'SSH port 22, dictionary attack with rockyou.txt variant, 900 attempts/3 min',
        'recommendations': [
            'Enforce key-only SSH authentication',
            'Install and configure Fail2ban',
            'GeoIP block high-risk regions for SSH',
            'Move SSH to non-standard port'
        ],
        'features': {
            'packet_size': 260, 'ttl': 128, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 52111, 'dst_port': 22, 'flags_syn': 0, 'flags_ack': 1,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 210,
            'packets_per_second': 16, 'bytes_per_second': 3200, 'connection_duration': 0.8,
            'same_src_count': 210, 'same_dst_count': 210, 'unique_ports_scanned': 1,
            'failed_auth_count': 55, 'payload_entropy': 5.1
        }
    },
    {
        'name': 'Lateral Movement',
        'label': 'LATERAL_MOVEMENT',
        'description': 'Compromised internal host performing SMB enumeration and credential stuffing',
        'vector': 'SMB enumeration ports 445/139, LDAP queries, Pass-the-Hash attempt',
        'recommendations': [
            'Isolate compromised host immediately',
            'Run EDR full scan on host',
            'Reset all AD credentials',
            'Segment internal network with micro-segmentation'
        ],
        'features': {
            'packet_size': 310, 'ttl': 128, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 49152, 'dst_port': 445, 'flags_syn': 1, 'flags_ack': 1,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 260,
            'packets_per_second': 22, 'bytes_per_second': 6200, 'connection_duration': 65,
            'same_src_count': 32, 'same_dst_count': 12, 'unique_ports_scanned': 9,
            'failed_auth_count': 12, 'payload_entropy': 4.9
        }
    },
    {
        'name': 'Data Exfiltration',
        'label': 'DATA_EXFILTRATION',
        'description': 'Sustained high-bandwidth outbound transfer to unknown external endpoint',
        'vector': 'HTTPS POST to suspicious domain, 140 MB/s sustained, encrypted payload',
        'recommendations': [
            'Block destination IP immediately',
            'Inspect all HTTPS traffic via SSL inspection',
            'Implement DLP rules on outbound traffic',
            'Investigate compromised account credentials'
        ],
        'features': {
            'packet_size': 1400, 'ttl': 64, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 55000, 'dst_port': 443, 'flags_syn': 0, 'flags_ack': 1,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 1320,
            'packets_per_second': 105, 'bytes_per_second': 145000, 'connection_duration': 130,
            'same_src_count': 5, 'same_dst_count': 5, 'unique_ports_scanned': 1,
            'failed_auth_count': 0, 'payload_entropy': 7.6
        }
    },
    {
        'name': 'XSS Attack',
        'label': 'XSS',
        'description': 'Reflected XSS in search parameter using unicode obfuscation',
        'vector': 'GET /search?q=<script>alert(1)</script> with URL-encoding bypass variants',
        'recommendations': [
            'Sanitize all user input server-side',
            'Add Content-Security-Policy headers',
            'Implement output encoding in templates',
            'Deploy WAF with XSS ruleset'
        ],
        'features': {
            'packet_size': 620, 'ttl': 64, 'protocol_tcp': 1, 'protocol_udp': 0, 'protocol_icmp': 0,
            'src_port': 43100, 'dst_port': 80, 'flags_syn': 0, 'flags_ack': 1,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 570,
            'packets_per_second': 5, 'bytes_per_second': 3100, 'connection_duration': 7,
            'same_src_count': 14, 'same_dst_count': 28, 'unique_ports_scanned': 1,
            'failed_auth_count': 1, 'payload_entropy': 5.9
        }
    },
    {
        'name': 'DNS Tunneling',
        'label': 'DNS_TUNNELING',
        'description': 'Data exfiltration via DNS TXT/NULL record encoding',
        'vector': 'Encoded payloads in DNS subdomain labels, high query frequency to C2 domain',
        'recommendations': [
            'Block DNS queries to unknown resolvers',
            'Implement DNS inspection/filtering',
            'Alert on DNS query payload > 100 bytes',
            'Use DNS-over-HTTPS with trusted resolver only'
        ],
        'features': {
            'packet_size': 515, 'ttl': 128, 'protocol_tcp': 0, 'protocol_udp': 1, 'protocol_icmp': 0,
            'src_port': 53100, 'dst_port': 53, 'flags_syn': 0, 'flags_ack': 0,
            'flags_fin': 0, 'flags_rst': 0, 'payload_length': 490,
            'packets_per_second': 52, 'bytes_per_second': 26000, 'connection_duration': 310,
            'same_src_count': 52, 'same_dst_count': 1, 'unique_ports_scanned': 1,
            'failed_auth_count': 0, 'payload_entropy': 7.1
        }
    },
]

# IP pools for simulation
EXTERNAL_IPS = [
    '185.220.101.47', '45.95.168.132', '203.0.113.45', '104.21.44.87',
    '91.108.4.12', '198.51.100.99', '77.88.55.66', '31.172.137.55',
    '5.188.206.26', '194.165.16.78', '185.234.218.23', '109.205.213.55',
    '178.128.83.165', '64.225.105.45', '167.99.200.12'
]
INTERNAL_IPS = ['10.0.0.100', '10.0.0.153', '192.168.1.50', '192.168.14.22', '172.16.0.5']
COUNTRIES = {
    '185.220.101.47': 'RU', '45.95.168.132': 'DE', '203.0.113.45': 'CN',
    '104.21.44.87': 'US', '91.108.4.12': 'NL', '198.51.100.99': 'KP',
    '77.88.55.66': 'UA', '31.172.137.55': 'RO', '5.188.206.26': 'RU',
    '194.165.16.78': 'IR', '185.234.218.23': 'BY', '109.205.213.55': 'VN',
    '178.128.83.165': 'SG', '64.225.105.45': 'US', '167.99.200.12': 'BR',
    '10.0.0.100': 'LAN', '10.0.0.153': 'LAN', '192.168.1.50': 'LAN',
    '192.168.14.22': 'LAN', '172.16.0.5': 'LAN'
}


class PacketSimulator:
    """Simulates realistic network traffic with periodic attack injection."""

    def __init__(self, ml_engine, alert_callback):
        self.ml_engine = ml_engine
        self.alert_callback = alert_callback
        self.running = False
        self.packet_count = 0
        self.threat_count = 0
        self.thread = None
        self._lock = threading.Lock()
        self._last_attack_time = 0
        self._attack_interval = random.uniform(8, 20)  # seconds between attacks

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._simulate_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False

    def _simulate_loop(self):
        while self.running:
            now = time.time()
            
            # Inject attack periodically
            if now - self._last_attack_time > self._attack_interval:
                self._inject_attack()
                self._last_attack_time = now
                self._attack_interval = random.uniform(10, 25)
            
            # Simulate normal traffic
            batch = random.randint(5, 15)
            for _ in range(batch):
                self._simulate_normal_packet()

            time.sleep(0.3)

    def _simulate_normal_packet(self):
        features = {
            'packet_size': random.normalvariate(512, 200),
            'ttl': random.choice([64, 128, 255]),
            'protocol_tcp': random.choices([1, 0], weights=[7, 3])[0],
            'protocol_udp': random.choices([1, 0], weights=[2, 8])[0],
            'protocol_icmp': random.choices([1, 0], weights=[1, 9])[0],
            'src_port': random.randint(1024, 65535),
            'dst_port': random.choice([80, 443, 22, 53, 8080, 3306, 25, 587]),
            'flags_syn': random.choices([1, 0], weights=[3, 7])[0],
            'flags_ack': random.choices([1, 0], weights=[6, 4])[0],
            'flags_fin': random.choices([1, 0], weights=[1, 9])[0],
            'flags_rst': random.choices([1, 0], weights=[0, 10])[0],
            'payload_length': max(0, random.normalvariate(400, 150)),
            'packets_per_second': max(1, random.normalvariate(10, 5)),
            'bytes_per_second': max(100, random.normalvariate(5000, 2000)),
            'connection_duration': max(0.1, random.normalvariate(30, 15)),
            'same_src_count': max(1, random.normalvariate(5, 3)),
            'same_dst_count': max(1, random.normalvariate(8, 4)),
            'unique_ports_scanned': max(0, random.normalvariate(2, 1)),
            'failed_auth_count': max(0, random.normalvariate(0.5, 0.5)),
            'payload_entropy': max(0, min(8, random.normalvariate(4.5, 0.8))),
        }
        with self._lock:
            self.packet_count += 1

    def _inject_attack(self):
        scenario = random.choice(ATTACK_SCENARIOS)
        src_ip = random.choice(EXTERNAL_IPS + INTERNAL_IPS[:2])
        
        # Add noise to features
        features = {}
        for k, v in scenario['features'].items():
            noise = random.uniform(0.85, 1.15)
            features[k] = max(0, v * noise)

        result = self.ml_engine.predict(features)
        
        with self._lock:
            self.threat_count += 1
            self.packet_count += random.randint(50, 500)

        alert = self._build_alert(scenario, src_ip, result, features)
        self.alert_callback(alert)

    def _build_alert(self, scenario, src_ip, ml_result, features):
        status_choices = {
            'critical': ['BLOCKED', 'MITIGATING'],
            'high': ['BLOCKED', 'INVESTIGATING', 'MITIGATING'],
            'medium': ['FLAGGED', 'INVESTIGATING', 'BLOCKED'],
            'low': ['LOGGED', 'FLAGGED'],
            'none': ['LOGGED']
        }
        severity = ml_result.get('severity', 'medium')
        status = random.choice(status_choices.get(severity, ['FLAGGED']))

        return {
            'id': int(time.time() * 1000) + random.randint(0, 999),
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'time': datetime.now().strftime('%H:%M:%S'),
            'src_ip': src_ip,
            'dst_ip': '10.0.0.1',
            'country': COUNTRIES.get(src_ip, 'UN'),
            'attack_type': scenario['name'],
            'label': ml_result.get('label', scenario['label']),
            'severity': severity,
            'confidence': ml_result.get('confidence', round(random.uniform(75, 99), 1)),
            'anomaly_score': ml_result.get('anomaly_score', random.randint(50, 95)),
            'status': status,
            'description': scenario['description'],
            'vector': scenario['vector'],
            'recommendations': scenario['recommendations'],
            'probabilities': ml_result.get('probabilities', {}),
            'features': features,
            'src_port': int(features.get('src_port', 0)),
            'dst_port': int(features.get('dst_port', 0)),
            'packet_size': round(features.get('packet_size', 0)),
            'packets_per_second': round(features.get('packets_per_second', 0)),
        }

    def get_stats(self):
        with self._lock:
            return {
                'packets_analyzed': self.packet_count,
                'threats_detected': self.threat_count,
            }


class RealPacketCapture:
    """Real packet capture using scapy (requires root/admin privileges)."""

    def __init__(self, ml_engine, alert_callback, interface=None):
        self.ml_engine = ml_engine
        self.alert_callback = alert_callback
        self.interface = interface
        self.running = False
        self.packet_count = 0
        self.threat_count = 0

    def start(self):
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP
            self.running = True
            import threading
            t = threading.Thread(
                target=lambda: sniff(iface=self.interface, prn=self._process_packet, store=False),
                daemon=True
            )
            t.start()
            return True
        except Exception as e:
            return False

    def _process_packet(self, pkt):
        try:
            from scapy.all import IP, TCP, UDP, ICMP
            if not pkt.haslayer(IP):
                return

            ip = pkt[IP]
            features = {
                'packet_size': len(pkt),
                'ttl': ip.ttl,
                'protocol_tcp': 1 if pkt.haslayer(TCP) else 0,
                'protocol_udp': 1 if pkt.haslayer(UDP) else 0,
                'protocol_icmp': 1 if pkt.haslayer(ICMP) else 0,
                'src_port': pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0),
                'dst_port': pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0),
                'flags_syn': 1 if pkt.haslayer(TCP) and pkt[TCP].flags & 0x02 else 0,
                'flags_ack': 1 if pkt.haslayer(TCP) and pkt[TCP].flags & 0x10 else 0,
                'flags_fin': 1 if pkt.haslayer(TCP) and pkt[TCP].flags & 0x01 else 0,
                'flags_rst': 1 if pkt.haslayer(TCP) and pkt[TCP].flags & 0x04 else 0,
                'payload_length': len(pkt.payload) if pkt.payload else 0,
                'packets_per_second': 10,
                'bytes_per_second': 5000,
                'connection_duration': 5,
                'same_src_count': connection_tracker[ip.src]['count'],
                'same_dst_count': connection_tracker[ip.dst]['count'],
                'unique_ports_scanned': len(connection_tracker[ip.src]['ports']),
                'failed_auth_count': connection_tracker[ip.src]['failed_auth'],
                'payload_entropy': 4.5,
            }

            connection_tracker[ip.src]['count'] += 1
            if pkt.haslayer(TCP):
                connection_tracker[ip.src]['ports'].add(pkt[TCP].dport)

            self.packet_count += 1
            result = self.ml_engine.predict(features)

            if result['label'] != 'NORMAL' and result['confidence'] > 70:
                self.threat_count += 1
                alert = {
                    'id': int(time.time() * 1000),
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'time': datetime.now().strftime('%H:%M:%S'),
                    'src_ip': ip.src,
                    'dst_ip': ip.dst,
                    'country': 'UN',
                    'attack_type': result['label'].replace('_', ' ').title(),
                    'label': result['label'],
                    'severity': result['severity'],
                    'confidence': result['confidence'],
                    'anomaly_score': result['anomaly_score'],
                    'status': 'FLAGGED',
                    'description': f"AI detected {result['label']} pattern",
                    'vector': f"Source: {ip.src} → Dest: {ip.dst}",
                    'recommendations': ['Investigate immediately', 'Consider blocking source IP'],
                    'features': features,
                    'src_port': features['src_port'],
                    'dst_port': features['dst_port'],
                    'packet_size': features['packet_size'],
                    'packets_per_second': features['packets_per_second'],
                }
                self.alert_callback(alert)

        except Exception:
            pass

    def get_stats(self):
        return {'packets_analyzed': self.packet_count, 'threats_detected': self.threat_count}
