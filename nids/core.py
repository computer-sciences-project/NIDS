import threading
import time
from collections import defaultdict, deque

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
except ImportError:
    sniff = None
    IP = TCP = UDP = ICMP = Raw = None

from nids.signatures import SignatureEngine
from nids.anomaly import AnomalyEngine
from nids.firewall import FirewallBlocker
from nids.utils import cleanup_old, cleanup_old_tuple


class AdvancedHybridNIDS:
    def __init__(self, alert_callback, stats_callback):
        self.running = False
        self.alert_callback = alert_callback
        self.stats_callback = stats_callback
        self.sniff_thread = None

        self.window_seconds = 10
        self.learning_period = 5
        self.start_time = None
        self.learning_mode = True
        self.enable_auto_block = False

        self.signature_engine = SignatureEngine()
        self.anomaly_engine = AnomalyEngine(self.window_seconds)
        self.firewall = FirewallBlocker()

        self.total_packets = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.other_count = 0
        self.alert_count = 0

        self.packet_times_by_src = defaultdict(deque)
        self.syn_times_by_src = defaultdict(deque)
        self.udp_times_by_src = defaultdict(deque)
        self.icmp_times_by_src = defaultdict(deque)
        self.dst_ports_by_src = defaultdict(deque)
        self.conn_attempts_by_src = defaultdict(deque)
        self.bytes_sent_by_src = defaultdict(deque)
        self.payload_hits_by_src = defaultdict(deque)

        self.last_alert_time = {}
        self.alert_cooldown = 8

    def start(self):
        if sniff is None:
            self.alert_callback("ERROR", "Scapy not installed. Run: pip install scapy")
            return

        self.running = True
        self.start_time = time.time()
        self.learning_mode = True
        self.alert_callback("INFO", f"Monitoring started. Learning normal traffic for {self.learning_period} seconds.")
        self.sniff_thread = threading.Thread(target=self._sniff_packets, daemon=True)
        self.sniff_thread.start()

    def stop(self):
        self.running = False
        self.alert_callback("INFO", "Monitoring stopped.")

    def _sniff_packets(self):
        try:
            sniff(prn=self.process_packet, store=False, stop_filter=lambda _: not self.running)
        except Exception as e:
            self.alert_callback("ERROR", f"Sniffing error: {str(e)}")

    def process_packet(self, packet):
        if not self.running:
            return

        try:
            current_time = time.time()
            self.total_packets += 1

            if self.learning_mode and self.start_time and (current_time - self.start_time >= self.learning_period):
                self.learning_mode = False
                self.anomaly_engine.finalize_baseline()
                self.alert_callback("INFO", "Learning completed. Detection mode is now active.")

            src_ip, dst_ip, protocol, src_port, dst_port, payload_text, payload_len = self._extract_packet_info(packet)

            if src_ip != "Unknown":
                self._update_trackers(packet, src_ip, dst_port, current_time, payload_len, payload_text)

                packet_rate, unique_ports, icmp_count, udp_count = self._get_basic_counts(src_ip)

                if self.learning_mode:
                    self.anomaly_engine.collect_baseline_sample(packet_rate, unique_ports, icmp_count, udp_count)
                else:
                    self._run_signature_detection(src_ip, dst_ip, protocol, dst_port, payload_text)
                    self._run_anomaly_detection(src_ip, dst_ip, dst_port)

            self._update_stats()

        except Exception as e:
            self.alert_callback("ERROR", f"Packet processing error: {str(e)}")

    def _extract_packet_info(self, packet):
        src_ip = "Unknown"
        dst_ip = "Unknown"
        protocol = "Other"
        src_port = None
        dst_port = None
        payload_text = ""
        payload_len = 0

        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
            self.tcp_count += 1
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            self.udp_count += 1
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"
            self.icmp_count += 1
        else:
            self.other_count += 1

        if Raw in packet:
            try:
                raw_bytes = bytes(packet[Raw].load)
                payload_text = raw_bytes.decode(errors="ignore").lower()
                payload_len = len(raw_bytes)
            except Exception:
                payload_text = ""
                payload_len = 0

        return src_ip, dst_ip, protocol, src_port, dst_port, payload_text, payload_len

    def _update_trackers(self, packet, src_ip, dst_port, current_time, payload_len, payload_text):
        self.packet_times_by_src[src_ip].append(current_time)
        cleanup_old(self.packet_times_by_src[src_ip], current_time, self.window_seconds)

        if TCP in packet:
            flags = int(packet[TCP].flags)
            if flags == 0x02:
                self.syn_times_by_src[src_ip].append(current_time)
                cleanup_old(self.syn_times_by_src[src_ip], current_time, self.window_seconds)

            self.conn_attempts_by_src[src_ip].append(current_time)
            cleanup_old(self.conn_attempts_by_src[src_ip], current_time, self.window_seconds)

            if dst_port is not None:
                self.dst_ports_by_src[src_ip].append((current_time, dst_port))
                cleanup_old_tuple(self.dst_ports_by_src[src_ip], current_time, self.window_seconds)

        if UDP in packet:
            self.udp_times_by_src[src_ip].append(current_time)
            cleanup_old(self.udp_times_by_src[src_ip], current_time, self.window_seconds)
            if dst_port is not None:
                self.dst_ports_by_src[src_ip].append((current_time, dst_port))
                cleanup_old_tuple(self.dst_ports_by_src[src_ip], current_time, self.window_seconds)

        if ICMP in packet:
            self.icmp_times_by_src[src_ip].append(current_time)
            cleanup_old(self.icmp_times_by_src[src_ip], current_time, self.window_seconds)

        if payload_len > 0:
            self.bytes_sent_by_src[src_ip].append((current_time, payload_len))
            cleanup_old_tuple(self.bytes_sent_by_src[src_ip], current_time, self.window_seconds)

        if payload_text:
            for keyword in self.signature_engine.suspicious_keywords:
                if keyword in payload_text:
                    self.payload_hits_by_src[src_ip].append(current_time)
                    cleanup_old(self.payload_hits_by_src[src_ip], current_time, self.window_seconds)
                    break

    def _get_basic_counts(self, src_ip):
        packet_rate = len(self.packet_times_by_src[src_ip])
        unique_ports = len({port for _, port in self.dst_ports_by_src[src_ip]})
        icmp_count = len(self.icmp_times_by_src[src_ip])
        udp_count = len(self.udp_times_by_src[src_ip])
        return packet_rate, unique_ports, icmp_count, udp_count

    def _run_signature_detection(self, src_ip, dst_ip, protocol, dst_port, payload_text):
        alerts = self.signature_engine.detect(src_ip, dst_ip, protocol, dst_port, payload_text)
        for alert in alerts:
            self.raise_alert(**alert)

    def _run_anomaly_detection(self, src_ip, dst_ip, dst_port):
        packet_rate = len(self.packet_times_by_src[src_ip])
        syn_count = len(self.syn_times_by_src[src_ip])
        udp_count = len(self.udp_times_by_src[src_ip])
        icmp_count = len(self.icmp_times_by_src[src_ip])
        conn_attempts = len(self.conn_attempts_by_src[src_ip])
        payload_hits = len(self.payload_hits_by_src[src_ip])
        unique_ports = len({port for _, port in self.dst_ports_by_src[src_ip]})
        total_bytes = sum(size for _, size in self.bytes_sent_by_src[src_ip])

        alert = self.anomaly_engine.detect(
            src_ip, dst_ip, dst_port, packet_rate, syn_count, udp_count,
            icmp_count, conn_attempts, payload_hits, unique_ports, total_bytes
        )

        if alert:
            self.raise_alert(**alert)
            if self.enable_auto_block and alert["risk_score"] >= 85 and src_ip not in self.firewall.blocked_ips:
                ok, message = self.firewall.block_ip(src_ip)
                self.alert_callback("INFO" if ok else "ERROR", message)

    def raise_alert(self, severity, source_type, attack_type, src_ip, dst_ip, confidence, risk_score, details):
        key = f"{source_type}:{attack_type}:{src_ip}"
        now = time.time()

        if key in self.last_alert_time and now - self.last_alert_time[key] < self.alert_cooldown:
            return

        self.last_alert_time[key] = now
        self.alert_count += 1

        message = (
            f"[{severity}] {source_type} | Attack: {attack_type} | "
            f"Source: {src_ip} | Target: {dst_ip} | "
            f"Confidence: {confidence}% | Risk: {risk_score}/100 | Details: {details}"
        )
        self.alert_callback(source_type, message)
        self._update_stats()

    def _update_stats(self):
        stats = {
            "total_packets": self.total_packets,
            "tcp_count": self.tcp_count,
            "udp_count": self.udp_count,
            "icmp_count": self.icmp_count,
            "other_count": self.other_count,
            "alert_count": self.alert_count,
            "block_count": self.firewall.block_count,
            "learning_mode": self.learning_mode
        }
        self.stats_callback(stats)
