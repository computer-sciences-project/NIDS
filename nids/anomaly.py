import statistics


class AnomalyEngine:
    def __init__(self, window_seconds=10):
        self.window_seconds = window_seconds
        self.default_thresholds = {
            "packet_rate": 80,
            "syn_flood": 25,
            "icmp_flood": 20,
            "udp_flood": 30,
            "port_scan": 12,
            "brute_force": 20,
            "payload_hits": 3,
            "exfil_bytes": 300000
        }
        self.baseline = {
            "packet_rate_mean": 20,
            "packet_rate_std": 10,
            "unique_ports_mean": 5,
            "unique_ports_std": 3,
            "icmp_mean": 5,
            "icmp_std": 3,
            "udp_mean": 10,
            "udp_std": 5
        }
        self.packet_rate_samples = []
        self.unique_port_samples = []
        self.icmp_samples = []
        self.udp_samples = []

    def collect_baseline_sample(self, packet_rate, unique_ports, icmp_count, udp_count):
        self.packet_rate_samples.append(packet_rate)
        self.unique_port_samples.append(unique_ports)
        self.icmp_samples.append(icmp_count)
        self.udp_samples.append(udp_count)

    def finalize_baseline(self):
        def safe_mean_std(values, fallback_mean, fallback_std):
            if not values:
                return fallback_mean, fallback_std
            if len(values) == 1:
                return values[0], fallback_std
            return statistics.mean(values), max(statistics.pstdev(values), 1)

        pr_mean, pr_std = safe_mean_std(self.packet_rate_samples, 20, 10)
        up_mean, up_std = safe_mean_std(self.unique_port_samples, 5, 3)
        ic_mean, ic_std = safe_mean_std(self.icmp_samples, 5, 3)
        udp_mean, udp_std = safe_mean_std(self.udp_samples, 10, 5)

        self.baseline = {
            "packet_rate_mean": pr_mean,
            "packet_rate_std": pr_std,
            "unique_ports_mean": up_mean,
            "unique_ports_std": up_std,
            "icmp_mean": ic_mean,
            "icmp_std": ic_std,
            "udp_mean": udp_mean,
            "udp_std": udp_std
        }

    def detect(self, src_ip, dst_ip, dst_port, packet_rate, syn_count, udp_count,
               icmp_count, conn_attempts, payload_hits, unique_ports, total_bytes):
        anomaly_score = self.calculate_anomaly_score(packet_rate, unique_ports, icmp_count, udp_count)
        alert = None

        if syn_count >= self.default_thresholds["syn_flood"]:
            alert = self._make_alert("SYN Flood", "HIGH", src_ip, dst_ip, min(95, 60 + syn_count),
                                     min(100, 70 + syn_count // 2), f"{syn_count} SYN packets in {self.window_seconds}s")
            if syn_count > 40:
                alert["severity"] = "CRITICAL"

        elif icmp_count >= self.default_thresholds["icmp_flood"]:
            alert = self._make_alert("ICMP Flood / Ping Flood", "HIGH", src_ip, dst_ip, min(95, 60 + icmp_count),
                                     min(100, 65 + icmp_count // 2), f"{icmp_count} ICMP packets in {self.window_seconds}s")

        elif udp_count >= self.default_thresholds["udp_flood"]:
            alert = self._make_alert("UDP Flood", "HIGH", src_ip, dst_ip, min(95, 55 + udp_count),
                                     min(100, 65 + udp_count // 2), f"{udp_count} UDP packets in {self.window_seconds}s")

        elif unique_ports >= self.default_thresholds["port_scan"]:
            severity = "HIGH" if unique_ports > 20 else "MEDIUM"
            alert = self._make_alert("Port Scan", severity, src_ip, dst_ip, min(95, 55 + unique_ports * 2),
                                     min(100, 60 + unique_ports * 2),
                                     f"Accessed {unique_ports} different destination ports in {self.window_seconds}s")

        elif conn_attempts >= self.default_thresholds["brute_force"] and dst_port in {21, 22, 23, 25, 110, 143, 3389}:
            alert = self._make_alert("Brute Force Attempt", "HIGH", src_ip, dst_ip, min(90, 50 + conn_attempts),
                                     min(100, 55 + conn_attempts),
                                     f"Repeated connection attempts to sensitive service port {dst_port}")

        elif total_bytes >= self.default_thresholds["exfil_bytes"] and packet_rate > self.default_thresholds["packet_rate"] // 2:
            alert = self._make_alert("Possible Data Exfiltration", "HIGH", src_ip, dst_ip, 75, 80,
                                     f"Large outbound payload volume detected: {total_bytes} bytes in {self.window_seconds}s")

        elif payload_hits >= self.default_thresholds["payload_hits"]:
            alert = self._make_alert("Reconnaissance / Attack Preparation", "HIGH", src_ip, dst_ip, 80, 72,
                                     "Multiple suspicious payload patterns seen from source")

        elif anomaly_score >= 80:
            severity = "HIGH" if anomaly_score >= 90 else "MEDIUM"
            alert = self._make_alert("Unknown Anomalous Attack", severity, src_ip, dst_ip,
                                     60 + min(30, anomaly_score // 4), min(100, anomaly_score),
                                     f"Behavior deviates from baseline: packet_rate={packet_rate}, unique_ports={unique_ports}, icmp={icmp_count}, udp={udp_count}")

        return alert

    def calculate_anomaly_score(self, packet_rate, unique_ports, icmp_count, udp_count):
        score = 0
        score += self._zscore_score(packet_rate, self.baseline["packet_rate_mean"], self.baseline["packet_rate_std"], 35)
        score += self._zscore_score(unique_ports, self.baseline["unique_ports_mean"], self.baseline["unique_ports_std"], 25)
        score += self._zscore_score(icmp_count, self.baseline["icmp_mean"], self.baseline["icmp_std"], 20)
        score += self._zscore_score(udp_count, self.baseline["udp_mean"], self.baseline["udp_std"], 20)
        return min(100, int(score))

    def _zscore_score(self, value, mean, std, scale):
        if std <= 0:
            std = 1
        z = (value - mean) / std
        if z <= 1:
            return 0
        return min(scale, (z - 1) * (scale / 3))

    def _make_alert(self, attack_type, severity, src_ip, dst_ip, confidence, risk_score, details):
        return {
            "severity": severity,
            "source_type": "ANOMALY",
            "attack_type": attack_type,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "confidence": confidence,
            "risk_score": risk_score,
            "details": details
        }
