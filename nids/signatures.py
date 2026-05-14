class SignatureEngine:
    def __init__(self):
        self.suspicious_ports = {
            21, 22, 23, 25, 53, 69, 80, 110, 111, 135, 137, 138, 139,
            143, 389, 443, 445, 1433, 3306, 3389, 4444, 8080
        }
        self.brute_force_ports = {21, 22, 23, 25, 110, 143, 3389}
        self.web_ports = {80, 443, 8080}
        self.suspicious_keywords = [
            "sqlmap", "union select", "drop table", "insert into", "delete from",
            "/bin/sh", "/etc/passwd", "cmd.exe", "powershell", "nmap", "masscan",
            "nikto", "hydra", "exploit", "malware", "attack", "xss", "<script>",
            "select * from", "or 1=1", "wget ", "curl ", "nc -e", "reverse shell"
        ]

    def detect(self, src_ip, dst_ip, protocol, dst_port, payload_text):
        alerts = []

        if dst_port in self.suspicious_ports:
            alerts.append({
                "severity": "MEDIUM",
                "source_type": "SIGNATURE",
                "attack_type": "Suspicious Service Access",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "confidence": 70,
                "risk_score": 55,
                "details": f"Connection to suspicious/monitored port {dst_port} over {protocol}"
            })

        if payload_text:
            for keyword in self.suspicious_keywords:
                if keyword in payload_text:
                    alerts.append({
                        "severity": "HIGH",
                        "source_type": "SIGNATURE",
                        "attack_type": self.map_keyword_to_attack(keyword, dst_port),
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "confidence": 90,
                        "risk_score": 85,
                        "details": f"Suspicious payload keyword '{keyword}' detected"
                    })
                    break

        return alerts

    def map_keyword_to_attack(self, keyword, dst_port):
        if keyword in ["sqlmap", "union select", "drop table", "select * from", "or 1=1", "insert into", "delete from"]:
            return "SQL Injection Attempt"
        if keyword in ["<script>", "xss"]:
            return "Cross-Site Scripting Attempt"
        if keyword in ["nmap", "masscan", "nikto"]:
            return "Reconnaissance / Scanner Activity"
        if keyword == "hydra":
            return "Brute Force Tool Activity"
        if keyword in ["/bin/sh", "cmd.exe", "powershell", "nc -e", "reverse shell", "wget ", "curl "]:
            return "Remote Command / Reverse Shell Attempt"
        if dst_port in self.web_ports:
            return "Web Attack Attempt"
        return "Suspicious Payload Attack"
