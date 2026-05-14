import platform
import subprocess


class FirewallBlocker:
    def __init__(self):
        self.blocked_ips = set()
        self.block_count = 0

    def block_ip(self, ip_address):
        if ip_address in self.blocked_ips:
            return True, "IP already blocked"

        system_name = platform.system().lower()

        try:
            if "windows" in system_name:
                rule_name = f"NIDS_Block_{ip_address}"
                subprocess.run([
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip_address}"
                ], check=True, capture_output=True, text=True)

            elif "linux" in system_name:
                subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)

            else:
                return False, f"Auto-block not supported on {platform.system()}"

            self.blocked_ips.add(ip_address)
            self.block_count += 1
            return True, f"Auto-blocked suspicious IP: {ip_address}"

        except Exception as e:
            return False, f"Failed to block IP {ip_address}: {str(e)}"
