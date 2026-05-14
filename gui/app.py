import time
import tkinter as tk
from tkinter import messagebox, scrolledtext

from nids.core import AdvancedHybridNIDS, sniff


class NIDSGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Hybrid NIDS / Unknown Attack Detector")
        self.root.geometry("1200x760")
        self.root.configure(bg="#f4f6f8")

        self.nids = AdvancedHybridNIDS(self.add_alert, self.update_stats)
        self.create_widgets()

    def create_widgets(self):
        header = tk.Label(
            self.root,
            text="Advanced Hybrid NIDS / IPS Prototype",
            font=("Arial", 21, "bold"),
            bg="#111827",
            fg="white",
            pady=15
        )
        header.pack(fill=tk.X)

        main_frame = tk.Frame(self.root, bg="#f4f6f8")
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        left_frame = tk.Frame(main_frame, bg="#f4f6f8")
        left_frame.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))

        right_frame = tk.Frame(main_frame, bg="#f4f6f8")
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self._create_controls(left_frame)
        self._create_status(left_frame)
        self._create_stats(left_frame)
        self._create_detection_info(left_frame)
        self._create_logs(right_frame)

        footer = tk.Label(
            self.root,
            text="Run as Administrator/root for sniffing. Install Scapy and Npcap on Windows.",
            font=("Arial", 9),
            bg="#e5e7eb",
            fg="#111827",
            pady=5
        )
        footer.pack(fill=tk.X)

    def _create_controls(self, parent):
        control_frame = tk.LabelFrame(parent, text="Controls", font=("Arial", 12, "bold"), padx=10, pady=10)
        control_frame.pack(fill=tk.X, pady=5)

        self.start_btn = tk.Button(control_frame, text="Start Monitoring", width=20,
                                   font=("Arial", 11, "bold"), bg="#16a34a", fg="white",
                                   command=self.start_monitoring)
        self.start_btn.pack(pady=4)

        self.stop_btn = tk.Button(control_frame, text="Stop Monitoring", width=20,
                                  font=("Arial", 11, "bold"), bg="#dc2626", fg="white",
                                  state=tk.DISABLED, command=self.stop_monitoring)
        self.stop_btn.pack(pady=4)

        self.clear_btn = tk.Button(control_frame, text="Clear Logs", width=20,
                                   font=("Arial", 11, "bold"), bg="#2563eb", fg="white",
                                   command=self.clear_logs)
        self.clear_btn.pack(pady=4)

        self.auto_block_var = tk.BooleanVar(value=False)
        auto_block_check = tk.Checkbutton(control_frame, text="Enable Auto-Block",
                                          variable=self.auto_block_var, bg="#f4f6f8",
                                          font=("Arial", 10, "bold"), command=self.toggle_auto_block)
        auto_block_check.pack(anchor="w", pady=5)

    def _create_status(self, parent):
        status_frame = tk.LabelFrame(parent, text="Status", font=("Arial", 12, "bold"), padx=10, pady=10)
        status_frame.pack(fill=tk.X, pady=5)

        self.status_label = tk.Label(status_frame, text="Stopped", font=("Arial", 12, "bold"), fg="red")
        self.status_label.pack(anchor="w")

        self.mode_label = tk.Label(status_frame, text="Mode: Idle", font=("Arial", 10))
        self.mode_label.pack(anchor="w", pady=2)

    def _create_stats(self, parent):
        stats_frame = tk.LabelFrame(parent, text="Traffic Statistics", font=("Arial", 12, "bold"), padx=10, pady=10)
        stats_frame.pack(fill=tk.X, pady=5)

        self.stats_labels = {}
        stats_items = [
            ("Total Packets", "total_packets"),
            ("TCP", "tcp_count"),
            ("UDP", "udp_count"),
            ("ICMP", "icmp_count"),
            ("Other", "other_count"),
            ("Alerts", "alert_count"),
            ("Blocked IPs", "block_count")
        ]

        for text, key in stats_items:
            row = tk.Frame(stats_frame, bg="white")
            row.pack(fill=tk.X, pady=2)
            tk.Label(row, text=f"{text}:", width=14, anchor="w", font=("Arial", 10, "bold")).pack(side=tk.LEFT)
            label = tk.Label(row, text="0", font=("Arial", 10))
            label.pack(side=tk.LEFT)
            self.stats_labels[key] = label

    def _create_detection_info(self, parent):
        info_frame = tk.LabelFrame(parent, text="Detection Capability", font=("Arial", 12, "bold"), padx=10, pady=10)
        info_frame.pack(fill=tk.BOTH, expand=False, pady=5)

        info_text = (
            "Signature-based:\n"
            "- SQL injection pattern\n"
            "- Reverse shell pattern\n"
            "- Nmap / Hydra / scanner pattern\n"
            "- Suspicious payloads\n\n"
            "Anomaly-based:\n"
            "- SYN flood\n"
            "- UDP flood\n"
            "- ICMP flood\n"
            "- Port scan\n"
            "- Brute force\n"
            "- Possible exfiltration\n"
            "- Unknown anomalous attack\n"
        )
        tk.Label(info_frame, text=info_text, justify=tk.LEFT, anchor="w", font=("Arial", 10)).pack(anchor="w")

    def _create_logs(self, parent):
        log_frame = tk.LabelFrame(parent, text="Live Alerts / Attack Identification", font=("Arial", 12, "bold"), padx=10, pady=10)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log_area = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD, font=("Consolas", 10),
                                                  bg="black", fg="lime", insertbackground="white")
        self.log_area.pack(fill=tk.BOTH, expand=True)

        self.log_area.tag_config("INFO", foreground="cyan")
        self.log_area.tag_config("SIGNATURE", foreground="yellow")
        self.log_area.tag_config("ANOMALY", foreground="orange")
        self.log_area.tag_config("ERROR", foreground="red")

    def toggle_auto_block(self):
        self.nids.enable_auto_block = self.auto_block_var.get()
        state = "enabled" if self.nids.enable_auto_block else "disabled"
        self.add_alert("INFO", f"Auto-block is {state}")

    def start_monitoring(self):
        if sniff is None:
            messagebox.showerror("Missing Dependency", "Scapy is not installed.\nRun: pip install scapy")
            return

        self.nids.start()
        self.status_label.config(text="Running", fg="green")
        self.mode_label.config(text="Mode: Learning baseline")
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)

    def stop_monitoring(self):
        self.nids.stop()
        self.status_label.config(text="Stopped", fg="red")
        self.mode_label.config(text="Mode: Idle")
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)

    def clear_logs(self):
        self.log_area.delete("1.0", tk.END)

    def add_alert(self, alert_type, message):
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{timestamp}] [{alert_type}] {message}\n"
        self.log_area.insert(tk.END, line, alert_type)
        self.log_area.see(tk.END)

    def update_stats(self, stats):
        for key, value in stats.items():
            if key in self.stats_labels:
                self.stats_labels[key].config(text=str(value))

        if stats.get("learning_mode") is True:
            self.mode_label.config(text="Mode: Learning baseline")
        else:
            self.mode_label.config(text="Mode: Active detection")
