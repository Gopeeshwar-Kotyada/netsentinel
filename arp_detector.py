#!/usr/bin/env python3
"""
arp_detector.py - NetSentinel ARP Spoofing Detector

Usage examples:
sudo -E env "PATH=$PWD/venv/bin:$PATH" python3 arp_detector.py --iface en0 --trusted devices.json --log
sudo -E env "PATH=$PWD/venv/bin:$PATH" python3 arp_detector.py --iface en0 --threshold 1 --notify
"""

import argparse
import json
import time
import subprocess
from datetime import datetime
from collections import defaultdict, deque

from scapy.all import sniff, ARP, conf

# Config
DEFAULT_TRUSTED = "devices.json"
LOG_FILE = "arp_alerts.log"

def load_trusted(path=DEFAULT_TRUSTED):
    try:
        with open(path) as f:
            data = json.load(f)
            if isinstance(data, list) and data and isinstance(data[0], dict):
                return {d['mac'].upper(): d.get('name','') for d in data}
            if isinstance(data, list):
                # list of strings
                return {m.upper(): "" for m in data}
            if isinstance(data, dict):
                devs = data.get("devices", [])
                if devs and isinstance(devs[0], dict):
                    return {d['mac'].upper(): d.get('name','') for d in devs}
    except Exception:
        pass
    return {}

def notify_macos(title, message):
    try:
        safe_title = title.replace('"', '\\"')
        safe_msg = message.replace('"', '\\"')
        script = f'display notification "{safe_msg}" with title "{safe_title}"'
        subprocess.run(["osascript", "-e", script], check=False)
    except Exception:
        pass

def log_event(entry, path=LOG_FILE):
    try:
        with open(path, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass

class ARPDetector:
    def __init__(self, trusted_map=None, threshold=1, notify=False, iface=None, keep_history=5):
        self.ip_to_mac = {}            # ip -> mac (last seen)
        self.ip_history = defaultdict(lambda: deque(maxlen=keep_history))  # ip -> last N macs
        self.change_count = defaultdict(int)  # ip -> times changed
        self.trusted = trusted_map if trusted_map else {}
        self.threshold = int(threshold)
        self.notify = notify
        if iface:
            conf.iface = iface
        print(f">>> ARP Detector listening on iface: {conf.iface}  (threshold={self.threshold})")

    def handle_pkt(self, pkt):
        # Interested only in ARP is-at / replies
        if not pkt.haslayer(ARP):
            return
        arp = pkt[ARP]
        # ARP op: 2 == is-at (response)
        if arp.op != 2:
            return
        ip = arp.psrc
        mac = arp.hwsrc.upper()
        ts = datetime.utcnow().isoformat() + "Z"

        # If the mac is trusted and mapping matches, ignore noise
        if mac in self.trusted:
            # update mapping but don't alert for trusted->others changes immediately
            prev = self.ip_to_mac.get(ip)
            self.ip_to_mac[ip] = mac
            self.ip_history[ip].append((mac, ts))
            return

        prev_mac = self.ip_to_mac.get(ip)
        # If unseen, set and continue
        if prev_mac is None:
            self.ip_to_mac[ip] = mac
            self.ip_history[ip].append((mac, ts))
            return

        # If same as previous, update history and continue
        if prev_mac == mac:
            self.ip_history[ip].append((mac, ts))
            return

        # MAC changed for same IP -> suspicious
        self.change_count[ip] += 1
        self.ip_history[ip].append((mac, ts))
        self.ip_to_mac[ip] = mac  # update to latest (we still record change_count)

        entry = {
            "timestamp": ts,
            "ip": ip,
            "prev_mac": prev_mac,
            "new_mac": mac,
            "count": self.change_count[ip]
        }
        print("ALERT: ARP mapping change detected:", entry)
        log_event({"type":"arp_change", **entry})

        if self.change_count[ip] >= self.threshold:
            msg = f"Possible ARP spoofing: {ip} changed {self.change_count[ip]} time(s) (prev={prev_mac}, now={mac})"
            print("!!!", msg)
            log_event({"type":"arp_alert","timestamp":ts,"ip":ip,"prev_mac":prev_mac,"new_mac":mac,"count":self.change_count[ip]})
            if self.notify:
                notify_macos("NetSentinel - ARP Alert", msg)

    def start(self):
        # sniff ARP packets indefinitely
        sniff(filter="arp", prn=self.handle_pkt, store=0)

def main():
    parser = argparse.ArgumentParser(description="NetSentinel ARP Spoofing Detector")
    parser.add_argument("--iface", help="Network interface (e.g., en0)")
    parser.add_argument("--trusted", default=DEFAULT_TRUSTED, help="Trusted devices JSON")
    parser.add_argument("--threshold", type=int, default=1, help="Changes before alerting (default 1)")
    parser.add_argument("--notify", action="store_true", help="Send macOS desktop notification on alert")
    parser.add_argument("--log", action="store_true", help="Enable logging of ARP events to file")
    args = parser.parse_args()

    if args.iface:
        conf.iface = args.iface

    trusted = load_trusted(args.trusted)
    detector = ARPDetector(trusted_map=trusted, threshold=args.threshold, notify=args.notify, iface=args.iface)

    try:
        detector.start()
    except KeyboardInterrupt:
        print("\nStopping ARP detector (KeyboardInterrupt).")
    except Exception as e:
        print("Error in sniffer:", e)

if __name__ == "__main__":
    main()
