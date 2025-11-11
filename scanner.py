#!/usr/bin/env python3
"""
scanner.py - NetSentinel (enhanced, fixed)
- ARP scan a subnet
- Compare against devices.json
- Options:
    --log         append scan to scan_log.json
    --iface IFACE force interface (en0)
    --auto-add    automatically add unknown MACs to devices.json
    --gui         open small Tkinter GUI to add selected unknowns
    --notify      send macOS desktop notification if unknowns found
"""

import json
import subprocess
import argparse
from datetime import datetime
from scapy.all import ARP, Ether, srp, conf

# ---- Config defaults ----
DEFAULT_TRUSTED = "devices.json"
LOG_FILE = "scan_log.json"

# ---- Util: load/save trusted devices ----
def load_trusted(path=DEFAULT_TRUSTED):
    try:
        with open(path, "r") as f:
            data = json.load(f)
            # list of dicts [{"mac":"..","name":".."}, ...]
            if isinstance(data, list):
                if data and isinstance(data[0], dict):
                    return {d["mac"].upper(): d.get("name","") for d in data}, data
                # list of mac strings
                return {m.upper(): "" for m in data}, data
            # support {"devices": [...]}
            if isinstance(data, dict):
                devs = data.get("devices", [])
                if devs and isinstance(devs[0], dict):
                    return {d["mac"].upper(): d.get("name","") for d in devs}, devs
    except FileNotFoundError:
        return {}, []
    except Exception as e:
        print("Warning: failed to load trusted file:", e)
        return {}, []
    return {}, []

def save_trusted_list(raw_list, path=DEFAULT_TRUSTED):
    """
    raw_list: list of dicts like [{"mac":"AA:BB:CC:...","name":"..."}]
    Overwrites devices.json with the list of dicts (recommended format).
    """
    try:
        with open(path, "w") as f:
            json.dump(raw_list, f, indent=2)
        return True
    except Exception as e:
        print("Error saving trusted list:", e)
        return False

def append_trusted(mac, name="AutoAdded"):
    mac = mac.upper()
    trusted_map, raw = load_trusted(DEFAULT_TRUSTED)
    # convert simple-string list -> dict-list format if needed
    if raw and isinstance(raw[0], str):
        raw = [{"mac": m.upper(), "name": ""} for m in raw]
    if not raw:
        raw = []
    # avoid duplicates
    for d in raw:
        if d.get("mac","").upper() == mac:
            return False  # already exists
    raw.append({"mac": mac, "name": name})
    return save_trusted_list(raw, DEFAULT_TRUSTED)

# ---- ARP scan ----
def arp_scan(ip_range, timeout=3):
    conf.verb = 0
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp
    answered = srp(packet, timeout=timeout, retry=1, verbose=0)[0]
    results = []
    for sent, recv in answered:
        results.append({"ip": recv.psrc, "mac": recv.hwsrc.upper()})
    return results

# ---- Logging ----
def save_log(results, path=LOG_FILE):
    entry = {"timestamp": datetime.utcnow().isoformat(), "results": results}
    try:
        with open(path, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception as e:
        print("Warning: could not write log:", e)

# ---- macOS Notification (uses osascript) ----
def notify_macos(title, message):
    try:
        safe_title = title.replace('"', '\\"')
        safe_msg = message.replace('"', '\\"')
        script = f'display notification "{safe_msg}" with title "{safe_title}"'
        subprocess.run(["osascript", "-e", script], check=False)
    except Exception as e:
        print("Notify failed:", e)

# ---- Simple Tkinter GUI for adding devices ----
def gui_add_devices(unknown_list):
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox
    except Exception:
        print("GUI not available (tkinter missing).")
        return

    root = tk.Tk()
    root.title("NetSentinel - Add Unknown Devices")
    root.geometry("520x300")
    root.resizable(False, False)

    lbl = ttk.Label(root, text="Unknown devices detected — select to add to trusted list:")
    lbl.pack(padx=8, pady=(8,4))

    cols = ("IP","MAC")
    tree = ttk.Treeview(root, columns=cols, show="headings", selectmode="extended", height=8)
    tree.heading("IP", text="IP")
    tree.heading("MAC", text="MAC")
    tree.column("IP", width=220)
    tree.column("MAC", width=260)
    for d in unknown_list:
        tree.insert("", "end", values=(d["ip"], d["mac"]))
    tree.pack(padx=8, pady=6)

    def add_selected():
        sel = tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select one or more devices to add.")
            return
        added = []
        for s in sel:
            ip, mac = tree.item(s,"values")
            name = f"Auto-{ip.replace('.','-')}"
            ok = append_trusted(mac, name)
            if ok:
                added.append(mac)
        if added:
            messagebox.showinfo("Added", f"Added {len(added)} device(s) to trusted list.")
        else:
            messagebox.showinfo("No new entries", "Selected devices were already trusted or save failed.")
        root.destroy()

    def add_all():
        added = 0
        for d in unknown_list:
            mac = d["mac"]
            name = f"Auto-{d['ip'].replace('.','-')}"
            if append_trusted(mac, name):
                added += 1
        messagebox.showinfo("Added", f"Added {added} device(s).")
        root.destroy()

    btn_frame = ttk.Frame(root)
    btn_frame.pack(padx=8, pady=8, fill="x")

    add_btn = ttk.Button(btn_frame, text="Add Selected", command=add_selected)
    add_btn.pack(side="left", padx=(0,6))
    add_all_btn = ttk.Button(btn_frame, text="Add All", command=add_all)
    add_all_btn.pack(side="left", padx=(0,6))
    cancel_btn = ttk.Button(btn_frame, text="Cancel", command=root.destroy)
    cancel_btn.pack(side="right")

    root.mainloop()

# ---- Main CLI and logic ----
def main():
    parser = argparse.ArgumentParser(description="NetSentinel scanner (with notifications & add feature)")
    parser.add_argument("-r","--range", required=True, help="IP range to scan (e.g., 192.168.1.0/24)")
    parser.add_argument("--trusted", default=DEFAULT_TRUSTED, help="Trusted devices file (devices.json)")
    parser.add_argument("--iface", default=None, help="Network interface (e.g., en0)")
    parser.add_argument("--log", action="store_true", help="Append scan to log file")
    parser.add_argument("--auto-add", action="store_true", dest="auto_add", help="Automatically append unknown devices to trusted list")
    parser.add_argument("--gui", action="store_true", help="Open GUI to add selected unknown devices")
    parser.add_argument("--notify", action="store_true", help="Send macOS notification on unknown devices")
    args = parser.parse_args()

    if args.iface:
        conf.iface = args.iface

    trusted_map, _ = load_trusted(args.trusted)
    print(f">>> Loaded {len(trusted_map)} trusted devices")

    print(f">>> Scanning {args.range} on iface {conf.iface} ...")
    results = arp_scan(args.range)
    print(f">>> Found {len(results)} devices")

    known, unknown = [], []
    for r in results:
        if r["mac"].upper() in trusted_map:
            r["name"] = trusted_map[r["mac"].upper()]
            known.append(r)
        else:
            unknown.append(r)

    print("\n== Known Devices ==")
    for k in known:
        print(k["ip"], k["mac"], k.get("name",""))

    print("\n== Unknown Devices ==")
    for u in unknown:
        print(u["ip"], u["mac"])

    if args.log:
        save_log(results)
        print(f">>> Log written to {LOG_FILE}")

    if unknown:
        if args.notify:
            notify_macos("NetSentinel", f"{len(unknown)} unknown device(s) detected on your Wi-Fi")

        if args.auto_add:
            added = 0
            for d in unknown:
                mac = d["mac"]
                name = f"Auto-{d['ip'].replace('.','-')}"
                if append_trusted(mac, name):
                    added += 1
            print(f">>> Auto-added {added} unknown device(s) to {DEFAULT_TRUSTED}")

        if args.gui:
            gui_add_devices(unknown)

        if not args.auto_add and not args.gui:
            print("\nTo add unknown devices, re-run with --auto-add or --gui to add interactively.")
    else:
        print("\n✅ All devices are trusted.")

if __name__ == "__main__":
    main()
