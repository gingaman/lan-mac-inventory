"""Read-only ARP inventory; optional bounded discovery on an attached LAN."""
import argparse
import concurrent.futures
import csv
import ipaddress
import re
import subprocess
import sys
import platform
from vendor_lookup import load, lookup

MAC = re.compile(r"(?<![\da-fA-F:])(?:[\da-fA-F]{1,2}:){5}[\da-fA-F]{1,2}(?![\da-fA-F:])")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def parse_arp(text):
    records = {}
    for line in text.splitlines():
        ip, mac = IP.search(line), MAC.search(line)
        if not ip or not mac:
            continue
        try:
            address = ipaddress.IPv4Address(ip.group())
        except ValueError:
            continue
        normal = ":".join(part.zfill(2).lower() for part in mac.group().split(":"))
        if address.is_multicast or address.is_unspecified or normal in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        records[str(address)] = normal
    return records

def attached_networks():
    # ifconfig is native on macOS; iproute2 is standard on Linux.
    if platform.system() == "Darwin":
        output = subprocess.check_output(["/sbin/ifconfig"], text=True)
        for ip, mask in re.findall(r"\binet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", output):
            yield ipaddress.IPv4Network((ip, str(ipaddress.IPv4Address(int(mask,16)))), strict=False)
    elif platform.system() == "Linux":
        output = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "up"], text=True)
        for cidr in re.findall(r"\binet (\d+\.\d+\.\d+\.\d+/\d+)", output):
            yield ipaddress.IPv4Interface(cidr).network
    else:
        raise ValueError("Only macOS and Linux are supported")

def checked_network(cidr, attached):
    net = ipaddress.IPv4Network(cidr, strict=True)
    # Deliberately limit active discovery to RFC1918, directly attached /24 or smaller.
    private = [ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
    if not 24 <= net.prefixlen <= 30 or not any(net.subnet_of(p) for p in private):
        raise ValueError("Use an RFC1918 /24 to /30 subnet")
    if not any(net.subnet_of(n) for n in attached):
        raise ValueError("Subnet is not directly attached")
    return net

def probe(ip):
    timeout = "500" if platform.system() == "Darwin" else "1"
    try:
        subprocess.run(["ping", "-n", "-c", "1", "-W", timeout, str(ip)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    except subprocess.TimeoutExpired:
        pass

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scan", metavar="CIDR", help="Opt-in discovery of an authorised attached private subnet")
    p.add_argument("--vendors", default="vendors.tsv")
    p.add_argument("--csv", metavar="FILE")
    a = p.parse_args()
    try:
        if a.scan:
            net = checked_network(a.scan, attached_networks())
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                list(pool.map(probe, net.hosts()))
        records = parse_arp(subprocess.check_output(["arp", "-an"], text=True))
        vendors = load(a.vendors)
        rows = [(ip, mac, lookup(mac, vendors)) for ip, mac in sorted(records.items(), key=lambda item: ipaddress.IPv4Address(item[0])) if not a.scan or ipaddress.IPv4Address(ip) in net]
        print(f"{'IPv4 address':16} {'MAC address':19} Vendor")
        for ip, mac, name in rows:
            print(f"{ip:16} {mac:19} {name}")
        if a.csv:
            with open(a.csv, "w", newline="", encoding="utf-8") as out:
                writer = csv.writer(out)
                writer.writerow(("ip","mac","vendor"))
                writer.writerows(rows)
        if not vendors:
            print("No vendor database loaded; run vendor_lookup.py to download the IEEE registries.", file=sys.stderr)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.exit(1, f"Error: {error}\n")

if __name__ == "__main__":
    main()
