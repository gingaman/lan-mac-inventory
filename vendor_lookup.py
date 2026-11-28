"""Offline IEEE registry lookup, shared with the C++ example via TSV."""
import argparse
import csv
import pathlib
import re
import urllib.request

REGISTRIES = {
    6: "https://standards-oui.ieee.org/oui/oui.csv",
    7: "https://standards-oui.ieee.org/oui28/mam.csv",
    9: "https://standards-oui.ieee.org/oui36/oui36.csv",
}

def update(destination):
    entries = {}
    for length, url in REGISTRIES.items():
        with urllib.request.urlopen(url, timeout=45) as response:
            lines = (line.decode("utf-8-sig") for line in response)
            for row in csv.DictReader(lines):
                prefix = row["Assignment"].strip().upper()
                if len(prefix) == length and re.fullmatch(r"[0-9A-F]+", prefix):
                    entries[prefix] = " ".join(row["Organization Name"].split())
    if not all(any(len(p) == n for p in entries) for n in REGISTRIES):
        raise ValueError("Registry download incomplete")
    destination = pathlib.Path(destination)
    temporary = destination.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as out:
        for prefix, name in sorted(entries.items()):
            out.write(prefix + "\t" + name + "\n")
    temporary.replace(destination)
    print(f"Stored {len(entries)} IEEE prefixes in {destination}")

def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return dict(line.rstrip("\r\n").split("\t", 1) for line in f if "\t" in line)
    except FileNotFoundError:
        return {}

def lookup(mac, vendors):
    compact = mac.replace(":", "").upper()
    first = int(compact[:2], 16)
    if first & 1:
        return "Multicast/broadcast"
    if first & 2:
        return "Locally administered (vendor not reliable)"
    for length in (9, 7, 6):
        if compact[:length] in vendors:
            return vendors[compact[:length]]
    return "Unknown"

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", default="vendors.tsv")
    update(p.parse_args().output)
