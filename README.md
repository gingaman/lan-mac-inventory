# LAN MAC Inventory — Python and C++

Two educational implementations of IPv4 local-network inventory. Read the operating system's ARP cache, normalise MAC addresses and match the longest IEEE manufacturer prefix (MA-L /24, MA-M /28, MA-S /36). Both use the same offline TSV registry. No API key, cloud MAC lookup, external scanning or third-party Python package is needed.

## Build and run

macOS and Linux are supported by design. Linux needs iproute2, net-tools and ping; C++ also needs a C++17 compiler and make.

    python3 scan.py
    make
    ./inventory

These commands only read the existing ARP cache. Optional active discovery sends one ICMP echo request per address on a directly attached RFC1918 /24 to /30 subnet, with at most 12 concurrent probes. Use only networks you own or are authorised to inspect. Example subnet (change to your own):

    python3 scan.py --scan 192.168.1.0/24 --csv devices.csv
    ./inventory --scan 192.168.1.0/24 --csv devices.csv

## Offline vendor database

    python3 vendor_lookup.py

This downloads the official public IEEE MA-L, MA-M and MA-S CSV registries and converts them to vendors.tsv. No local device identifiers are sent. See https://standards.ieee.org/products-programs/regauth/ for registry information. The database is not bundled or committed. Both tools use longest-prefix matching and flag locally administered MACs rather than guessing their vendor. Use --vendors to select a different TSV.

ARP is IPv4 and local-link only; routers, isolated Wi-Fi clients, sleeping hosts and firewalls can prevent discovery. An ARP entry may be stale. MAC assignment identifies an organisation, not necessarily the brand or model of the finished device. A failed ping does not necessarily mean the host is absent. No IPv6, SNMP, port scanning or OS fingerprinting is implemented. CSV output is local and may contain sensitive device identifiers; do not publish real inventories.

## Tests

    make test

Synthetic fixtures cover parsing, normalisation, incomplete entries, vendor-prefix precedence and subnet bounds. These tests do not transmit packets. No actual network inventory or registry is included in Git history.

## HTML / JavaScript interface

Try the [hosted demonstration](https://gingaman.github.io/lan-mac-inventory/) using synthetic data. It does not scan your network: browsers cannot access the ARP cache or raw network interfaces.

To use real network discovery on your own Mac or Linux machine:

    python3 vendor_lookup.py
    python3 web_ui.py

The local interface opens at http://127.0.0.1:8766. Click Read ARP cache for passive results, or enter an authorised attached private subnet and click Scan subnet. Search results and export CSV using the browser. The HTTP server binds to loopback only and checks Host and Origin. No telemetry, third-party assets or cloud lookup. Stop the server with Ctrl+C. Do not expose it via a reverse proxy.

The local web interface reuses the Python scanner and vendor lookup. C++ remains a separate CLI implementation. The static HTML page can also be opened directly in demo mode.
