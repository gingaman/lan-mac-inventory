"""Loopback-only HTTP interface for the LAN inventory."""
import argparse
import concurrent.futures
import ipaddress
import json
import pathlib
import subprocess
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from scan import attached_networks, checked_network, parse_arp, probe
from vendor_lookup import load, lookup

ROOT = pathlib.Path(__file__).resolve().parent
LOCK = threading.Lock()

def inventory(cidr=None):
    net = checked_network(cidr, attached_networks()) if cidr else None
    if net:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(probe, net.hosts()))
    records = parse_arp(subprocess.check_output(["arp", "-an"], text=True, timeout=10))
    vendors = load(ROOT / "vendors.tsv")
    rows = [{"ip": ip, "mac": mac, "vendor": lookup(mac, vendors)}
            for ip, mac in sorted(records.items(), key=lambda x: ipaddress.IPv4Address(x[0]))
            if net is None or ipaddress.IPv4Address(ip) in net]
    return {"devices": rows, "vendor_count": len(vendors), "mode": "active" if net else "cache"}

class Handler(BaseHTTPRequestHandler):
    def send_data(self, code, data, kind="application/json"):
        if kind == "application/json":
            data = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def valid_host(self):
        return self.headers.get("Host") == "127.0.0.1:" + str(self.server.server_port)

    def do_GET(self):
        if not self.valid_host():
            return self.send_data(403, {"error": "Invalid host"})
        if self.path in ("/", "/index.html"):
            return self.send_data(200, (ROOT / "docs/index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/status":
            return self.send_data(200, {"local": True, "vendor_count": len(load(ROOT / "vendors.tsv"))})
        self.send_data(404, {"error": "Not found"})

    def do_POST(self):
        origin = "http://127.0.0.1:" + str(self.server.server_port)
        if not self.valid_host() or self.headers.get("Origin") != origin:
            return self.send_data(403, {"error": "Invalid origin"})
        if self.path != "/api/inventory":
            return self.send_data(404, {"error": "Not found"})
        if self.headers.get_content_type() != "application/json":
            return self.send_data(415, {"error": "Expected JSON"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 512:
                raise ValueError("Invalid request length")
            request = json.loads(self.rfile.read(length))
            if not isinstance(request, dict) or request.get("mode") not in ("cache", "active"):
                raise ValueError("Choose cache or active")
            cidr = request.get("cidr") if request["mode"] == "active" else None
            if request["mode"] == "active" and (not isinstance(cidr, str) or not cidr):
                raise ValueError("Enter an authorised local IPv4 subnet")
            if not LOCK.acquire(blocking=False):
                return self.send_data(409, {"error": "Another scan is running"})
            try:
                result = inventory(cidr)
            finally:
                LOCK.release()
            self.send_data(200, result)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            self.send_data(400, {"error": str(error)})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        url = "http://127.0.0.1:" + str(server.server_port)
        print("LAN inventory:", url, flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
