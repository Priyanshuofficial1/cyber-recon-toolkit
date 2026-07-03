import argparse
import json
import socket
from datetime import datetime, timezone


COMMON_PORTS = [21, 22, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 6379, 8080]


def parse_ports(value):
    if not value:
        return COMMON_PORTS
    ports = []
    for part in value.split(","):
        port = int(part.strip())
        if port < 1 or port > 65535:
            raise argparse.ArgumentTypeError(f"Invalid port: {port}")
        ports.append(port)
    return sorted(set(ports))


def scan_port(host, port, timeout):
    result = {"port": port, "state": "closed", "banner": ""}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            result["state"] = "open"
            try:
                sock.sendall(b"\r\n")
                banner = sock.recv(128).decode("utf-8", errors="ignore").strip()
                result["banner"] = banner
            except (socket.timeout, OSError):
                pass
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
    return result


def run_scan(host, ports, timeout):
    return {
        "host": host,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "ports": [scan_port(host, port, timeout) for port in ports],
    }


def main():
    parser = argparse.ArgumentParser(description="Authorized TCP recon toolkit")
    parser.add_argument("--host", required=True, help="Target host you are authorized to scan")
    parser.add_argument("--ports", type=parse_ports, default=COMMON_PORTS, help="Comma-separated ports")
    parser.add_argument("--timeout", type=float, default=1.0, help="Connection timeout in seconds")
    parser.add_argument("--output", help="Optional JSON report path")
    args = parser.parse_args()

    report = run_scan(args.host, args.ports, args.timeout)
    open_ports = [item for item in report["ports"] if item["state"] == "open"]

    print(f"Host: {report['host']}")
    if open_ports:
        print("Open ports:")
        for item in open_ports:
            banner = f" | {item['banner']}" if item["banner"] else ""
            print(f"- {item['port']}/tcp open{banner}")
    else:
        print("No open ports found in the selected list.")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
        print(f"Saved report to {args.output}")


if __name__ == "__main__":
    main()

