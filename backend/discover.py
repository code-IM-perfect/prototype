import re
import subprocess

COMMON_SUBNET_PORTS = "21,22,25,53,80,110,143,443,465,587,993,995,1433,3306,5432,6379,8080,8443,9200,27017"


def resolve_subnet_ports(port_mode: str = "common", custom_ports: str = None):
    mode = (port_mode or "common").strip().lower()
    if mode == "all":
        return "-p-", "All Ports"
    if mode == "custom":
        cleaned = ",".join(
            token.strip() for token in (custom_ports or "").split(",") if token.strip()
        )
        if not cleaned:
            raise ValueError("Custom port mode requires a comma-separated port list")
        if not re.fullmatch(r"[0-9,\-]+", cleaned):
            raise ValueError("Custom ports must contain only digits, commas, and dashes")
        return cleaned, "Custom Ports"
    return COMMON_SUBNET_PORTS, "Most Common Ports"


def discover_endpoints(network_range: str, port_mode: str = "common", custom_ports: str = None):
    """
    Scan a network range for open ports with service detection.
    Returns list of dicts: {host, port, service, product}
    """
    ports, _ = resolve_subnet_ports(port_mode, custom_ports)

    cmd = [
        "nmap",
        "-Pn",
        "-sV",
        "--open",
        "-T4",
        "-oG",
        "-",
        network_range,
    ]
    if ports == "-p-":
        cmd.insert(4, "-p-")
    else:
        cmd[4:4] = ["-p", ports]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if result.returncode != 0:
            return {"error": result.stderr.strip()}

        endpoints = []
        for line in result.stdout.splitlines():
            matches = re.findall(r"(\d+)/open/tcp//([^/]*)//?([^/]*)", line)
            for port_str, service, product in matches:
                endpoints.append(
                    {
                        "host": _extract_host(line),
                        "port": int(port_str),
                        "service": service.strip(),
                        "product": product.strip().rstrip(","),
                    }
                )

        # Deduplicate by host:port
        seen = set()
        unique = []
        for ep in endpoints:
            key = f"{ep['host']}:{ep['port']}"
            if key not in seen:
                seen.add(key)
                unique.append(ep)

        return unique
    except subprocess.TimeoutExpired:
        return {"error": "Nmap scan timed out"}
    except Exception as e:
        return {"error": str(e)}


def _extract_host(line):
    """Extract host from nmap greppable output line."""
    m = re.search(r"Host:\s+(\S+)", line)
    return m.group(1) if m else "unknown"


def discover_tls_endpoints(network_range: str, port: str = "443"):
    """Legacy function - scan for TLS endpoints on a specific port."""
    result = discover_endpoints(network_range, port_mode="custom", custom_ports=port)
    if isinstance(result, dict) and "error" in result:
        return result
    return [ep["host"] for ep in result]
