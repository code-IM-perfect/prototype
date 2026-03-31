import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin
import time
import re
import subprocess
import os
import json
import socket
from backend.state import cancellation_flags


def is_host_alive(host: str, timeout: int = 2) -> bool:
    """
    Sanity check to see if a domain is alive.
    Attempts DNS resolution and a quick TCP connection to port 443 or 80.
    """
    try:
        # DNS Resolution check
        socket.gethostbyname(host)
        
        # TCP connection check on common web ports
        for port in [443, 80]:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((host, port)) == 0:
                    return True
        return False
    except (socket.gaierror, socket.timeout):
        return False
    except Exception:
        return False


def _is_first_party_host(host: str, base_domain: str) -> bool:
    host = (host or "").split(":", 1)[0].strip().lower()
    base_domain = (base_domain or "").strip().lower()
    return bool(host) and (
        host == base_domain or host.endswith("." + base_domain)
    )


def _normalize_host(host: str) -> str:
    return (host or "").split(":", 1)[0].strip().lower().strip(".")

def get_subdomains(domain: str, mission_id: int = None):
    """
    Enumerates subdomains using subfinder (passive sources) 
    and crt.sh as a fallback.
    """
    subdomains = set()
    binary_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'subfinder')
    
    if os.path.exists(binary_path):
        try:
            if mission_id and cancellation_flags.get(mission_id): return []
            cmd = [binary_path, "-d", domain, "-silent"]
            result = subprocess.run(cmd, capture_output=True, timeout=30)
            output = result.stdout.decode('utf-8', errors='ignore')
            for line in output.splitlines():
                line = line.strip().lower()
                if line and line.endswith(domain) and line != domain:
                    subdomains.add(line)
        except Exception as e:
            print(f"subfinder error for {domain}: {e}")

    # Fallback to crt.sh if subfinder found nothing or failed
    if not subdomains:
        try:
            if mission_id and cancellation_flags.get(mission_id): return []
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) QPSS/1.0'}
            r = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20, headers=headers, verify=False)
            if r.status_code == 200:
                try:
                    data = r.json()
                    for entry in data:
                        name_value = entry.get('name_value', '')
                        if name_value:
                            for name in name_value.split('\n'):
                                name = name.strip().lower().replace('*.', '')
                                if name.endswith(domain) and name != domain:
                                    subdomains.add(name)
                except (json.JSONDecodeError, ValueError):
                    print(f"crt.sh returned invalid JSON for {domain}")
        except Exception as e:
            print(f"crt.sh error for {domain}: {e}")
    
    return sorted(list(subdomains))[:35]

def extract_domains_from_html(html_content, base_domain):
    """Extract first-party and third-party hosts referenced anywhere in the HTML."""
    first_party_hosts = set()
    third_party_hosts = set()
    soup = BeautifulSoup(html_content, 'html.parser')

    def add_host(candidate: str):
        host = _normalize_host(candidate)
        if not host or "." not in host:
            return
        if _is_first_party_host(host, base_domain):
            first_party_hosts.add(host)
            return
        if host.endswith((".png", ".jpg", ".jpeg", ".svg", ".gif", ".webp", ".css", ".js")):
            return
        third_party_hosts.add(host)

    for tag in soup.find_all(True):
        for attr, value in tag.attrs.items():
            values = value if isinstance(value, list) else [value]
            for item in values:
                if not isinstance(item, str):
                    continue
                urls = re.findall(r'https?://[^\s"\'<>]+', item)
                for url in urls:
                    add_host(urlparse(url).netloc)

    scripts = soup.find_all('script')
    for script in scripts:
        script_text = script.string or script.get_text(" ", strip=True)
        if not script_text:
            continue
        for found in re.findall(r'(?:[a-zA-Z0-9-]+\.)+[a-z]{2,20}', script_text):
            add_host(found)

    return {
        "first_party_hosts": sorted(first_party_hosts),
        "third_party_hosts": sorted(third_party_hosts),
    }

def get_recursive_dependencies(base_domain, mission_id: int = None, max_pages=15, max_depth=2):
    """
    Recursively crawl first-party pages to discover first-party related hosts.
    Returns third-party dependencies only when the caller opts in via scope.
    """
    visited_internal = set()
    to_visit = [(f"https://{base_domain}", 0)]
    first_party_hosts = {}
    third_party_hosts = {}
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) QPSS/1.0'}
    pages_crawled = 0

    while to_visit and pages_crawled < max_pages:
        if mission_id and cancellation_flags.get(mission_id):
            break
        current_url, depth = to_visit.pop(0)
        if current_url in visited_internal or depth > max_depth:
            continue
        try:
            r = requests.get(current_url, timeout=10, headers=headers, allow_redirects=True, verify=False)
            visited_internal.add(current_url)
            pages_crawled += 1
            if r.status_code != 200:
                continue

            extracted = extract_domains_from_html(r.content, base_domain)
            for host in extracted["first_party_hosts"]:
                first_party_hosts[host] = min(first_party_hosts.get(host, depth + 1), depth + 1)
            for host in extracted["third_party_hosts"]:
                third_party_hosts[host] = min(third_party_hosts.get(host, depth + 1), depth + 1)

            if depth < max_depth:
                soup = BeautifulSoup(r.content, 'html.parser')
                for tag in soup.find_all(['a', 'link', 'script', 'img', 'iframe', 'source']):
                    link = tag.get('href') or tag.get('src')
                    if not link:
                        continue
                    full_url = urljoin(current_url, link)
                    parsed_full = urlparse(full_url)
                    netloc = _normalize_host(parsed_full.netloc)
                    if _is_first_party_host(netloc, base_domain):
                        first_party_hosts[netloc] = min(first_party_hosts.get(netloc, depth + 1), depth + 1)
                        clean_url = f"{parsed_full.scheme}://{parsed_full.netloc}{parsed_full.path or '/'}"
                        if clean_url not in visited_internal:
                            to_visit.append((clean_url, depth + 1))
                    elif netloc and "." in netloc:
                        third_party_hosts[netloc] = min(third_party_hosts.get(netloc, depth + 1), depth + 1)
        except Exception as e:
            print(f"Error crawling {current_url}: {e}")

    first_party_hosts.pop(base_domain.lower(), None)
    return {
        "first_party_hosts": [
            {"host": host, "depth": depth}
            for host, depth in sorted(first_party_hosts.items(), key=lambda item: (item[1], item[0]))
        ],
        "third_party_hosts": [
            {"host": host, "depth": depth}
            for host, depth in sorted(third_party_hosts.items(), key=lambda item: (item[1], item[0]))
        ],
        "pages_crawled": pages_crawled,
    }
