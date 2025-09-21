import ipaddress
import socket
import requests
import re
import sys

TOR_EXIT_LIST_URL = "https://check.torproject.org/exit-addresses"

class IPAssessment:
    def __init__(self, ip: str):
        self.ip = ip
        self.is_private = False
        self.is_bogon = False
        self.is_tor = False
        self.asn = None
        self.org = None
        self.country = None
        self.reverse_dns = None
        self.risk_score = 0
        self.risk_label = "LOW"
        self.reasons = []

    def to_dict(self):
        return {
            "ip": self.ip,
            "is_private": self.is_private,
            "is_bogon": self.is_bogon,
            "is_tor": self.is_tor,
            "asn": self.asn,
            "org": self.org,
            "country": self.country,
            "reverse_dns": self.reverse_dns,
            "risk_score": self.risk_score,
            "risk_label": self.risk_label,
            "reasons": self.reasons,
        }

def fetch_tor_exits():
    try:
        r = requests.get(TOR_EXIT_LIST_URL, timeout=5)
        exits = re.findall(r"ExitAddress ([0-9.]+)", r.text)
        return set(exits)
    except Exception:
        return set()

TOR_EXITS = fetch_tor_exits()

def get_geo_info(ip: str):
    for url in [
        f"http://ip-api.com/json/{ip}",
        f"https://ipapi.co/{ip}/json/"
    ]:
        try:
            r = requests.get(url, timeout=5)
            data = r.json()
            return data
        except Exception:
            continue
    return {}

def assess_ip(ip: str) -> IPAssessment:
    result = IPAssessment(ip)

    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private:
            result.is_private = True
            result.reasons.append("Private IP address")
            result.risk_score += 70
        if ip_obj.is_reserved or ip_obj.is_loopback or ip_obj.is_multicast:
            result.is_bogon = True
            result.reasons.append("Bogon/reserved IP address")
            result.risk_score += 70
    except Exception:
        result.reasons.append("Invalid IP format")
        result.risk_score = 100
        result.risk_label = "HIGH"
        return result

    if ip in TOR_EXITS:
        result.is_tor = True
        result.reasons.append("IP is a Tor exit node")
        result.risk_score += 90

    geo = get_geo_info(ip)
    if geo:
        result.asn = geo.get("as", geo.get("asn"))
        result.org = geo.get("org", geo.get("isp"))
        result.country = geo.get("country", geo.get("country_name"))

        if result.org:
            org_lower = result.org.lower()
            bad_words = ["vpn", "proxy", "hosting", "cloud", "vps", "server", "digitalocean", "ovh", "amazon", "google"]
            if any(w in org_lower for w in bad_words):
                result.reasons.append(f"Hosting/VPN ASN: {result.org}")
                result.risk_score += 50

    try:
        result.reverse_dns = socket.gethostbyaddr(ip)[0]
        if any(w in result.reverse_dns.lower() for w in ["vpn", "proxy", "cloud"]):
            result.reasons.append(f"Reverse DNS indicates VPN/proxy: {result.reverse_dns}")
            result.risk_score += 40
    except Exception:
        pass

    if result.risk_score < 40:
        result.risk_label = "LOW"
    elif result.risk_score < 70:
        result.risk_label = "MEDIUM"
    else:
        result.risk_label = "HIGH"

    return result

if __name__ == "__main__":
    if len(sys.argv) > 1:
        ip_to_check = sys.argv[1]
    else:
        ip_to_check = input("Enter an IP address to assess: ").strip()

    result = assess_ip(ip_to_check)

    print("\nAssessment Result:")
    for k, v in result.to_dict().items():
        print(f"{k}: {v}")

