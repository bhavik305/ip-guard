import argparse
import json
from ip_guard import assess_ip

def main():
    parser = argparse.ArgumentParser(description="IP Guard - VPN/Proxy/Tor detection")
    parser.add_argument("ips", nargs="+", help="IP addresses to check")
    parser.add_argument("--json", action="store_true", help="Output in JSON")
    args = parser.parse_args()

    results = [assess_ip(ip).to_dict() for ip in args.ips]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"\nIP: {r['ip']}")
            print(f"Risk: {r['risk_label']} ({r['risk_score']})")
            print(f"Private: {r['is_private']}  Bogon: {r['is_bogon']}  Tor: {r['is_tor']}")
            print(f"ASN: {r['asn']}  Org: {r['org']}  Country: {r['country']}")
            if r['reverse_dns']:
                print(f"Reverse DNS: {r['reverse_dns']}")
            if r['reasons']:
                print("Reasons:")
                for reason in r['reasons']:
                    print(f" - {reason}")

if __name__ == "__main__":
    main()
