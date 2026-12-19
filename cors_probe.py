#!/usr/bin/env python3
"""cors-probe: detect CORS misconfigurations by sending crafted Origin headers."""
import argparse
import json
import sys
from urllib.parse import urlparse

import requests


def build_origins(url):
    host = urlparse(url).hostname or ""
    scheme = urlparse(url).scheme
    return {
        "arbitrary origin reflected": "https://evil-attacker.com",
        "null origin allowed": "null",
        "prefix bypass": f"{scheme}://{host}.evil-attacker.com",
        "suffix bypass": f"{scheme}://evil{host}",
        "insecure http origin trusted": f"http://{host}",
        "subdomain trusted (check for XSS-able subdomains)": f"{scheme}://anything.{host}",
    }


def probe(url, timeout=10):
    results = []
    for name, origin in build_origins(url).items():
        if not origin:
            continue
        try:
            r = requests.get(url, headers={"Origin": origin, "User-Agent": "cors-probe/1.0"},
                             timeout=timeout, allow_redirects=False)
        except requests.RequestException as e:
            results.append({"test": name, "origin": origin, "error": str(e)})
            continue
        acao = r.headers.get("Access-Control-Allow-Origin")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        vulnerable = acao is not None and (acao == origin or acao == "*")
        if acao == "*" and acac:
            severity = "high"
        elif vulnerable and acao != "*":
            severity = "high" if acac else "medium"
        elif acao == "*":
            severity = "info"
        else:
            severity = None
        results.append({"test": name, "origin": origin, "acao": acao, "credentials": acac,
                        "vulnerable": bool(severity and severity != "info"), "severity": severity})
    return results


def main():
    ap = argparse.ArgumentParser(description="Detect CORS misconfigurations")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    url = a.url if a.url.startswith("http") else "https://" + a.url
    res = probe(url)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"\n  Target: {url}\n")
        for r in res:
            if "error" in r:
                print(f"  [ERR ] {r['test']}: {r['error']}")
            elif r["vulnerable"]:
                print(f"  [VULN] {r['test']} ({r['severity']})\n"
                      f"         Origin: {r['origin']} -> ACAO: {r['acao']} | Credentials: {r['credentials']}")
            else:
                print(f"  [ OK ] {r['test']}")
    sys.exit(1 if any(r.get("vulnerable") for r in res) else 0)


if __name__ == "__main__":
    main()
