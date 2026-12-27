#!/usr/bin/env python3
"""
BOLA Scanner — automated Broken Object Level Authorization checker.

Use only against targets you are authorized to test (local vulnerable
labs like crAPI/VAmPI, or in-scope engagements with written authorization).

Logic:
  1. You supply two sessions: victim (owns known objects) and attacker
     (the identity whose token you're testing).
  2. You supply an endpoint template with {id} as a placeholder, and a
     list/range of object IDs to try.
  3. The scanner requests each object ID using the ATTACKER's session.
  4. Anything that returns 200 with a body that looks like real object
     data (not an error page) is flagged as a possible BOLA finding.
  5. As a control, it also confirms the VICTIM session can access their
     own known object (sanity check that the endpoint works at all).

This only sends normal authenticated GET/PUT/DELETE requests — no
exploitation, no payload injection. It automates what a manual tester
does by hand with Burp Repeater, just faster and logged.
"""

import argparse
import csv
import json
import sys
import time
import warnings
from dataclasses import dataclass, asdict

import requests
from urllib3.exceptions import InsecureRequestWarning


BANNER = r"""
 _   _   _    ____  ____  _   _    ____ ___  ____  _____ ____
| | | | / \  |  _ \/ ___|| | | |  / ___/ _ \|  _ \| ____|  _ \
| |_| |/ _ \ | |_) \___ \| |_| | | |  | | | | | | |  _| | |_) |
|  _  / ___ \|  _ < ___) |  _  | | |__| |_| | |_| | |___|  _ <
|_| |_/_/   \_\_| \_\____/|_| |_|  \____\___/|____/|_____|_| \_\

  BOLA Scanner - authorized testing only
"""


@dataclass
class Finding:
    object_id: str
    method: str
    url: str
    status_code: int
    response_len: int
    verdict: str
    note: str


def load_headers(header_str: str) -> dict:
    """Parse 'Header1: val1|Header2: val2' into a dict."""
    headers = {}
    if not header_str:
        return headers
    for pair in header_str.split("|"):
        if ":" in pair:
            k, v = pair.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def looks_like_denial(status_code: int, body: str) -> bool:
    if status_code in (401, 403, 404):
        return True
    denial_markers = ["not authorized", "forbidden", "access denied", "not found", "permission"]
    lowered = body.lower()
    return any(m in lowered for m in denial_markers)


def probe(session: requests.Session, method: str, url: str, timeout: float, verify: bool):
    try:
        resp = session.request(method, url, timeout=timeout, verify=verify)
        return resp.status_code, resp.text, None
    except requests.RequestException as e:
        return None, "", str(e)


def run_scan(base_url_template: str, ids, attacker_headers: dict,
             victim_headers: dict, victim_known_id: str, method: str,
             delay: float, timeout: float, verbose: bool, verify: bool):

    attacker = requests.Session()
    attacker.headers.update(attacker_headers)

    findings = []

    # Sanity check: does the endpoint even work for the object owner?
    if victim_headers and victim_known_id:
        victim = requests.Session()
        victim.headers.update(victim_headers)
        vurl = base_url_template.format(id=victim_known_id)
        vcode, vbody, verr = probe(victim, method, vurl, timeout, verify)
        if verr:
            print(f"[!] Victim sanity check failed to connect: {verr}")
        elif looks_like_denial(vcode, vbody):
            print(f"[!] Victim sanity check returned {vcode} on their OWN object — "
                  f"endpoint may be broken or wrong ID/auth. Findings below may be unreliable.")
        else:
            print(f"[+] Victim sanity check OK — endpoint returns real data for the owner "
                  f"({vcode}, {len(vbody)} bytes)")

    print(f"[*] Sweeping {len(ids)} object id(s) as the ATTACKER identity...\n")

    for oid in ids:
        url = base_url_template.format(id=oid)
        code, body, err = probe(attacker, method, url, timeout, verify)

        if err:
            findings.append(Finding(str(oid), method, url, -1, 0, "ERROR", err))
            if verbose:
                print(f"  [ERR] id={oid} -> {err}")
            time.sleep(delay)
            continue

        blen = len(body)
        if looks_like_denial(code, body):
            verdict = "OK (denied)"
        elif code == 200 and blen > 0:
            verdict = "POSSIBLE BOLA"
        else:
            verdict = "UNCLEAR"

        findings.append(Finding(str(oid), method, url, code, blen, verdict, ""))

        marker = "  [!!]" if verdict == "POSSIBLE BOLA" else "  [ok]"
        if verbose or verdict == "POSSIBLE BOLA":
            print(f"{marker} id={oid:<6} status={code:<4} len={blen:<6} -> {verdict}")

        time.sleep(delay)

    return findings


def prompt_interactive():
    print(BANNER)
    print("No CLI flags were given, so let's fill this in interactively.")
    print("(Press Ctrl+C anytime to cancel.)\n")

    url = input("Endpoint URL template, with {id} where the object id goes\n"
                "  e.g. http://localhost:8080/identity/api/v2/vehicle/{id}/location\n> ").strip()

    victim_headers = input("\nVictim's session (the account that owns real data).\n"
                            "  Paste their auth header, e.g. 'Authorization: Bearer eyJ...'\n"
                            "  or 'Cookie: session=abc123'. Leave blank to skip the sanity check.\n> ").strip()

    victim_known_id = ""
    if victim_headers:
        victim_known_id = input("\nAn object id you know belongs to the victim (for the sanity check)\n"
                                 "  e.g. 42\n> ").strip()

    attacker_headers = input("\nAttacker's session (the identity you're testing for BOLA).\n"
                              "  Same format as above.\n> ").strip()
    while not attacker_headers:
        attacker_headers = input("This is required - paste the attacker's auth header.\n> ").strip()

    ids = input("\nObject ids to sweep, as a list ('1,2,3') or a range ('1-100')\n> ").strip()
    while not ids:
        ids = input("This is required.\n> ").strip()

    method = input("\nHTTP method to use [GET/PUT/DELETE/PATCH/POST] (default GET)\n> ").strip().upper() or "GET"

    verbose_in = input("\nVerbose output? Prints every id tested, not just flagged ones. [y/N]\n> ").strip().lower()
    verbose = verbose_in == "y"

    out = input("\nCSV output filename (default bola_findings.csv)\n> ").strip() or "bola_findings.csv"

    insecure_in = input("\nTarget uses a self-signed/local HTTPS cert (like a local lab)? "
                         "Skip cert verification? [y/N]\n> ").strip().lower()
    insecure = insecure_in == "y"

    class Args:
        pass
    a = Args()
    a.url = url
    a.victim_headers = victim_headers
    a.victim_known_id = victim_known_id
    a.attacker_headers = attacker_headers
    a.ids = ids
    a.method = method
    a.delay = 0.3
    a.timeout = 8.0
    a.verbose = verbose
    a.out = out
    a.insecure = insecure
    return a


def main():
    if len(sys.argv) == 1:
        args = prompt_interactive()
    else:
        print(BANNER)
        ap = argparse.ArgumentParser(description="Automated BOLA (IDOR-style) authorization tester.")
        ap.add_argument("--url", required=True,
                         help="Endpoint template with {id} placeholder, e.g. "
                              "https://target/api/orders/{id}")
        ap.add_argument("--ids", required=True,
                         help="Comma-separated ids OR a range like 1-50, e.g. '1,2,3' or '1-100'")
        ap.add_argument("--attacker-headers", required=True,
                         help="Attacker session headers, e.g. "
                              "'Cookie: session=abc123' or 'Authorization: Bearer eyJ...'")
        ap.add_argument("--victim-headers", default="",
                         help="Optional victim session headers for the sanity check")
        ap.add_argument("--victim-known-id", default="",
                         help="An object id the victim genuinely owns (for sanity check)")
        ap.add_argument("--method", default="GET", choices=["GET", "PUT", "DELETE", "PATCH", "POST"])
        ap.add_argument("--delay", type=float, default=0.3, help="Seconds between requests")
        ap.add_argument("--timeout", type=float, default=8.0)
        ap.add_argument("--verbose", action="store_true")
        ap.add_argument("--out", default="bola_findings.csv", help="CSV output path")
        ap.add_argument("--insecure", action="store_true",
                         help="Skip TLS certificate verification (use only for local labs "
                              "with self-signed certs, e.g. https://localhost:8443)")
        args = ap.parse_args()

    if "{id}" not in args.url:
        sys.exit("Error: URL must contain a {id} placeholder, e.g. .../orders/{id}")

    if "-" in args.ids and "," not in args.ids:
        start, end = args.ids.split("-")
        ids = list(range(int(start), int(end) + 1))
    else:
        ids = [i.strip() for i in args.ids.split(",")]

    attacker_headers = load_headers(args.attacker_headers)
    victim_headers = load_headers(args.victim_headers)

    verify = not getattr(args, "insecure", False)
    if not verify:
        warnings.simplefilter("ignore", InsecureRequestWarning)
        print("[!] Certificate verification disabled - only use this against a local lab you control.\n")

    findings = run_scan(
        base_url_template=args.url,
        ids=ids,
        attacker_headers=attacker_headers,
        victim_headers=victim_headers,
        victim_known_id=args.victim_known_id,
        method=args.method,
        delay=args.delay,
        timeout=args.timeout,
        verbose=args.verbose,
        verify=verify,
    )

    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(findings[0]).keys()) if findings else
                                 ["object_id", "method", "url", "status_code", "response_len", "verdict", "note"])
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))

    hits = [x for x in findings if x.verdict == "POSSIBLE BOLA"]
    print(f"\n[*] Scan complete. {len(hits)} possible BOLA finding(s) out of {len(findings)} tested.")
    print(f"[*] Full results written to {args.out}")
    if hits:
        print("\n[!] Manually verify each flagged id in Burp/Postman before reporting — "
              "confirm the returned data actually belongs to a different user, not a "
              "shared/public resource.")


if __name__ == "__main__":
    main()