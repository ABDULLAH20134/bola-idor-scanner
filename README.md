# BOLA/IDOR Scanner — Two-Request Diff Edition

A lightweight tool for testing **Broken Object Level Authorization (BOLA/IDOR)**
vulnerabilities during authorized penetration tests and bug bounty engagements.

## How it works

1. Capture two raw HTTP requests in Burp Suite (or similar):
   - **Attacker request** — your own session, hitting an endpoint for your own object.
   - **Victim request** — the same endpoint, but for someone else's object ID.
2. Paste both into the tool and click **Compare requests**.
3. The tool automatically finds every ID-like value (path segments, query params,
   JSON/form body fields) that differs between the two requests.
4. For each one, it resends your own (attacker) request with that value swapped
   to the victim's, and reports whether the server returned data it shouldn't have.

This mirrors what Burp's Autorize/Authorize extensions do, but runs standalone.

## Usage

```bash
pip install requests
python bola_scanner_gui.py          # GUI version
python bola_scanner.py # CLI version
```

## ⚠️ Authorized use only

This tool is for use **only** against targets you have explicit written
authorization to test — your own labs, or in-scope bug bounty / pentest
engagements. Do not use it against systems you do not own or have permission
to assess.

## Notes

- Flagged results ("POSSIBLE BOLA") must still be manually verified in Burp —
  confirm the response body genuinely contains the victim's data before
  reporting a finding.
- Nothing here exploits a vulnerability automatically; it only performs the
  same normal authenticated requests a manual tester would send by hand.
