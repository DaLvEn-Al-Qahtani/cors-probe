# cors-probe

Detect **CORS misconfigurations** by sending crafted `Origin` headers and inspecting the `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials` response.

Tests the classic bypasses: arbitrary origin reflection, `null` origin, prefix/suffix matching flaws, insecure-HTTP trust, and wildcard-with-credentials.

## Install
```bash
pip install -r requirements.txt
```

## Usage
```bash
python cors_probe.py https://api.example.com
python cors_probe.py api.example.com --json
```

## Example
```
[VULN] arbitrary origin reflected (high)
       Origin: https://evil-attacker.com -> ACAO: https://evil-attacker.com | Credentials: True
[ OK ] null origin allowed
```

`ACAO` reflecting an attacker origin **with** credentials is the high-risk case: it lets a malicious site read authenticated responses.

Exit code `1` when any misconfiguration is found.

## Scope & ethics
Authorized targets only. Sends a handful of GET requests with varied `Origin` headers.

MIT licensed.
