#!/usr/bin/env python3
"""Parse a local .eml file and extract basic headers/IOCs without contacting them."""
import argparse, json, re
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse

URL_RE = re.compile(r'https?://[^\s<>\"\']+', re.IGNORECASE)
IP_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')


def defang(value):
    return value.replace('https://', 'hxxps://').replace('http://', 'hxxp://').replace('.', '[.]')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input', required=True); ap.add_argument('--output', required=True)
    args = ap.parse_args()
    raw = Path(args.input).read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/plain' and not part.get_filename():
                try: body_parts.append(part.get_content())
                except Exception: pass
    else:
        try: body_parts.append(msg.get_content())
        except Exception: body_parts.append(raw.decode('utf-8', errors='replace'))
    body = '\n'.join(body_parts)
    urls = sorted(set(u.rstrip('.,);]') for u in URL_RE.findall(body)))
    domains = sorted(set(urlparse(u).hostname for u in urls if urlparse(u).hostname))
    ips = sorted(set(IP_RE.findall('\n'.join([str(msg.get('Received','')), body]))))
    auth_results = str(msg.get('Authentication-Results', 'not present'))
    result = {
        'evidence_label': 'SYNTHETIC_OR_USER_SUPPLIED_EMAIL_REQUIRES_VALIDATION',
        'subject': str(msg.get('Subject', '')),
        'from': str(msg.get('From', '')),
        'reply_to': str(msg.get('Reply-To', 'not present')),
        'return_path': str(msg.get('Return-Path', 'not present')),
        'date': str(msg.get('Date', '')),
        'message_id': str(msg.get('Message-ID', '')),
        'received': [str(v) for v in msg.get_all('Received', [])],
        'authentication_results': auth_results,
        'authentication_signal_flags': {
            'spf_fail_or_softfail': bool(re.search(r'\\bspf=(fail|softfail)\\b', auth_results, re.I)),
            'dkim_fail_or_none': bool(re.search(r'\\bdkim=(fail|none)\\b', auth_results, re.I)),
            'dmarc_fail': bool(re.search(r'\\bdmarc=fail\\b', auth_results, re.I)),
        },
        'urls_defanged': [defang(u) for u in urls],
        'url_domains': domains,
        'ip_addresses_seen': ips,
        'limitations': [
            'Authentication results are supplied by the receiving system and have not been independently verified.',
            'URL extraction is syntactic only; no reputation or redirect checks were performed.',
            'A failed authentication result is a signal, not proof of phishing; a passing result is not proof of safety.'
        ]
    }
    out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))

if __name__ == '__main__': main()
