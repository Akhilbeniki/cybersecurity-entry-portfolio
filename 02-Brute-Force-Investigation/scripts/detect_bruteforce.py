#!/usr/bin/env python3
"""Offline teaching detector for synthetic/authorised authentication JSONL logs."""
import argparse, csv, json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


def parse_time(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--threshold', type=int, default=5)
    ap.add_argument('--window-minutes', type=int, default=5)
    args = ap.parse_args()
    if args.threshold < 2 or args.window_minutes < 1:
        ap.error('threshold must be >= 2 and window-minutes must be >= 1')

    records = []
    with open(args.input, encoding='utf-8') as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                row['_time'] = parse_time(row['timestamp'])
                records.append(row)
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                raise SystemExit(f'Invalid JSONL record at line {line_no}: {exc}')

    failures = [r for r in records if str(r.get('event_id')) == '4625' or r.get('status') == 'failure']
    successes = [r for r in records if str(r.get('event_id')) == '4624' or r.get('status') == 'success']
    groups = defaultdict(list)
    for r in failures:
        groups[(r.get('source_ip', 'unknown'), r.get('account', 'unknown'), r.get('host', 'unknown'))].append(r)

    detections = []
    window = timedelta(minutes=args.window_minutes)
    for (src, account, host), rows in groups.items():
        rows.sort(key=lambda r: r['_time'])
        # Sliding window; report each source/account/host combination's strongest window.
        left = 0
        best = []
        for right in range(len(rows)):
            while rows[right]['_time'] - rows[left]['_time'] > window:
                left += 1
            candidate = rows[left:right+1]
            if len(candidate) > len(best):
                best = candidate
        if len(best) >= args.threshold:
            start, end = best[0]['_time'], best[-1]['_time']
            later_successes = [s for s in successes if s.get('source_ip') == src and s.get('account') == account
                               and s.get('host') == host and start <= s['_time'] <= end + window]
            detections.append({
                'source_ip': src, 'account': account, 'host': host,
                'failed_attempts_in_window': len(best),
                'window_start': start.isoformat(), 'window_end': end.isoformat(),
                'subsequent_success_within_window': bool(later_successes),
                'success_count': len(later_successes),
                'triage_note': 'Review source, account privilege, logon type and expected activity; success raises priority but is not proof of compromise.'
            })

    out = Path(args.output); out.mkdir(parents=True, exist_ok=True)
    det_fields = ['source_ip','account','host','failed_attempts_in_window','window_start','window_end','subsequent_success_within_window','success_count','triage_note']
    with (out/'detections.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=det_fields); w.writeheader(); w.writerows(detections)
    event_fields = ['timestamp','host','event_id','account','source_ip','logon_type','status','label']
    with (out/'events_enriched.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=event_fields, extrasaction='ignore'); w.writeheader()
        for r in sorted(records, key=lambda x: x['_time']): w.writerow(r)
    print(f'Loaded {len(records)} events; {len(failures)} failures; {len(detections)} correlated detection(s).')
    print(f'Output: {out.resolve()}')
    for d in detections:
        print(f"ALERT {d['source_ip']} account={d['account']} failures={d['failed_attempts_in_window']} subsequent_success={d['subsequent_success_within_window']}")

if __name__ == '__main__':
    main()
