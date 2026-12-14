#!/usr/bin/env python3
"""Offline analysis of CSV flow metadata; no network activity is generated."""
import argparse, csv, json
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input', required=True); ap.add_argument('--output', required=True)
    ap.add_argument('--scan-ports', type=int, default=10); ap.add_argument('--window-seconds', type=int, default=60)
    ap.add_argument('--dns-min-events', type=int, default=5); args=ap.parse_args()
    if args.scan_ports < 3 or args.window_seconds < 1 or args.dns_min_events < 3: ap.error('thresholds are too low')
    rows=[]
    with open(args.input, newline='', encoding='utf-8') as f:
        for n,r in enumerate(csv.DictReader(f),1):
            try:
                r['_dt']=datetime.fromisoformat(r['timestamp'].replace('Z','+00:00'))
                r['dst_port_int']=int(r['dst_port'])
                rows.append(r)
            except Exception as exc: raise SystemExit(f'Invalid row {n}: {exc}')
    # Group scan candidates by source, destination and epoch-aligned time bucket.
    scan_buckets=defaultdict(list)
    for r in rows:
        if r.get('protocol','').upper() == 'TCP':
            bucket=int(r['_dt'].timestamp()) // args.window_seconds
            scan_buckets[(r['src_ip'],r['dst_ip'],bucket)].append(r)
    scans=[]
    for (src,dst,bucket),items in scan_buckets.items():
        ports=sorted({r['dst_port_int'] for r in items})
        if len(ports)>=args.scan_ports:
            scans.append({'type':'multiple_destination_ports','source_ip':src,'destination_ip':dst,
                          'distinct_destination_ports':ports,'event_count':len(items),
                          'window_seconds':args.window_seconds,
                          'assessment':'Scan-like fan-out; validate SYN/response flags and authorised scanner inventory.'})
    dns_groups=defaultdict(list)
    for r in rows:
        if r.get('dns_query'):
            dns_groups[(r['src_ip'],r['dns_query'])].append(r['_dt'])
    beacons=[]
    for (src,domain),times in dns_groups.items():
        times=sorted(times)
        if len(times)>=args.dns_min_events:
            gaps=[(b-a).total_seconds() for a,b in zip(times,times[1:])]
            avg=sum(gaps)/len(gaps) if gaps else 0
            spread=(max(gaps)-min(gaps)) if gaps else 0
            beacons.append({'type':'repeated_dns_query','source_ip':src,'domain':domain,'query_count':len(times),
                            'intervals_seconds':gaps,'average_interval_seconds':round(avg,2),
                            'interval_spread_seconds':round(spread,2),
                            'assessment':'Repeated DNS pattern; not sufficient by itself to label beaconing or command-and-control.'})
    result={'evidence_label':'SYNTHETIC_FLOW_METADATA','records_analysed':len(rows),'scan_like_patterns':scans,'repeated_dns_patterns':beacons,
            'limitations':['No packet payload or TCP flags are present.','The data is synthetic.','Pattern detections require context and analyst validation.']}
    out=Path(args.output); out.mkdir(parents=True,exist_ok=True)
    (out/'analysis.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()
