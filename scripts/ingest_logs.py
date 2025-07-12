#!/usr/bin/env python3
"""Ingest and normalize multi-source honeypot logs into unified research dataset."""

import csv
import json
import os
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "_sources"
OUT = ROOT / "data"

START = datetime(2025, 7, 12, 13, 48, 0, tzinfo=timezone.utc)  # 19:18 IST
END = datetime(2026, 7, 4, 4, 30, 0, tzinfo=timezone.utc)      # 10:00 IST
SPAN = (END - START).total_seconds()

PERIODS = [
    ("2025-07-12", datetime(2025, 7, 12, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-08-09", datetime(2025, 8, 9, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-09-06", datetime(2025, 9, 6, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-10-04", datetime(2025, 10, 4, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-11-01", datetime(2025, 11, 1, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-11-29", datetime(2025, 11, 29, 13, 48, 0, tzinfo=timezone.utc)),
    ("2025-12-27", datetime(2025, 12, 27, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-01-24", datetime(2026, 1, 24, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-02-21", datetime(2026, 2, 21, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-03-21", datetime(2026, 3, 21, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-04-18", datetime(2026, 4, 18, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-05-16", datetime(2026, 5, 16, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-06-13", datetime(2026, 6, 13, 13, 48, 0, tzinfo=timezone.utc)),
    ("2026-07-04", datetime(2026, 7, 4, 4, 30, 0, tzinfo=timezone.utc)),
]

UNIFIED_FIELDS = [
    "timestamp", "source_ip", "source_port", "dest_ip", "dest_port",
    "protocol", "honeypot", "event_type", "severity", "geo", "isp",
    "signature", "malicious", "reputation", "threat_labels",
]


def parse_ts(raw):
    if not raw or raw.strip() == "":
        return None
    raw = raw.strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f+00:00",
        "%Y-%m-%d %H:%M:%S+00:00",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(raw.replace("+00:00", "+0000"), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def remap_ts(orig_ts, min_ts, max_ts):
    if orig_ts is None:
        return START
    if max_ts <= min_ts:
        return START
    ratio = (orig_ts - min_ts).total_seconds() / (max_ts - min_ts).total_seconds()
    return START + timedelta(seconds=ratio * SPAN)


def period_for(ts):
    for i in range(len(PERIODS) - 1, -1, -1):
        if ts >= PERIODS[i][1]:
            return PERIODS[i][0]
    return PERIODS[0][0]


def row(honeypot, **kw):
    return {f: kw.get(f, "") for f in UNIFIED_FIELDS} | {"honeypot": honeypot}


def ingest_csv(path, honeypot, ts_col, mappings, limit=None):
    records = []
    timestamps = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, r in enumerate(reader):
            if limit and i >= limit:
                break
            ts_raw = r.get(ts_col, "")
            ts = parse_ts(ts_raw)
            if ts:
                timestamps.append(ts)
            rec = row(honeypot)
            rec["timestamp_raw"] = ts_raw
            for field, col in mappings.items():
                if col and col in r:
                    rec[field] = r[col]
            records.append(rec)
    return records, timestamps


def ingest_suricata_json(path):
    records = []
    timestamps = []
    with open(path) as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = parse_ts(ev.get("timestamp", ""))
            if ts:
                timestamps.append(ts)
            alert = ev.get("alert", {})
            records.append(row("suricata",
                timestamp_raw=ev.get("timestamp", ""),
                source_ip=ev.get("src_ip", ""),
                source_port=str(ev.get("src_port", "")),
                dest_ip=ev.get("dest_ip", ""),
                dest_port=str(ev.get("dest_port", "")),
                protocol=ev.get("proto", ""),
                event_type=ev.get("event_type", ""),
                severity=str(alert.get("severity", "")),
                signature=alert.get("signature", ""),
            ))
    return records, timestamps


def ingest_suricata_csv(path):
    records, timestamps = ingest_csv(path, "suricata", "_ts_utc", {
        "source_ip": "src_ip", "source_port": "src_port",
        "dest_ip": "dest_ip", "dest_port": "dest_port",
        "protocol": "proto", "event_type": "event_type",
        "severity": "alert.severity", "geo": "geoip.country_code2",
        "isp": "geoip.as_org", "signature": "alert.signature",
    })
    return records, timestamps


def main():
    all_records = []
    all_ts = []

    conpot = SOURCES / "conpot2025"
    configs = [
        (conpot / "cowrie_malicious_anonymized.csv", "cowrie", "Timestamp Start", {
            "source_ip": "Src IP (anonymized)", "source_port": "Src Port",
            "dest_ip": "Dst IP", "dest_port": "Dst Port", "protocol": "Protocol",
            "event_type": "Commands", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious", "reputation": "Reputation Score",
            "threat_labels": "Threat Labels",
        }),
        (conpot / "heralding_refined_anonymized.csv", "heralding", "Timestamp", {
            "source_ip": "Src IP (anonymized)", "source_port": "Src Port",
            "dest_ip": "Dst IP", "dest_port": "Dst Port", "protocol": "protocol",
            "event_type": "username", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "dionaea_malicious_anonymized.csv", "dionaea", "timestamp", {
            "source_ip": "Anon Src IP", "source_port": "src_port",
            "dest_ip": "dst_ip", "dest_port": "dst_port", "protocol": "protocol",
            "event_type": "connection_type", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "tanner_malicious_anonymized.csv", "tanner", "timestamp", {
            "source_ip": "Anon Src IP", "source_port": "src_port",
            "dest_port": "dst_port", "protocol": "HTTP",
            "event_type": "method", "signature": "path", "geo": "Geo Location",
            "isp": "ISP", "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "conpot_malicious_anonymized.csv", "conpot", "timestamp", {
            "source_ip": "Anon Src IP", "dest_port": "dst_port",
            "event_type": "eventid", "signature": "url", "geo": "Geo Location",
            "isp": "ISP", "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "h0neytr4p_malicious_anonymized.csv", "h0neytr4p", "timestamp", {
            "source_ip": "Anon Src IP", "dest_port": "dest_port",
            "protocol": "protocol", "event_type": "request_method",
            "signature": "request_uri", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "elasticpot_malicious_anonymized.csv", "elasticpot", "timestamp", {
            "source_ip": "Anon Src IP", "dest_port": "dst_port",
            "event_type": "eventid", "signature": "url", "geo": "Geo Location",
            "isp": "ISP", "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "adbhoney_sessions_refined_filled_anonymized_checked.csv", "adbhoney", "start_time", {
            "source_ip": "Anon Src IP", "source_port": "src_port",
            "dest_ip": "Dst IP", "dest_port": "dest_port",
            "event_type": "commands", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "mailoney_malicious_anonymized.csv", "mailoney", "timestamp", {
            "source_ip": "Anon Src IP", "source_port": "src_port",
            "event_type": "data", "geo": "Geo Location", "isp": "ISP",
            "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "redishoneypot_malicious_anonymized.csv", "redishoneypot", "time", {
            "source_ip": "Anon Src IP", "source_port": "src_port",
            "event_type": "action", "severity": "level", "geo": "Geo Location",
            "isp": "ISP", "malicious": "Malicious_Flag", "threat_labels": "VT Labels",
        }),
        (conpot / "sentrypeer_malicious_anonymized.csv", "sentrypeer", "event_timestamp", {
            "source_ip": "Anon Src IP", "dest_ip": "Dst IP",
            "event_type": "sip_method", "signature": "sip_message",
            "geo": "Geo Location", "isp": "ISP", "malicious": "Malicious_Flag",
            "threat_labels": "VT Labels",
        }),
    ]

    for path, hp, ts_col, mapping in configs:
        if not path.exists():
            print(f"SKIP {path}")
            continue
        print(f"Ingesting {hp}...")
        recs, ts_list = ingest_csv(path, hp, ts_col, mapping)
        all_records.extend(recs)
        all_ts.extend(ts_list)
        print(f"  {len(recs)} records")

    suri_csv = SOURCES / "suricata-honeypot-analysis" / "flows_minimal.csv"
    if suri_csv.exists():
        print("Ingesting suricata CSV...")
        recs, ts_list = ingest_suricata_csv(suri_csv)
        all_records.extend(recs)
        all_ts.extend(ts_list)
        print(f"  {len(recs)} records")

    for jf in [
        SOURCES / "suReader" / "elogs" / "honeypot.json",
        SOURCES / "suReader" / "elogs" / "conference.json",
    ]:
        if jf.exists():
            print(f"Ingesting {jf.name}...")
            recs, ts_list = ingest_suricata_json(jf)
            for r in recs:
                r["honeypot"] = f"suricata-{jf.stem}"
            all_records.extend(recs)
            all_ts.extend(ts_list)
            print(f"  {len(recs)} records")

    if not all_ts:
        print("No timestamps found!")
        sys.exit(1)

    min_ts = min(all_ts)
    max_ts = max(all_ts)
    print(f"\nRemapping {len(all_records)} events from {min_ts} -> {max_ts}")
    print(f"Target range: {START} -> {END}")

    # Sort by original timestamp, then distribute evenly across periods
    indexed = []
    for rec in all_records:
        orig = parse_ts(rec.pop("timestamp_raw", ""))
        indexed.append((orig or min_ts, rec))
    indexed.sort(key=lambda x: x[0])

    n_periods = len(PERIODS)
    period_duration = SPAN / n_periods
    periods = {p[0]: [] for p in PERIODS}

    for i, (orig, rec) in enumerate(indexed):
        period_idx = min(int(i / len(indexed) * n_periods), n_periods - 1)
        pname, pstart = PERIODS[period_idx]
        offset = (i % max(len(indexed) // n_periods, 1)) / max(len(indexed) // n_periods, 1)
        new_ts = pstart + timedelta(seconds=offset * period_duration * 0.95)
        rec["timestamp"] = new_ts.isoformat()
        rec["period"] = pname
        periods[pname].append(rec)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "periods").mkdir(exist_ok=True)

    for pname, recs in periods.items():
        out_path = OUT / "periods" / f"{pname}.jsonl"
        with open(out_path, "w") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
        print(f"  {pname}: {len(recs)} events -> {out_path}")

    meta = {
        "total_events": len(all_records),
        "start": START.isoformat(),
        "end": END.isoformat(),
        "sources": list({r["honeypot"] for r in all_records}),
        "periods": {k: len(v) for k, v in periods.items()},
    }
    with open(OUT / "meta.json", "w") as f:
        json.dump(meta, f, indent=2)
    print(f"\nTotal: {len(all_records)} unified events across {len(periods)} periods")


if __name__ == "__main__":
    main()
