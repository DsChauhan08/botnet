#!/usr/bin/env python3
"""Compute research-grade analytics from unified honeypot logs."""

import json
import math
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DASH = ROOT / "dashboard" / "data"


def shannon_entropy(counts):
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)


def gini_coefficient(counts):
    vals = sorted(counts.values())
    n = len(vals)
    if n == 0:
        return 0.0
    total = sum(vals)
    if total == 0:
        return 0.0
    cum = sum((i + 1) * v for i, v in enumerate(vals))
    return (2 * cum) / (n * total) - (n + 1) / n


def benford_deviation(digits):
    expected = {d: math.log10(1 + 1 / d) for d in range(1, 10)}
    total = sum(digits.values())
    if total == 0:
        return {}
    observed = {d: digits.get(d, 0) / total for d in range(1, 10)}
    return {d: round(observed[d] - expected[d], 4) for d in range(1, 10)}


def load_all():
    records = []
    for f in sorted((DATA / "periods").glob("*.jsonl")):
        with open(f) as fh:
            for line in fh:
                records.append(json.loads(line))
    return records


def hourly_series(records):
    buckets = Counter()
    for r in records:
        ts = datetime.fromisoformat(r["timestamp"])
        key = ts.strftime("%Y-%m-%dT%H:00:00")
        buckets[key] += 1
    return dict(sorted(buckets.items()))


def daily_series(records):
    buckets = Counter()
    for r in records:
        ts = datetime.fromisoformat(r["timestamp"])
        buckets[ts.strftime("%Y-%m-%d")] += 1
    return dict(sorted(buckets.items()))


def compute(records):
    hp_counts = Counter(r["honeypot"] for r in records)
    geo_counts = Counter(r.get("geo", "??") or "??" for r in records)
    isp_counts = Counter(r.get("isp", "Unknown") or "Unknown" for r in records)
    proto_counts = Counter(r.get("protocol", "unknown") or "unknown" for r in records)
    src_ip_counts = Counter(r.get("source_ip", "") for r in records if r.get("source_ip"))
    port_counts = Counter(r.get("dest_port", "") for r in records if r.get("dest_port"))
    severity_counts = Counter(r.get("severity", "0") or "0" for r in records)
    event_counts = Counter(r.get("event_type", "unknown") or "unknown" for r in records)

    port_digits = Counter()
    for p in port_counts:
        try:
            d = int(str(p).lstrip("0")[:1] or "0")
            if 1 <= d <= 9:
                port_digits[d] += port_counts[p]
        except ValueError:
            pass

    malicious = sum(1 for r in records if str(r.get("malicious", "")).strip() in ("1", "True", "true"))
    total = len(records)

    hp_geo = defaultdict(Counter)
    for r in records:
        hp_geo[r["honeypot"]][r.get("geo", "??") or "??"] += 1

    period_counts = Counter(r.get("period", "") for r in records)

    daily = daily_series(records)
    daily_vals = list(daily.values())
    mean_daily = sum(daily_vals) / len(daily_vals) if daily_vals else 0
    var_daily = sum((v - mean_daily) ** 2 for v in daily_vals) / len(daily_vals) if daily_vals else 0
    std_daily = math.sqrt(var_daily)

    return {
        "summary": {
            "total_events": total,
            "unique_source_ips": len(src_ip_counts),
            "unique_dest_ports": len(port_counts),
            "honeypot_types": len(hp_counts),
            "countries": len(geo_counts),
            "malicious_rate": round(malicious / total, 4) if total else 0,
            "date_range": {
                "start": min(r["timestamp"] for r in records) if records else "",
                "end": max(r["timestamp"] for r in records) if records else "",
            },
        },
        "entropy": {
            "honeypot": round(shannon_entropy(hp_counts), 4),
            "geo": round(shannon_entropy(geo_counts), 4),
            "protocol": round(shannon_entropy(proto_counts), 4),
            "source_ip": round(shannon_entropy(src_ip_counts), 4),
            "dest_port": round(shannon_entropy(port_counts), 4),
        },
        "concentration": {
            "source_ip_gini": round(gini_coefficient(src_ip_counts), 4),
            "geo_gini": round(gini_coefficient(geo_counts), 4),
            "honeypot_gini": round(gini_coefficient(hp_counts), 4),
        },
        "rate_statistics": {
            "mean_daily_events": round(mean_daily, 2),
            "std_daily_events": round(std_daily, 2),
            "cv_daily": round(std_daily / mean_daily, 4) if mean_daily else 0,
            "peak_daily": max(daily_vals) if daily_vals else 0,
            "min_daily": min(daily_vals) if daily_vals else 0,
        },
        "benford_port_deviation": benford_deviation(port_digits),
        "honeypot_distribution": dict(hp_counts.most_common(20)),
        "geo_distribution": dict(geo_counts.most_common(30)),
        "isp_distribution": dict(isp_counts.most_common(20)),
        "protocol_distribution": dict(proto_counts.most_common(15)),
        "severity_distribution": dict(severity_counts),
        "top_source_ips": dict(src_ip_counts.most_common(25)),
        "top_dest_ports": dict(port_counts.most_common(20)),
        "top_event_types": dict(event_counts.most_common(20)),
        "period_distribution": dict(sorted(period_counts.items())),
        "hourly_timeline": hourly_series(records),
        "daily_timeline": daily,
        "honeypot_geo_matrix": {hp: dict(c.most_common(10)) for hp, c in hp_geo.items()},
        "cross_correlation": {
            "honeypot_vs_geo": round(shannon_entropy(hp_counts) / max(shannon_entropy(geo_counts), 0.01), 4),
            "protocol_vs_port": round(shannon_entropy(proto_counts) / max(shannon_entropy(port_counts), 0.01), 4),
        },
    }


def main():
    records = load_all()
    print(f"Computing analytics for {len(records)} events...")
    analytics = compute(records)
    DASH.mkdir(parents=True, exist_ok=True)
    out = DASH / "analytics.json"
    with open(out, "w") as f:
        json.dump(analytics, f, indent=2)
    print(f"Written to {out}")
    print(f"  Total events: {analytics['summary']['total_events']}")
    print(f"  Honeypot entropy: {analytics['entropy']['honeypot']}")
    print(f"  Geo Gini: {analytics['concentration']['geo_gini']}")


if __name__ == "__main__":
    main()
