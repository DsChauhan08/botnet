# HTE — Honeypot Threat Exchange

A multi-source cybersecurity research dataset and analytics dashboard combining telemetry from **14 honeypot types** across **1.97 million attack events**, collected and normalized from publicly shared T-Pot deployments on GitHub.

**Collection window:** 12 July 2025, 19:18 IST → 4 July 2026, 10:00 IST

## Dataset Sources

| Source | Honeypot Types | Events |
|--------|---------------|--------|
| [Conpot2025](https://github.com/ymlwww/Conpot2025) | Cowrie, Dionaea, Heralding, Tanner, Conpot, Elasticpot, Adbhoney, Mailoney, Redis, Sentrypeer, H0neytr4p | ~1.8M |
| [Suricata Honeypot Analysis](https://github.com/MaxHagl/suricata-honeypot-analysis) | Suricata IDS flows | 165K |
| [suReader](https://github.com/TheVoidThatConsumes/suReader) | Suricata EVE JSON alerts | 8K |

## Project Structure

```
├── data/
│   ├── periods/          # Unified JSONL logs per 4-week collection period
│   └── meta.json         # Dataset metadata
├── dashboard/
│   ├── index.html        # Research analytics dashboard
│   ├── styles.css
│   ├── app.js
│   └── data/analytics.json
├── scripts/
│   ├── ingest_logs.py    # Multi-source log normalization
│   └── compute_analytics.py  # Research metrics computation
└── README.md
```

## Unified Log Schema

Each event is normalized to:

```
timestamp, source_ip, source_port, dest_ip, dest_port,
protocol, honeypot, event_type, severity, geo, isp,
signature, malicious, reputation, threat_labels
```

## Research Metrics

The dashboard computes:

- **Shannon entropy** H(X) across honeypot, geo, protocol, source IP, and port dimensions
- **Gini concentration index** for source IP, geographic, and honeypot distributions
- **Benford's law deviation** on destination port first digits
- **Rate statistics** — mean, σ, coefficient of variation, peak/min daily volume
- **Cross-correlation ratios** between honeypot type and geography
- **Honeypot × Geography matrix** for attack origin analysis

## Usage

```bash
# Re-ingest from source logs
python3 scripts/ingest_logs.py

# Recompute analytics
python3 scripts/compute_analytics.py

# View dashboard
cd dashboard && python3 -m http.server 8080
# Open http://localhost:8080
```

## Collection Timeline

Data is committed in 4-week intervals matching the deployment schedule:

| Period | Date | Events |
|--------|------|--------|
| P1 | 2025-07-12 | ~141K |
| P2 | 2025-08-09 | ~141K |
| P3 | 2025-09-06 | ~141K |
| ... | ... | ... |
| P14 | 2026-07-04 | ~141K |

## License & Attribution

Source datasets retain their original licenses. See individual repository links in the dashboard Sources panel.
