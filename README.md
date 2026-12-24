<p align="center">
  <img src="assets/logo.png" alt="Cyber Legends official logo" width="220">
</p>

<h1 align="center">SOC Brute Force and Password Spray Detector</h1>

<p align="center">Detect brute force and password spraying in authentication logs with sliding windows, and flag success after failures.</p>

<p align="center"><strong>Cyber Legends, Lahore</strong> | Imagin The Possibility | <a href="https://cyberlegends.org">cyberlegends.org</a></p>

![Example output overview](assets/overview.svg)

## Why this exists

Threshold rules miss slow sprays and noisy bursts. This tool groups failures by user and by source IP over a sliding window and highlights the dangerous pattern: success after many failures.

## Features

- Per-user brute force detection in a sliding time window
- Per-IP password spray detection across many users
- Success-after-failures flag for possible compromise
- Configurable window and thresholds
- Pure Python standard library, no network calls, no data leaves your machine
- Library API (`analyze`) plus a command line interface
- Bundled sample data and a runnable example

## Mapping

MITRE ATT&CK T1110 Brute Force (including T1110.003 Password Spraying).

## Install

```bash
git clone <this-repository>
cd soc-bruteforce-detector
pip install -e .
```

Python 3.9 or newer. No third party dependencies.

## Usage

```bash
PYTHONPATH=src python -m soc_bruteforce_detector examples/sample.json
# or, after install:
soc-bruteforce-detector examples/sample.json --output results.json
# or run the bundled example:
python examples/run_example.py
```

Library use:

```python
import json
from soc_bruteforce_detector import analyze

data = json.load(open("examples/sample.json"))
print(analyze(data))
```

## Input format

`{"window_minutes": 10, "user_threshold": 5, "spray_threshold": 5, "events": [{"timestamp": "2026-12-24T09:00:00", "user": "admin", "ip": "185.220.1.5", "success": false}]}`.

See `examples/sample.json` for a complete worked example.

## Output

JSON with brute force users, spraying IPs, success-after-failure events and totals.

## Tests

```bash
python -m unittest discover -s tests -v
# or, if pytest is installed:
python -m pytest
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately to
info@cyberlegends.org.

## License

MIT. See [LICENSE](LICENSE).

## About Cyber Legends

Built by Cyber Legends, Lahore, a cybersecurity training, services and
solutions provider. Explore trainings and services at
[cyberlegends.org](https://cyberlegends.org). #CyberLegends
