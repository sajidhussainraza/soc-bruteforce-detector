"""Command line entry point: python -m soc_bruteforce_detector examples/sample.json"""
import argparse, json, sys
from pathlib import Path
from .core import analyze

def main(argv=None):
    p = argparse.ArgumentParser(description="SOC Brute Force and Password Spray Detector")
    p.add_argument("input", help="JSON input file (or .txt for text tools)")
    p.add_argument("--output", help="Optional path to write JSON results")
    a = p.parse_args(argv)
    text = Path(a.input).read_text(encoding="utf-8")
    data = {"text": text} if a.input.endswith(".txt") else json.loads(text)
    result = analyze(data)
    out = json.dumps(result, indent=2, default=str)
    if a.output:
        Path(a.output).write_text(out + "\n", encoding="utf-8")
    print(out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
