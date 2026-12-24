"""Run the bundled example: python examples/run_example.py"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"src"))
from soc_bruteforce_detector import analyze

if __name__ == "__main__":
    data = json.loads((Path(__file__).parent/"sample.json").read_text())
    print(json.dumps(analyze(data), indent=2, default=str))
