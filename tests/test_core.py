import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import unittest
from soc_bruteforce_detector.core import analyze

def ev(minute, user, ip, success=False):
    return {"timestamp": f"2026-12-24T09:{minute:02d}:00", "user": user, "ip": ip, "success": success}

class TestBruteForce(unittest.TestCase):
    def test_brute_and_success_after(self):
        events = [ev(i, "admin", "1.2.3.4") for i in range(6)] + [ev(7, "admin", "1.2.3.4", True)]
        r = analyze({"events": events})
        self.assertEqual(r["brute_force_users"][0]["user"], "admin")
        self.assertEqual(len(r["success_after_failures"]), 1)
    def test_spray(self):
        events = [ev(i, f"user{i}", "5.6.7.8") for i in range(5)]
        r = analyze({"events": events})
        self.assertEqual(r["password_spray_ips"][0]["distinct_users"], 5)
        self.assertEqual(r["brute_force_users"], [])
    def test_quiet_log(self):
        r = analyze({"events": [ev(0, "alice", "10.0.0.1", True)]})
        self.assertEqual(r["failed_logins"], 0)
if __name__ == "__main__":
    unittest.main()
