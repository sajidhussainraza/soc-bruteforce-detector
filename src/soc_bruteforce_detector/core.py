"""Brute force and password spray detection (MITRE ATT&CK T1110)."""
from collections import defaultdict
from datetime import datetime, timedelta

def _dt(s):
    try:
        return datetime.fromisoformat(str(s))
    except (ValueError, TypeError):
        return None

def _max_in_window(times, window):
    times = sorted(times)
    best, left = 0, 0
    for right, t in enumerate(times):
        while t - times[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best

def analyze(data):
    events = data.get("events", []) if isinstance(data, dict) else data
    window = timedelta(minutes=data.get("window_minutes", 10) if isinstance(data, dict) else 10)
    user_threshold = data.get("user_threshold", 5) if isinstance(data, dict) else 5
    spray_threshold = data.get("spray_threshold", 5) if isinstance(data, dict) else 5
    failures_by_user, users_by_ip, failures_by_ip = defaultdict(list), defaultdict(set), defaultdict(list)
    parsed = []
    for e in events:
        t = _dt(e.get("timestamp", ""))
        if t is None:
            continue
        parsed.append((t, e))
        if not e.get("success"):
            failures_by_user[e.get("user", "")].append(t)
            users_by_ip[e.get("ip", "")].add(e.get("user", ""))
            failures_by_ip[e.get("ip", "")].append(t)
    brute = [{"user": u, "max_failures_in_window": _max_in_window(ts, window),
              "total_failures": len(ts)}
             for u, ts in failures_by_user.items() if _max_in_window(ts, window) >= user_threshold]
    spray = [{"ip": ip, "distinct_users": len(users), "total_failures": len(failures_by_ip[ip])}
             for ip, users in users_by_ip.items() if len(users) >= spray_threshold]
    success_after = []
    for t, e in parsed:
        if e.get("success"):
            prior = [f for f in failures_by_user.get(e.get("user", ""), [])
                     if t - window <= f <= t]
            if len(prior) >= user_threshold:
                success_after.append({"user": e.get("user", ""), "ip": e.get("ip", ""),
                                      "timestamp": e.get("timestamp", ""),
                                      "prior_failures": len(prior)})
    return {"total_events": len(parsed),
            "failed_logins": sum(len(v) for v in failures_by_user.values()),
            "brute_force_users": sorted(brute, key=lambda x: -x["total_failures"]),
            "password_spray_ips": spray,
            "success_after_failures": success_after}
