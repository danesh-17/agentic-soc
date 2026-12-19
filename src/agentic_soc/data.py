"""Read-only access to the (synthetic) SOC data plus behavioural signal detection.

The same signal functions feed the deterministic scorer, so the model never decides what counts as evidence.
"""

import ipaddress
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from agentic_soc.models import Alert

WINDOW_MINUTES = 60
BEHAVIOR_NAMES = ("beaconing", "auth_fail_burst", "success_after_fail", "mass_file_change", "large_egress",
                  "new_geo_login", "malicious_process", "dns_volume", "internal_scan")
BENIGN_TAGS = ("change_window", "scheduled_job", "approved_scan")


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]


def is_private(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # Not ip.is_private: that is also True for the documentation ranges our synthetic "external" hosts use.
    return any(a in n for n in _INTERNAL)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


class SocData:
    def __init__(self, data_dir: Path):
        d = Path(data_dir)
        self.assets = {a["id"]: a for a in json.loads((d / "assets.json").read_text())}
        self.identities = {i["id"]: i for i in json.loads((d / "identities.json").read_text())}
        self.intel = json.loads((d / "intel.json").read_text())
        self.alerts = {a["id"]: Alert.model_validate(a) for a in json.loads((d / "alerts.json").read_text())}
        self.events = [json.loads(line) for line in (d / "events.jsonl").read_text().splitlines() if line]
        self.kb = {p.name: p.read_text() for p in sorted((d / "kb").glob("*.md"))}

    # ---- lookups

    def alert_ids(self) -> list[str]:
        return sorted(self.alerts)

    def intel_lookup(self, indicator: str) -> list[dict]:
        ind = indicator.strip().lower()
        return [i for i in self.intel if i["value"].lower() == ind]

    def kb_search(self, query: str, k: int = 3) -> list[dict]:
        words = set(re.findall(r"[a-z0-9\-]{3,}", query.lower()))
        scored = []
        for name, text in self.kb.items():
            doc_words = re.findall(r"[a-z0-9\-]{3,}", text.lower())
            score = sum(1 for w in doc_words if w in words)
            if score:
                scored.append({"doc": name, "score": score, "text": text})
        return sorted(scored, key=lambda x: -x["score"])[:k]

    # ---- events

    def window_events(self, alert: Alert, minutes: int = WINDOW_MINUTES, limit: int = 500) -> list[dict]:
        """Events touching any entity of the alert within +/- `minutes` of it."""
        t0 = _parse(alert.timestamp)
        lo, hi = t0 - timedelta(minutes=minutes), t0 + timedelta(minutes=minutes)
        e = alert.entities
        ips = {x for x in (e.src_ip, e.dst_ip) if x}
        out = []
        for ev in self.events:
            if not lo <= _parse(ev["ts"]) <= hi:
                continue
            hit = (
                (e.host and ev["host"] == e.host) or (e.user and ev["user"] == e.user)
                or (e.domain and ev["domain"] == e.domain) or (ips and (ev["src_ip"] in ips or ev["dst_ip"] in ips))
            )
            if hit:
                out.append(ev)
        return out[:limit]

    # ---- signals

    @staticmethod
    def behaviors(events: list[dict]) -> dict[str, int]:
        found: dict[str, int] = {}
        flows: dict[str, int] = {}
        egress = 0
        files = 0
        dns: dict[str, int] = {}
        scan = 0
        fails = 0
        user_fails: dict[str, int] = {}
        for ev in events:
            if ev["type"] == "netflow" and ev["action"] == "connect" and not is_private(ev["dst_ip"]):
                flows[ev["dst_ip"]] = flows.get(ev["dst_ip"], 0) + 1
            if ev["bytes_out"] and ev["dst_ip"] and not is_private(ev["dst_ip"]):
                egress += ev["bytes_out"]
            if ev["type"] == "file" and ev["action"] in ("rename", "encrypt"):
                files += ev["count"]
            if ev["type"] == "dns" and ev["domain"]:
                dns[ev["domain"]] = dns.get(ev["domain"], 0) + ev["count"]
            if ev["type"] == "netflow" and ev["action"] == "port_scan":
                scan += ev["count"]
            if ev["type"] in ("auth",) and ev["outcome"] == "failure":
                fails += ev["count"]
                user_fails[ev["user"]] = user_fails.get(ev["user"], 0) + ev["count"]
            if ev["type"] == "auth" and ev["outcome"] == "success" and user_fails.get(ev["user"], 0) >= 3:
                found["success_after_fail"] = 1
            if "new_geo" in ev["tags"]:
                found["new_geo_login"] = 1
            if ev["type"] == "process" and "suspicious" in ev["tags"]:
                found["malicious_process"] = 1
        if flows and max(flows.values()) >= 6:
            found["beaconing"] = max(flows.values())
        if fails >= 10:
            found["auth_fail_burst"] = fails
        if files >= 100:
            found["mass_file_change"] = files
        if egress >= 1_000_000_000:
            found["large_egress"] = egress
        if dns and max(dns.values()) >= 150:
            found["dns_volume"] = max(dns.values())
        if scan >= 100:
            found["internal_scan"] = scan
        return found

    @staticmethod
    def benign_context(events: list[dict]) -> list[str]:
        return sorted({t for ev in events for t in ev["tags"] if t in BENIGN_TAGS})

    def indicators(self, alert: Alert, events: list[dict]) -> list[str]:
        e = alert.entities
        inds = [x for x in (e.src_ip, e.dst_ip, e.domain, e.file_hash) if x and not is_private(x)]
        for ev in events:
            for x in (ev["src_ip"], ev["dst_ip"], ev["domain"]):
                if x and not is_private(x) and x not in inds:
                    inds.append(x)
        return inds

    def ti_hits(self, indicators: list[str]) -> list[dict]:
        hits = []
        for ind in indicators:
            hits.extend(self.intel_lookup(ind))
        return hits
