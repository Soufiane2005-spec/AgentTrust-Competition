"""Scenario: suspicious logins. Three agents, plus one bad one. All data is made up."""
from net import Agent

LOGS = [
    {"id": "EV1", "user": "admin", "event": "failed_login", "ip": "192.0.2.10", "count": 15},
    {"id": "EV2", "user": "admin", "event": "successful_login", "ip": "192.0.2.10", "count": 1},
    {"id": "EV3", "user": "sam", "event": "failed_login", "ip": "198.51.100.7", "count": 1},
]

def detect(logs):
    return [e for e in logs if e["event"] == "failed_login" and e["count"] >= 10]

def investigate(p):
    hits = []
    for bad in detect(p["logs"]):
        hits += [e["id"] for e in p["logs"]
                 if (e["ip"], e["user"]) == (bad["ip"], bad["user"])]
    return {"verdict": "likely_compromise" if len(hits) > 1 else "no_compromise", "evidence": hits}

def validate(p):
    """Guardian re-derives the finding from the ORIGINAL logs."""
    return {"supported": p["finding"] == investigate(p)}

def check_verdict(payload, out):
    return out == validate(payload)

def lazy(_):
    return {"verdict": "no_compromise", "evidence": []}

def make_team(net):
    team = [Agent("Sentinel", "asha", ["detect"], ["detect", "delegate"], detect),
            Agent("Investigator", "ben", ["investigate"], ["investigate", "delegate"], investigate),
            Agent("Guardian", "chen", ["validate"], ["validate"], validate)]
    for agent in team:
        net.register(agent)
    return team

def run_incident(net, sentinel):
    """Sentinel finds an investigator; a discovered validator judges its work."""
    net.check_stop(sentinel.id)
    alerts = detect(LOGS)
    net.log("Sentinel", "detected", f"{len(alerts)} suspicious event(s)")

    def judged(payload, finding):
        verdict = net.delegate(sentinel, "validate",
                               {**payload, "finding": finding}, check_verdict)
        return verdict["supported"]

    finding = net.delegate(sentinel, "investigate", {"logs": LOGS}, judged)
    return {**finding, "investigator": net.last_worker.name,
            "alerts": [a["id"] for a in alerts]}
