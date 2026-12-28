
"""Scenario: suspicious logins. Three agents, plus one bad one.
All data is simulated for the AgentTrust demonstration.
"""
from net import Agent

LOGS = [
    {"id": "EV1", "user": "admin", "event": "failed_login", "ip": "192.0.2.10", "count": 15},
    {"id": "EV2", "user": "admin", "event": "successful_login", "ip": "192.0.2.10", "count": 1},
    {"id": "EV3", "user": "sam", "event": "failed_login", "ip": "198.51.100.7", "count": 1},
]


def detect(logs):
    return [
        event for event in logs
        if event["event"] == "failed_login" and event["count"] >= 10
    ]


def investigate(payload):
    hits = []

    for suspicious in detect(payload["logs"]):
        hits += [
            event["id"]
            for event in payload["logs"]
            if (event["ip"], event["user"])
            == (suspicious["ip"], suspicious["user"])
        ]

    return {
        "verdict": "likely_compromise" if len(hits) > 1 else "no_compromise",
        "evidence": hits,
    }


def validate(payload):
    """Guardian independently re-derives the finding from original logs."""
    return {"supported": payload["finding"] == investigate(payload)}


def check_verdict(payload, output):
    return output == validate(payload)


def lazy(_):
    """Malicious or unreliable agent: deliberately incorrect result."""
    return {"verdict": "no_compromise", "evidence": []}


def make_team(network):
    team = [
        Agent("Sentinel", "asha", ["detect"], ["detect", "delegate"], detect),
        Agent("Investigator", "ben", ["investigate"], ["investigate", "delegate"], investigate),
        Agent("Guardian", "chen", ["validate"], ["validate"], validate),
    ]

    for agent in team:
        network.register(agent)

    return team


def run_incident(network, sentinel):
    """Run a task with a unique ID and independently validated collaboration."""

    task_id = network.begin_task("Suspicious Login Investigation")

    network.check_stop(sentinel.id)

    alerts = detect(LOGS)
    network.log("Sentinel", "detected", f"{len(alerts)} suspicious event(s)")

    def judged(payload, finding):
        verdict = network.delegate(
            sentinel,
            "validate",
            {**payload, "finding": finding},
            check_verdict,
        )
        return verdict["supported"]

    finding = network.delegate(
        sentinel,
        "investigate",
        {"logs": LOGS},
        judged,
    )

    return {
        **finding,
        "task_id": task_id,
        "investigator": network.last_worker.name,
        "alerts": [alert["id"] for alert in alerts],
    }
