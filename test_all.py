
import json

import pytest

from attacks import run_attack
from incident import make_team, run_incident
from net import Agent, Network, Rejected, Stopped, log_is_intact


def make(tmp_path):
    net = Network(
        log_path=tmp_path / "audit.log",
        control=tmp_path / "control",
    )
    return net, make_team(net)[0]


# --------------------------------------------------
# CORE COLLABORATION
# --------------------------------------------------

def test_teamwork(tmp_path):
    net, sentinel = make(tmp_path)

    report = run_incident(net, sentinel)

    assert report["verdict"] == "likely_compromise"
    assert report["evidence"] == ["EV1", "EV2"]
    assert report["investigator"] == "Investigator"


def test_stop(tmp_path):
    net, sentinel = make(tmp_path)

    (tmp_path / "control" / "stop-all").touch()

    with pytest.raises(Stopped):
        run_incident(net, sentinel)


# --------------------------------------------------
# EXISTING ATTACK SCENARIOS
# --------------------------------------------------

@pytest.mark.parametrize(
    "name, expected_score",
    [
        ("impersonation", 50),
        ("fake-reviews", 50),
        ("bad-work", 30),
    ],
)
def test_attacks(name, expected_score, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = run_attack(name)

    assert result["score_after"] == expected_score


# --------------------------------------------------
# IDENTITY AND AUTHENTICATION
# --------------------------------------------------

def test_replayed_message_is_rejected(tmp_path):
    net, sentinel = make(tmp_path)

    message, signature = sentinel.sign("test")

    assert net.verify(message, signature) is True

    with pytest.raises(Rejected, match="replayed"):
        net.verify(message, signature)


def test_forged_identity_is_rejected(tmp_path):
    net, sentinel = make(tmp_path)

    attacker = Agent(
        "Mallory",
        "mallory",
        ["investigate"],
        ["investigate"],
    )
    net.register(attacker)

    message, signature = attacker.sign("result")

    # Mallory tries to claim Sentinel's identity.
    message["from"] = sentinel.id

    with pytest.raises(Rejected, match="signature"):
        net.verify(message, signature)


def test_unknown_owner_is_rejected(tmp_path):
    net, _ = make(tmp_path)

    intruder = Agent(
        "UnknownAgent",
        "unknown-owner",
        ["investigate"],
        ["investigate"],
    )

    with pytest.raises(Rejected, match="not approved"):
        net.register(intruder)


def test_duplicate_agent_name_is_rejected(tmp_path):
    net, _ = make(tmp_path)

    duplicate = Agent(
        "Sentinel",
        "ben",
        ["investigate"],
        ["investigate"],
    )

    with pytest.raises(Rejected, match="already belongs"):
        net.register(duplicate)


def test_message_cannot_override_identity_fields():
    agent = Agent(
        "TestAgent",
        "asha",
        ["test"],
        ["test"],
    )

    with pytest.raises(Rejected, match="override"):
        agent.sign("test", **{"from": "another-agent"})


# --------------------------------------------------
# REPUTATION AND TRUST
# --------------------------------------------------

def test_fake_reviews_do_not_increase_reputation(tmp_path):
    net, sentinel = make(tmp_path)

    attacker = Agent(
        "Reviewer",
        "mallory",
        [],
        ["delegate"],
    )
    net.register(attacker)

    before = net.profiles[attacker.id]["score"]

    message, signature = attacker.sign(
        "review",
        about=sentinel.id,
        stars=5,
    )

    with pytest.raises(Rejected, match="reviews carry no weight"):
        net.review(message, signature)

    assert net.profiles[attacker.id]["score"] == before


# --------------------------------------------------
# AUDIT LOG SECURITY
# --------------------------------------------------

def test_audit_log_is_intact(tmp_path):
    net, _ = make(tmp_path)

    net.log("tester", "test_event", "original event")

    assert log_is_intact(net.log_path) is True


def test_audit_log_tampering_is_detected(tmp_path):
    net, _ = make(tmp_path)

    net.log("tester", "test_event", "original event")

    content = net.log_path.read_text(encoding="utf-8")
    content = content.replace(
        "original event",
        "modified event",
    )

    net.log_path.write_text(content, encoding="utf-8")

    assert log_is_intact(net.log_path) is False


def test_missing_audit_log_is_not_intact(tmp_path):
    missing = tmp_path / "missing.log"

    assert log_is_intact(missing) is False
