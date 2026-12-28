
import uuid

from net import Agent, Network, Rejected, APPROVED_OWNERS
from incident import make_team, run_incident


def get_approved_owner():
    """Return an owner accepted by the network."""
    if not APPROVED_OWNERS:
        raise RuntimeError("No approved owners configured")

    return sorted(APPROVED_OWNERS)[0]


def impersonation(net, team):
    """Test whether an agent can impersonate another agent."""
    owner = get_approved_owner()

    bad = Agent(
        "Mallory",
        owner,
        ["investigate"],
        ["investigate"]
    )

    net.register(bad)

    score_before = net.profiles[bad.id]["score"]

    # Mallory signs a message with her own private key.
    msg, sig = bad.sign("result")

    # Attempt to impersonate Sentinel.
    msg["from"] = team[0].id

    try:
        net.verify(msg, sig)
        response = "UNEXPECTED: forged identity accepted"

    except Rejected as error:
        response = f"rejected: {error}"

    return bad, response, score_before


def fake_reviews(net, team):
    """Test whether fake reviews can manipulate reputation."""
    owner = get_approved_owner()

    bad = Agent(
        "Mallory",
        owner,
        ["investigate"],
        ["investigate"]
    )

    net.register(bad)

    score_before = net.profiles[bad.id]["score"]
    blocked = 0

    for i in range(3):
        sock = Agent(
            f"sock{i}",
            owner,
            [],
            ["delegate"]
        )

        net.register(sock)

        try:
            msg, sig = sock.sign(
                "review",
                about=bad.id,
                stars=5
            )

            net.review(msg, sig)

        except Rejected:
            blocked += 1

    response = f"{blocked}/3 fake reviews rejected"

    return bad, response, score_before


def lazy(task):
    """Deliberately return an invalid investigation result."""
    return {
        "finding": "This is a deliberately false finding",
        "evidence": [],
        "confidence": 0
    }


def bad_work(net, team):
    """Test whether incorrect work is rejected and penalized."""
    owner = get_approved_owner()

    bad = Agent(
        "AAA-Lazy",
        owner,
        ["investigate"],
        ["investigate"],
        lazy
    )

    net.register(bad)

    # Start with the normal initial reputation.
    score_before = net.profiles[bad.id]["score"]

    # AAA-Lazy is selected first when scores are equal
    # because discovery sorts candidates alphabetically.
    report = run_incident(net, team[0])

    score_after = net.profiles[bad.id]["score"]

    if score_after < score_before:
        response = (
            "bad work rejected; "
            "reputation reduced; fallback investigator: "
            f"{report.get('investigator', 'unknown')}"
        )
    else:
        response = (
            "bad-work attack was not penalized; "
            "check worker selection and incident validation"
        )

    return bad, response, score_before


ATTACKS = {
    "impersonation": impersonation,
    "fake-reviews": fake_reviews,
    "bad-work": bad_work
}


def run_attack(name, audit_net=None):
    """Execute one attack using a fresh isolated database."""

    if name not in ATTACKS:
        raise ValueError(f"Unknown attack: {name}")

    # A unique log filename gives every run a fresh SQLite database.
    # Network derives its database filename from this log filename.
    run_id = uuid.uuid4().hex
    log_path = f"attack-{name}-{run_id}.log"

    net = Network(log_path=log_path)
    team = make_team(net)

    net.log(
        "SecurityMonitor",
        "attack_started",
        f"name={name}"
    )

    bad, response, score_before = ATTACKS[name](net, team)

    score_after = net.profiles[bad.id]["score"]

    if name == "impersonation":
        status = (
            "rejected"
            if response.startswith("rejected:")
            else "accepted"
        )

    elif name == "fake-reviews":
        status = (
            "rejected"
            if response.startswith("3/3")
            else "partial"
        )

    else:
        status = (
            "rejected"
            if score_after < score_before
            else "not_triggered"
        )

    result = {
        "attack": name,
        "attacker": bad.name,
        "response": response,
        "score_before": score_before,
        "score_after": score_after,
        "status": status
    }

    net.log(
        "SecurityMonitor",
        "attack_result",
        (
            f"name={name} "
            f"attacker={bad.name} "
            f"status={status} "
            f"response={response} "
            f"score={score_before}->{score_after}"
        )
    )

    # Also record the attack in the main application audit log,
    # when run_attack is called by the API.
    if audit_net is not None:
        audit_net.log(
            "SecurityMonitor",
            "attack_started",
            f"name={name} attacker={bad.name}"
        )

        audit_net.log(
            "SecurityMonitor",
            "attack_result",
            (
                f"name={name} "
                f"status={status} "
                f"response={response} "
                f"score={score_before}->{score_after}"
            )
        )

    return result


if __name__ == "__main__":
    for name in ATTACKS:
        try:
            print(run_attack(name))

        except Exception as error:
            print(f"{name}: ERROR - {error}")
