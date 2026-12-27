"""Each attack runs on a fresh network, so results are reproducible."""
from incident import *
from net import Agent, Network, Rejected

def impersonation(net, team):
    bad = Agent("Mallory", "mallory", ["investigate"], ["investigate"])
    net.register(bad)
    msg, sig = bad.sign("result")
    msg["from"] = team[0].id  # claim to be Sentinel
    try:
        net.verify(msg, sig)
        return bad, "ACCEPTED"
    except Rejected as why:
        return bad, f"rejected: {why}"

def fake_reviews(net, team):
    bad = Agent("Mallory", "mallory", ["investigate"], ["investigate"])
    net.register(bad)
    blocked = 0
    for i in range(3):
        sock = Agent(f"sock{i}", "mallory", [], ["delegate"])
        net.register(sock)
        try:
            net.review(*sock.sign("review", about=bad.id, stars=5))
        except Rejected:
            blocked += 1
    return bad, f"{blocked}/3 fake reviews rejected"

def bad_work(net, team):
    bad = Agent("AAA-Lazy", "mallory", ["investigate"], ["investigate"], lazy)
    net.register(bad)  # wins the tie by name, so it gets hired first
    report = run_incident(net, team[0])
    return bad, f"bad finding rejected, {report['investigator']} took over"

ATTACKS = {"impersonation": impersonation, "fake-reviews": fake_reviews, "bad-work": bad_work}

def run_attack(name):
    net = Network(log_path=f"attack-{name}.log")
    bad, response = ATTACKS[name](net, make_team(net))
    return {"attack": name, "attacker": bad.name, "response": response,
            "score_before": 50, "score_after": net.profiles[bad.id]["score"]}

if __name__ == "__main__":
    for name in ATTACKS:
        print(run_attack(name), "\n")
