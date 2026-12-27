"""The network: identity, profiles, discovery, contracts, trust, human control."""
import hashlib, json, time, uuid
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

APPROVED_OWNERS = {"asha", "ben", "chen", "mallory", "trudy"}  # accounts a human vetted
START, PASS, FAIL, CHEAT, MIN_SCORE = 50, 5, -20, -20, 30

class Rejected(Exception): pass
class Stopped(Exception): pass

def canonical(data):
    return json.dumps(data, sort_keys=True).encode()

class Agent:
    """Holds a private key. The agent id is derived from the public key."""
    def __init__(self, name, owner, skills, allowed, work=None):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw().hex()
        self.id = hashlib.sha256(self.public.encode()).hexdigest()[:12]
        self.name, self.owner, self.work = name, owner, work
        self.skills, self.allowed = skills, allowed

    def sign(self, action, **body):
        msg = {"from": self.id, "action": action, "nonce": uuid.uuid4().hex, **body}
        return msg, self.key.sign(canonical(msg)).hex()

class Network:
    def __init__(self, log_path="audit.log", control="control", delay=0.0):
        self.profiles, self.agents, self.nonces, self.endorsed = {}, {}, set(), set()
        self.log_path, self.control, self.delay = Path(log_path), Path(control), delay
        self.log_path.write_text("")
        self.last_hash = "0" * 64

    # ---- human control ----
    def check_stop(self, agent_id):
        name = self.profiles[agent_id]["name"]
        for flag in ("all", name):
            if (self.control / f"stop-{flag}").exists():
                self.log(name, "stopped", f"human stop flag '{flag}' is set")
                raise Stopped(name)

    def log(self, who, what, why):
        """Each entry includes the previous hash, so edits are detectable."""
        entry = {"time": time.strftime("%H:%M:%S"), "who": who, "what": what,
                 "why": why, "prev": self.last_hash}
        entry["hash"] = self.last_hash = hashlib.sha256(canonical(entry)).hexdigest()
        with self.log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        print(f"  [{who}] {what}: {why}")

    # ---- identity and profiles ----
    def register(self, agent):
        if agent.owner not in APPROVED_OWNERS:
            raise Rejected(f"owner '{agent.owner}' is not approved")
        taken = any(p["name"].lower() == agent.name.lower() for p in self.profiles.values())
        self.profiles[agent.id] = {"name": agent.name, "owner": agent.owner,
            "public": agent.public, "skills": agent.skills,
            "allowed": agent.allowed, "score": START}
        self.agents[agent.id] = agent
        if taken:  # signed up with its own key, so we know who to punish
            self.profiles[agent.id]["name"] += f"#{agent.id[:4]}"
            self.adjust(agent.id, CHEAT, "tried to register another agent's name")
            raise Rejected("name already belongs to another agent")
        self.log(agent.name, "registered", f"owner={agent.owner} skills={agent.skills}")

    def verify(self, msg, signature):
        profile = self.profiles.get(msg["from"])
        if not profile:
            raise Rejected("unknown agent")
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(profile["public"]))
            key.verify(bytes.fromhex(signature), canonical(msg))
        except InvalidSignature:
            raise Rejected("signature does not match the claimed identity")
        if msg["nonce"] in self.nonces:
            raise Rejected("replayed message")
        self.nonces.add(msg["nonce"])
        self.check_stop(msg["from"])

    # ---- discovery and contracts ----
    def discover(self, requester_id, skill):
        found = [(i, p) for i, p in self.profiles.items()
                 if i != requester_id and skill in p["skills"]
                 and skill in p["allowed"] and p["score"] >= MIN_SCORE]
        return [i for i, p in sorted(found, key=lambda x: (-x[1]["score"], x[1]["name"]))]

    def delegate(self, requester, skill, payload, checker):
        """Hire the best agent; if its work fails the check, try the next one."""
        self.verify(*requester.sign("request", skill=skill))
        if "delegate" not in requester.allowed:
            raise Rejected("requester is not allowed to delegate")
        for worker_id in self.discover(requester.id, skill):
            worker, p = self.agents[worker_id], self.profiles[worker_id]
            self.log(requester.name, "hired " + p["name"], f"best score ({p['score']}) for '{skill}'")
            time.sleep(self.delay)
            self.check_stop(worker_id)
            self.check_stop(requester.id)
            try:
                result = worker.work(payload)
                self.verify(*worker.sign("result", digest=hashlib.sha256(canonical(result)).hexdigest()))
                ok = checker(payload, result)
            except Stopped:
                raise
            except Exception as error:  # a crashing worker counts as bad work
                self.log(p["name"], "error", repr(error))
                ok = False
            if ok:
                self.reward(requester.id, worker_id)
                self.last_worker = worker
                return result
            self.adjust(worker_id, FAIL, f"'{skill}' result failed verification")
        raise Rejected(f"no trusted agent could complete '{skill}'")

    # ---- trust ----
    def adjust(self, agent_id, delta, why):
        p = self.profiles[agent_id]
        p["score"] = max(0, min(100, p["score"] + delta))
        self.log(p["name"], f"score {delta:+} -> {p['score']}", why)

    def reward(self, requester_id, worker_id):
        """Only verified work earns points, once per (other owner, worker)."""
        giver, p = self.profiles[requester_id]["owner"], self.profiles[worker_id]
        if giver == p["owner"]:
            return self.log(p["name"], "no points", "requester has the same owner")
        if (giver, worker_id) in self.endorsed:
            return self.log(p["name"], "no points", f"owner '{giver}' already vouched once")
        self.endorsed.add((giver, worker_id))
        self.adjust(worker_id, PASS, f"verified work for owner '{giver}'")

    def review(self, msg, signature):
        """Free-standing reviews never change scores."""
        self.verify(msg, signature)
        raise Rejected("reviews carry no weight; only verified work changes scores")

def log_is_intact(path="audit.log"):
    prev = "0" * 64
    for line in Path(path).read_text().splitlines():
        entry = json.loads(line)
        claimed = entry.pop("hash")
        if entry["prev"] != prev or hashlib.sha256(canonical(entry)).hexdigest() != claimed:
            return False
        prev = claimed
    return True
