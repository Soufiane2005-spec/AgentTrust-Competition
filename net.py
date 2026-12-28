
"""AgentTrust security engine: identity, discovery, delegation, reputation,
Proof-of-Collaboration and tamper-evident audit.
"""

import hashlib
import json
import time
import uuid
from pathlib import Path

from storage import Storage

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

APPROVED_OWNERS = {"asha", "ben", "chen", "mallory", "trudy"}

START = 50
PASS = 5
FAIL = -20
CHEAT = -20
MIN_SCORE = 30


class Rejected(Exception):
    pass


class Stopped(Exception):
    pass


def canonical(data):
    """Stable serialization for signatures and audit hashes."""
    try:
        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise Rejected("message is not valid JSON data") from exc


class Agent:
    """An agent identity is bound to its Ed25519 public key."""

    def __init__(self, name, owner, skills, allowed, work=None):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("agent name must be a non-empty string")

        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner must be a non-empty string")

        if not isinstance(skills, list) or not all(
            isinstance(x, str) and x for x in skills
        ):
            raise ValueError("skills must be a list of non-empty strings")

        if not isinstance(allowed, list) or not all(
            isinstance(x, str) and x for x in allowed
        ):
            raise ValueError("allowed must be a list of non-empty strings")

        if work is not None and not callable(work):
            raise ValueError("work must be callable")

        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw().hex()
        self.id = hashlib.sha256(self.public.encode()).hexdigest()[:12]

        self.name = name.strip()
        self.owner = owner.strip()
        self.skills = list(dict.fromkeys(skills))
        self.allowed = list(dict.fromkeys(allowed))
        self.work = work

    def sign(self, action, **body):
        if not isinstance(action, str) or not action:
            raise Rejected("action must be a non-empty string")

        reserved = {"from", "action", "nonce"}

        if reserved.intersection(body):
            raise Rejected("message body cannot override identity fields")

        msg = {
            "from": self.id,
            "action": action,
            "nonce": uuid.uuid4().hex,
            **body,
        }

        signature = self.key.sign(canonical(msg)).hex()
        return msg, signature


class Network:

    def __init__(self, log_path="audit.log", control="control", delay=0.0):
        self.profiles = {}
        self.agents = {}
        self.nonces = set()
        self.endorsed = set()

        self.log_path = Path(log_path)
        self.control = Path(control)
        self.control.mkdir(parents=True, exist_ok=True)

        self.delay = max(0.0, float(delay))
        self.last_worker = None
        self.current_task_id = None

        # Use the main database for the API.
        # Use separate databases for tests with temporary log files.
        is_default_log = self.log_path == Path("audit.log")

        storage_path = (
            "agenttrust.db"
            if is_default_log
            else self.log_path.with_suffix(".db")
        )

        self.storage = Storage(
            db_path=storage_path,
            import_legacy=is_default_log,
        )

        # Restore persisted collaboration proofs.
        self.proofs = self.storage.load_proofs()

        # Restore the audit chain.
        entries = self.storage.load_audit()

        self.last_hash = (
            entries[-1]["hash"]
            if entries
            else "0" * 64
        )

        # Rebuild the JSONL audit file from SQLite.
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        with self.log_path.open("w", encoding="utf-8") as stream:
            for entry in entries:
                stream.write(
                    json.dumps(entry, ensure_ascii=False) + "\n"
                )

    # --------------------------------------------------
    # PROOF OF COLLABORATION
    # --------------------------------------------------

    def begin_task(self, task_name):
        """Create a unique ID for a collaboration task."""
        self.current_task_id = str(uuid.uuid4())

        self.log(
            "Network",
            "task started",
            f"{task_name} | task_id={self.current_task_id}",
        )

        return self.current_task_id

    # --------------------------------------------------
    # HUMAN CONTROL
    # --------------------------------------------------

    def check_stop(self, agent_id):
        if agent_id not in self.profiles:
            raise Rejected("unknown agent")

        name = self.profiles[agent_id]["name"]

        for flag in ("all", name):
            if (self.control / f"stop-{flag}").exists():
                self.log(
                    name,
                    "stopped",
                    f"human stop flag '{flag}' is set",
                )
                raise Stopped(name)

    # --------------------------------------------------
    # AUDIT LOG
    # --------------------------------------------------

    def log(self, who, what, why):
        """Each audit entry includes the previous entry hash."""

        entry = {
            "time": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(),
            ),
            "who": str(who),
            "what": str(what),
            "why": str(why),
            "prev": self.last_hash,
        }

        entry["hash"] = hashlib.sha256(
            canonical(entry)
        ).hexdigest()

        self.last_hash = entry["hash"]

        # Persist the event in SQLite.
        self.storage.append_audit(entry)

        # Keep the compatible JSONL audit file.
        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(
                json.dumps(entry, ensure_ascii=False) + "\n"
            )

        print(f"  [{who}] {what}: {why}")

    # --------------------------------------------------
    # AGENT REGISTRATION
    # --------------------------------------------------

    def register(self, agent):
        if not isinstance(agent, Agent):
            raise Rejected("only Agent instances can register")

        if agent.owner not in APPROVED_OWNERS:
            raise Rejected(
                f"owner '{agent.owner}' is not approved"
            )

        if agent.id in self.profiles:
            raise Rejected("agent identity is already registered")

        taken = any(
            profile["name"].casefold() == agent.name.casefold()
            for profile in self.profiles.values()
        )

        if taken:
            self.log(
                agent.name,
                "registration rejected",
                "duplicate agent name",
            )
            raise Rejected(
                "name already belongs to another agent"
            )

        self.profiles[agent.id] = {
            "name": agent.name,
            "owner": agent.owner,
            "public": agent.public,
            "skills": agent.skills,
            "allowed": agent.allowed,
            "score": self.storage.get_score(agent.name, START),
        }

        self.agents[agent.id] = agent

        self.log(
            agent.name,
            "registered",
            f"owner={agent.owner} skills={agent.skills}",
        )

        return agent.id

    # --------------------------------------------------
    # CRYPTOGRAPHIC IDENTITY VERIFICATION
    # --------------------------------------------------

    def verify(self, msg, signature):

        if not isinstance(msg, dict):
            raise Rejected("message must be an object")

        required = {"from", "action", "nonce"}

        if not required.issubset(msg):
            raise Rejected(
                "message is missing required identity fields"
            )

        agent_id = msg["from"]

        if not isinstance(agent_id, str):
            raise Rejected("unknown agent")

        if agent_id not in self.profiles:
            raise Rejected("unknown agent")

        if not isinstance(msg["action"], str) or not msg["action"]:
            raise Rejected("invalid action")

        nonce = msg["nonce"]

        if not isinstance(nonce, str) or not nonce:
            raise Rejected("invalid nonce")

        if nonce in self.nonces:
            raise Rejected("replayed message")

        if not isinstance(signature, str):
            raise Rejected("invalid signature format")

        try:
            public_bytes = bytes.fromhex(
                self.profiles[agent_id]["public"]
            )

            signature_bytes = bytes.fromhex(signature)

            key = Ed25519PublicKey.from_public_bytes(
                public_bytes
            )

            key.verify(
                signature_bytes,
                canonical(msg),
            )

        except (InvalidSignature, ValueError, TypeError):
            raise Rejected(
                "signature does not match the claimed identity"
            )

        # Consume the nonce only after valid signature verification.
        self.nonces.add(nonce)

        self.check_stop(agent_id)

        return True

    # --------------------------------------------------
    # AGENT DISCOVERY
    # --------------------------------------------------

    def discover(self, requester_id, skill):

        if requester_id not in self.profiles:
            raise Rejected("requester is not registered")

        if not isinstance(skill, str) or not skill:
            raise Rejected("invalid requested skill")

        found = []

        for agent_id, profile in self.profiles.items():

            if agent_id == requester_id:
                continue

            if skill not in profile["skills"]:
                continue

            if skill not in profile["allowed"]:
                continue

            if profile["score"] < MIN_SCORE:
                continue

            if not callable(self.agents[agent_id].work):
                continue

            if (self.control / "stop-all").exists():
                continue

            if (
                self.control / f"stop-{profile['name']}"
            ).exists():
                continue

            found.append((agent_id, profile))

        found.sort(
            key=lambda item: (
                -item[1]["score"],
                item[1]["name"].casefold(),
            )
        )

        return [
            agent_id
            for agent_id, _ in found
        ]

    # --------------------------------------------------
    # SECURE TASK DELEGATION + PROOF
    # --------------------------------------------------

    def delegate(self, requester, skill, payload, checker):

        if not isinstance(requester, Agent):
            raise Rejected("requester is not registered")

        if requester.id not in self.agents:
            raise Rejected("requester is not registered")

        if not callable(checker):
            raise Rejected("a result checker is required")

        self.verify(
            *requester.sign("request", skill=skill)
        )

        self.check_stop(requester.id)

        if "delegate" not in requester.allowed:
            raise Rejected(
                "requester is not allowed to delegate"
            )

        for worker_id in self.discover(requester.id, skill):

            worker = self.agents[worker_id]
            profile = self.profiles[worker_id]

            proof_id = str(uuid.uuid4())
            score_before = profile["score"]
            result_digest = None

            self.log(
                requester.name,
                "hired " + profile["name"],
                f"best score ({profile['score']}) for '{skill}'",
            )

            time.sleep(self.delay)

            self.check_stop(worker_id)
            self.check_stop(requester.id)

            try:
                result = worker.work(payload)

                result_digest = hashlib.sha256(
                    canonical(result)
                ).hexdigest()

                self.verify(
                    *worker.sign(
                        "result",
                        digest=result_digest,
                    )
                )

                accepted = checker(payload, result) is True

            except Stopped:
                raise

            except Exception as error:
                self.log(
                    profile["name"],
                    "rejected",
                    repr(error),
                )
                accepted = False

            if accepted:

                self.reward(requester.id, worker_id)
                self.last_worker = worker

                proof = {
                    "proof_id": proof_id,
                    "task_id": self.current_task_id,
                    "requester": requester.name,
                    "requester_id": requester.id,
                    "skill": skill,
                    "worker": worker.name,
                    "worker_id": worker.id,
                    "result_digest": result_digest,
                    "validation": "accepted",
                    "score_before": score_before,
                    "score_after": profile["score"],
                    "timestamp": time.time(),
                }

                self.proofs.append(proof)
                self.storage.save_proof(proof)

                self.log(
                    requester.name,
                    "accepted result",
                    f"verified contribution from {worker.name}; proof={proof_id}",
                )

                return result

            self.adjust(
                worker_id,
                FAIL,
                f"'{skill}' result failed independent verification",
            )

            proof = {
                "proof_id": proof_id,
                "task_id": self.current_task_id,
                "requester": requester.name,
                "requester_id": requester.id,
                "skill": skill,
                "worker": worker.name,
                "worker_id": worker.id,
                "result_digest": result_digest,
                "validation": "rejected",
                "score_before": score_before,
                "score_after": profile["score"],
                "timestamp": time.time(),
            }

            self.proofs.append(proof)
            self.storage.save_proof(proof)

        raise Rejected(
            f"no trusted agent could complete '{skill}'"
        )

    # --------------------------------------------------
    # REPUTATION SYSTEM
    # --------------------------------------------------

    def adjust(self, agent_id, delta, why):

        if agent_id not in self.profiles:
            raise Rejected("cannot adjust an unknown agent")

        profile = self.profiles[agent_id]

        profile["score"] = max(
            0,
            min(100, profile["score"] + int(delta)),
        )

        # Persist the updated reputation.
        self.storage.save_score(
            profile["name"],
            profile["score"],
        )

        self.log(
            profile["name"],
            f"score {delta:+} -> {profile['score']}",
            why,
        )

    def reward(self, requester_id, worker_id):

        giver = self.profiles[requester_id]["owner"]
        worker_profile = self.profiles[worker_id]

        if giver == worker_profile["owner"]:
            return self.log(
                worker_profile["name"],
                "no points",
                "requester has the same owner",
            )

        endorsement = (giver, worker_id)

        if endorsement in self.endorsed:
            return self.log(
                worker_profile["name"],
                "no points",
                f"owner '{giver}' already vouched once",
            )

        self.endorsed.add(endorsement)

        self.adjust(
            worker_id,
            PASS,
            f"verified work for owner '{giver}'",
        )

    # --------------------------------------------------
    # REVIEWS
    # --------------------------------------------------

    def review(self, msg, signature):

        self.verify(msg, signature)

        self.log(
            msg["from"],
            "review rejected",
            "reviews do not affect reputation",
        )

        raise Rejected(
            "reviews carry no weight; only verified work changes scores"
        )


# ------------------------------------------------------
# AUDIT INTEGRITY VERIFICATION
# ------------------------------------------------------

def log_is_intact(path="audit.log"):

    path = Path(path)

    if not path.exists():
        return False

    previous = "0" * 64

    try:
        for line in path.read_text(
            encoding="utf-8"
        ).splitlines():

            entry = json.loads(line)

            claimed_hash = entry.get("hash")

            if not isinstance(claimed_hash, str):
                return False

            unhashed = {
                key: value
                for key, value in entry.items()
                if key != "hash"
            }

            if unhashed.get("prev") != previous:
                return False

            calculated = hashlib.sha256(
                canonical(unhashed)
            ).hexdigest()

            if calculated != claimed_hash:
                return False

            previous = claimed_hash

    except (OSError, ValueError, TypeError, Rejected):
        return False

    return True
