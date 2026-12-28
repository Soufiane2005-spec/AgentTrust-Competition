
"""AgentTrust HTTP API. Writing actions require the operator token."""

import json
import os
import secrets
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException

from attacks import ATTACKS, run_attack
from incident import make_team, run_incident
from net import Network, Rejected, Stopped, log_is_intact


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

TOKEN = os.getenv("OPERATOR_TOKEN") or secrets.token_urlsafe(16)

if not os.getenv("OPERATOR_TOKEN"):
    print("Operator token:", TOKEN)

app = FastAPI(title="AgentTrust")

Path("control").mkdir(exist_ok=True)

net = Network(delay=float(os.getenv("STEP_DELAY", "3")))
sentinel = make_team(net)[0]

task = {
    "status": "idle",
    "report": None,
}

lock = threading.Lock()


# --------------------------------------------------
# OPERATOR AUTHENTICATION
# --------------------------------------------------

def operator(x_token: str = Header("")):
    if not secrets.compare_digest(x_token.encode(), TOKEN.encode()):
        raise HTTPException(
            status_code=401,
            detail="bad operator token",
        )


# --------------------------------------------------
# INCIDENT EXECUTION
# --------------------------------------------------

def work():
    try:
        report = run_incident(net, sentinel)

        task.update(
            report=report,
            status="awaiting_approval",
        )

    except Stopped:
        task["status"] = "stopped"

    except Rejected as why:
        task.update(
            status="failed",
            report={"error": str(why)},
        )

    except Exception as error:
        task.update(
            status="failed",
            report={"error": f"Internal task error: {error}"},
        )


# --------------------------------------------------
# PUBLIC ENDPOINTS
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "application": "AgentTrust",
        "status": "online",
        "docs": "/docs",
    }


@app.get("/agents")
def agents():
    return [
        {
            key: value
            for key, value in profile.items()
            if key != "public"
        }
        for profile in net.profiles.values()
    ]


@app.get("/task")
def get_task():
    return task


@app.get("/proof")
def get_proofs():
    """Return Proof-of-Collaboration records."""

    return {
        "total": len(net.proofs),
        "proofs": net.proofs,
    }


@app.get("/audit")
def audit():
    """Return the hash-chained audit log."""

    lines = net.log_path.read_text(
        encoding="utf-8"
    ).splitlines()

    return {
        "intact": log_is_intact(net.log_path),
        "entries": [
            json.loads(line)
            for line in lines
        ],
    }


# --------------------------------------------------
# PROTECTED TASK ENDPOINTS
# --------------------------------------------------

@app.post(
    "/task/run",
    dependencies=[Depends(operator)],
)
def run():
    with lock:
        if task["status"] in (
            "running",
            "awaiting_approval",
        ):
            raise HTTPException(
                status_code=409,
                detail="Current task must finish or be decided first",
            )

        task.update(
            status="running",
            report=None,
        )

    threading.Thread(
        target=work,
        daemon=True,
    ).start()

    return task


@app.post(
    "/task/{decision}",
    dependencies=[Depends(operator)],
)
def decide(decision: str):
    if decision not in ("approve", "reject"):
        raise HTTPException(
            status_code=400,
            detail="Invalid decision",
        )

    with lock:
        if task["status"] != "awaiting_approval":
            raise HTTPException(
                status_code=409,
                detail="Nothing to decide",
            )

        task["status"] = (
            "approved"
            if decision == "approve"
            else "rejected"
        )

    net.log(
        "human",
        task["status"],
        "operator decision",
    )

    return task


# --------------------------------------------------
# HUMAN CONTROL
# --------------------------------------------------

@app.post(
    "/stop",
    dependencies=[Depends(operator)],
)
def stop():
    Path("control/stop-all").touch()

    return {
        "stopped": True,
    }


@app.post(
    "/resume",
    dependencies=[Depends(operator)],
)
def resume():
    Path("control/stop-all").unlink(
        missing_ok=True
    )

    return {
        "stopped": False,
    }


# --------------------------------------------------
# SECURITY ATTACK SIMULATIONS
# --------------------------------------------------

@app.post(
    "/attacks/{name}",
    dependencies=[Depends(operator)],
)
def attack(name: str):
    if name not in ATTACKS:
        raise HTTPException(
            status_code=404,
            detail="unknown attack",
        )

    try:
        # Execute attack in an isolated test network.
        # Also record its outcome in the main audit log.
        result = run_attack(
            name,
            audit_net=net,
        )

        return result

    except Rejected as why:
        net.log(
            "Network",
            "attack_error",
            f"{name}: {why}",
        )

        raise HTTPException(
            status_code=400,
            detail=str(why),
        )

    except Exception as error:
        net.log(
            "Network",
            "attack_error",
            f"{name}: {error}",
        )

        raise HTTPException(
            status_code=500,
            detail="Attack simulation failed",
        )
