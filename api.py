"""HTTP API. Writing actions need the operator token."""
import json, os, secrets, threading
from pathlib import Path
from fastapi import Depends, FastAPI, Header, HTTPException
from attacks import ATTACKS, run_attack
from incident import make_team, run_incident
from net import Network, Rejected, Stopped, log_is_intact

TOKEN = os.getenv("OPERATOR_TOKEN") or secrets.token_urlsafe(16)
if not os.getenv("OPERATOR_TOKEN"):
    print("Operator token:", TOKEN)

app = FastAPI(title="AgentTrust")
Path("control").mkdir(exist_ok=True)
net = Network(delay=float(os.getenv("STEP_DELAY", "3")))
sentinel = make_team(net)[0]
task = {"status": "idle", "report": None}
lock = threading.Lock()

def operator(x_token: str = Header("")):
    if not secrets.compare_digest(x_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "bad operator token")

def work():
    try:
        task.update(report=run_incident(net, sentinel), status="awaiting_approval")
    except Stopped:
        task["status"] = "stopped"
    except Rejected as why:
        task.update(status="failed", report={"error": str(why)})

@app.get("/agents")
def agents():
    return [{k: v for k, v in p.items() if k != "public"} for p in net.profiles.values()]

@app.get("/task")
def get_task():
    return task

@app.get("/audit")
def audit():
    lines = net.log_path.read_text().splitlines()
    return {"intact": log_is_intact(net.log_path), "entries": [json.loads(l) for l in lines]}

@app.post("/task/run", dependencies=[Depends(operator)])
def run():
    with lock:
        if task["status"] == "running":
            raise HTTPException(409, "already running")
        task.update(status="running", report=None)
    threading.Thread(target=work, daemon=True).start()
    return task

@app.post("/task/{decision}", dependencies=[Depends(operator)])
def decide(decision: str):
    if decision not in ("approve", "reject") or task["status"] != "awaiting_approval":
        raise HTTPException(409, "nothing to decide")
    task["status"] = decision + ("d" if decision == "approve" else "ed")
    net.log("human", task["status"], "operator decision")
    return task

@app.post("/stop", dependencies=[Depends(operator)])
def stop():
    Path("control/stop-all").touch()
    return {"stopped": True}

@app.post("/resume", dependencies=[Depends(operator)])
def resume():
    Path("control/stop-all").unlink(missing_ok=True)
    return {"stopped": False}

@app.post("/attacks/{name}", dependencies=[Depends(operator)])
def attack(name: str):
    if name not in ATTACKS:
        raise HTTPException(404, "unknown attack")
    return run_attack(name)
