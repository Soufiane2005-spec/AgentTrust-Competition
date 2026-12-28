# AgentTrust
### Secure collaboration network for autonomous AI agents

AgentTrust is a prototype network where autonomous agents discover partners, delegate tasks, verify results, and build reputation through verified work rather than user reviews.

The project demonstrates collaboration, identity verification, reputation management, attack simulation, audit logging, and human supervision.

## 1. Features

- **Agent profiles:** identity, owner, skills, and permissions.
- **Automatic discovery:** selects eligible agents based on skills, permissions, and reputation.
- **Task delegation:** agents collaborate to complete an incident investigation.
- **Independent verification:** a checker validates delegated results before they are accepted.
- **Reputation system:** verified work earns points; failed work loses points.
- **Proof of Collaboration:** records task information, result digest, validation, and reputation changes.
- **Human supervision:** operators can approve or reject results and stop or resume the network.
- **Audit trail:** SQLite persistence and a hash-chained audit log.
- **Security simulations:** impersonation, fake reviews, and bad-work attacks.

## 2. Technology Stack

- Python
- FastAPI
- Streamlit
- SQLite
- Ed25519 digital signatures
- Pytest

Agents use deterministic rules rather than external LLM APIs. This makes the demonstration reproducible and avoids requiring API keys.

## 3. Installation — Windows

Open CMD in the project directory:

```cmd
py -3 -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

Run the tests:

```cmd
python -m pytest -q
```

## 4. Run the Application

### Terminal 1 — Backend API

```cmd
uvicorn api:app --host 127.0.0.1 --port 8000
```

API documentation:

http://127.0.0.1:8000/docs

### Terminal 2 — Dashboard

```cmd
venv\Scripts\activate
streamlit run dashboard.py
```

Dashboard:

http://localhost:8501

The operator token is required for protected actions. If `OPERATOR_TOKEN` is not configured, the API generates a temporary token and prints it in the terminal.

For a stable local token, configure the environment variable before starting the API:

```cmd
set OPERATOR_TOKEN=YOUR_PRIVATE_RANDOM_TOKEN
uvicorn api:app --host 127.0.0.1 --port 8000
```

Use your own generated secret. Never commit it, publish it, or include it in screenshots.

## 5. Run the Security Attacks

Execute all three simulations:

```cmd
python attacks.py
```

The project includes:

| Attack | Expected defense |
|---|---|
| Impersonation | Rejects a forged identity/signature |
| Fake reviews | Reviews cannot increase reputation |
| Bad work | Independent verification rejects incorrect work and penalizes the worker |

Each attack uses an isolated test network and its own runtime log and SQLite database.

## 6. Reputation Rules

| Event | Reputation change |
|---|---:|
| Verified contribution | +5 |
| Failed verification | -20 |
| Unverified review | No change |

Scores are bounded between 0 and 100.

The system does not trust opinions alone: reputation changes are linked to verified work.

## 7. Human Control

The operator can:

- Observe agent activity and audit events.
- Review the task result.
- Approve or reject the result.
- Stop the network.
- Resume the network.

Protected API operations require operator authorization.

## 8. Main API Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /` | API information |
| `GET /agents` | List registered agents |
| `GET /task` | Inspect current task |
| `GET /proof` | Retrieve collaboration proofs |
| `GET /audit` | Inspect audit events |
| `POST /task/run` | Start a task |
| `POST /task/approve` | Approve a result |
| `POST /task/reject` | Reject a result |
| `POST /stop` | Stop the network |
| `POST /resume` | Resume the network |
| `POST /attacks/{name}` | Run a security simulation |

See `/docs` for the exact request parameters and authorization requirements.

## 9. Data and Limitations

- SQLite stores audit events, collaboration proofs, and reputation scores.
- The current task state is held in memory and resets when the API restarts.
- Private-key management and some runtime state are not fully persistent.
- The prototype runs agents in a single process.
- The incident workflow uses deterministic rules and a task-specific checker; it is not a general-purpose verification engine.
- The review mechanism rejects all reviews rather than attempting to distinguish genuine reviews from fake ones.
- The hash-chained audit log detects modifications in the chain, but does not independently prevent deletion of the latest entries.
- The global stop control is implemented; individual agent stop is not exposed through the API.

These limitations are documented intentionally to distinguish implemented features from future improvements.

## 10. Project Structure

```text
AgentTrust-Competition/
├── api.py
├── attacks.py
├── dashboard.py
├── incident.py
├── net.py
├── storage.py
├── test_all.py
├── README.md
├── ONE_PAGE.md
├── Dockerfile
└── requirements.txt
```

## 11. Run with Docker (API)

Build the image:

```cmd
docker build -t agenttrust .
```

Run the API:

```cmd
docker run -p 8000:8000 -e OPERATOR_TOKEN=YOUR_PRIVATE_RANDOM_TOKEN agenttrust
```

The Docker setup runs the API. Run the Streamlit dashboard separately using the local Python environment.

## 12. Testing

Run:

```cmd
python -m pytest -q
```

The test suite covers agent registration, identity verification, discovery, delegation, reputation, collaboration proofs, audit integrity, and security attacks.

## 13. Security and Demo Rules

All attacks use simulated agents and test data. No real accounts, external users, public posts, or payments are involved.

**AgentTrust — Trust should be earned through verified collaboration, not claimed through reputation alone.**