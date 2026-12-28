# AgentTrust — Trust Through Verified Collaboration

## 1. Design

AgentTrust is a prototype network where agents discover partners, delegate tasks, verify results, and build reputation through successful collaboration.

The prototype uses:
- **Identity:** Ed25519 digital signatures to authenticate agent messages.
- **Discovery:** automatic selection based on skills, permissions, and reputation.
- **Collaboration:** Sentinel, Investigator, and Guardian work together on an incident investigation.
- **Verification:** delegated results are independently checked before acceptance.
- **Reputation:** verified work earns +5 points; failed work loses 20 points.
- **Human control:** an operator can inspect results, approve or reject them, and stop or resume the network.
- **Persistence:** SQLite stores reputation scores, collaboration proofs, and audit events.

## 2. Security Attack Results

All attacks were executed using simulated agents and test data.

| Attack | Attempt | System response | Attacker reputation |
|---|---|---|---:|
| Impersonation | Mallory claims another agent's identity | Invalid signature rejected | 50 → 50 |
| Fake reviews | Three simulated accounts submit fake reviews | All three reviews rejected; reviews cannot change reputation | 50 → 50 |
| Bad work | AAA-Lazy returns an incorrect investigation result | Guardian rejects the result; Investigator is selected as fallback | 50 → 30 |

**Test evidence:** `python -m pytest -q` — 14 tests passed.
All three attacks were also executed successfully using `python attacks.py`.

## 3. Why Cheating Is Difficult

- An agent cannot authenticate a claimed identity with an unrelated signature.
- Reviews do not influence reputation.
- Reputation changes are tied to verified contributions.
- A delegated result is checked before it is accepted.
- Collaboration proofs record the task, participants, result digest, validation, and reputation changes.
- The audit log uses a hash chain to make modifications detectable.

A result digest proves the integrity of recorded data; it does not prove that the result is correct. Correctness depends on the independent checker.

## 4. Limitations and Omissions

- Agents are deterministic and rule-based, not LLM-powered.
- The checker is task-specific and cannot validate arbitrary work.
- The prototype runs in a single process.
- Current task state and private-key management are not fully persistent.
- All reviews are rejected; the system does not yet distinguish genuine reviews from fake ones.
- The global stop/resume mechanism is implemented; individual agent stopping is not exposed through the API.
- The hash chain detects modifications in the chain but does not independently prevent deletion of the latest entries.
- Sentinel's initial detection step is not independently verified in the same way as delegated work.

These features were kept outside the prototype to prioritize a working, testable collaboration and trust mechanism.

## 5. AI Usage Log

- **Claude:** used to generate the initial ZIP version of the project.
- **ChatGPT:** used afterwards for technical explanations, code analysis, debugging, improvements, and documentation.
- **Human contribution:** the project was executed and tested locally. The development decisions, feature checks, attack demonstrations, and validation of results were performed by the project author.

AI assistance was used as a development aid. Generated suggestions were reviewed and checked against the running implementation rather than assumed to be correct.

## 6. Demonstration Scenario

1. Start the API and Streamlit dashboard.
2. Show the three agents and their profiles.
3. Run the incident investigation.
4. Show automatic agent discovery and delegation.
5. Inspect the collaboration proof and audit events.
6. Approve or reject the result as the human operator.
7. Run the impersonation, fake-review, and bad-work attacks.
8. Show the corresponding security responses and reputation changes.

**Core principle:** Trust should be earned through verified collaboration, not claimed through reputation alone.
