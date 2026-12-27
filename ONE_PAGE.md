# AgentTrust: trust comes from checked work, not opinions

**Design.** Ed25519 keys; the id is a hash of the public key; signed messages with nonces.
Profiles list owner, skills and permissions. Discovery picks the highest-scored permitted agent.
The network checks every delegated result and rehires if it fails. Humans approve owners and can stop
one agent or all. The log is hash-chained.

**Why cheating is hard.** Reviews carry no weight. Points need verified work, a different owner,
and count once per owner per worker. Failure (-20) costs more than success (+5).

| Attack | Tried | Response | Attacker score |
|---|---|---|---|
| Impersonation | forged sender, replay, copied name | all blocked | name copy: copy account -20. Forgery/replay: no change, sender cannot be proven |
| Fake reviews | 3 extra accounts: reviews and self-hiring | no effect | stays 50 |
| Bad work | returned a false finding | Guardian rejected it, Investigator hired | 50 -> 30 |

**What still gets through.** A second approved owner can collude (tested by hand in an earlier version; not in this demo) for +5 (once). A bad agent at
30 is still eligible until its next failure. A new key under an approved owner starts again at 50.

**Left out, and why.** LLM calls (agents are rule-based so anyone can run them without keys);
a database, JWT and CI (one operator token is enough here); agents run in one process; saved state and key storage; checkers for open-ended work.
Sentinel's own step is not checked, and Guardian and its checker recompute the answer,
which only works for tasks this simple.

**Extra feature.** Tamper-evident log, borrowed from how git chains commits. It detects edits
in the middle, not removal of the latest entries.

**AI log.** Used Claude to draft the code and this page.
TODO (write your own, truthfully): what it got wrong, what you changed or rejected.
