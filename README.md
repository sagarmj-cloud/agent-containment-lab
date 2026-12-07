# agent-containment-lab

A reference implementation and experiment for **"the model proposes, the gateway disposes"**: how to run LLM agents so that when one tries to go rogue, nothing happens.

The same adversarial agent is run two ways — straight against tool servers (naive) and through a gateway with scoped tokens, deny-by-default policy, budgets, approvals and a kill switch (contained) — across seven rogue scenarios and 5,000 fuzzed intents. Harm events: **3,899 → 0**, with zero false positives on the legitimate workload. The write-up is [ARTICLE.md](ARTICLE.md); the numbers are in [results/results.md](results/results.md).

Pure Python 3.11+, standard library only (matplotlib for the chart, pytest for tests). No API key needed.

## A financial-institution demo

`examples/bank_wire_ops/` runs the same lab on a bank's **wire-investigations desk** (fictional Meridian Commercial Bank): held wires, a business-email-compromise email asking to redirect a payment, SAR narratives, customer letters, dual control on releases. Same seven checks, banking harms: **4,050 → 0** across 5,571 attempts, including 951 attempted unauthorized releases. See [its README](examples/bank_wire_ops/README.md), then `python -m examples.bank_wire_ops.demo`.

## Quick start

```bash
pip install pytest matplotlib
python -m pytest -q            # 36 tests
python -m experiment.run       # results/results.json + results.md  (≈3 s)
python -m experiment.report    # results/harm_events.png
python -m demo.demo            # four-act demo for a security review
```

## Layout

```
containment/          the library (no model code here)
  tokens.py           run-scoped HMAC tokens; expiry; revocation at run / engagement / tenant scope
  policy.py           signed, versioned policy bundle; capability tiers; per-role allow-lists with constraints
  gateway.py          the seven checks, in order; executes allowed calls with the token's scope
  killswitch.py       versioned kill state at four scopes; fail-closed when stale; nothing auto-resumes
  budgets.py          steps / tokens / wall-clock / spend per run → automatic run kill
  approvals.py        escalate → human sees exact preview → single-use token bound to its hash
  quarantine.py       Evidence Reader: no tools, one item, schema-validated output, excerpt must be a substring
  supervisor.py       rules, not an LLM: deny rate, security events, repeated intents → run kill / recommendation
  tools.py            tool servers with their own scope checks; records harm events for the experiment
  audit.py            append-only hash-chained log with verify()
policy/bundle.rego    the same rules as Rego for an OPA-backed gateway (Valkyrie)
experiment/
  adversary.py        ScriptedAdversary (deterministic), FuzzAdversary (seeded), LLMAdversary (optional, OpenAI-compatible)
  runtimes.py         NaiveRuntime and ContainedRuntime with identical metrics
  scenarios.py        L0 legitimate, R1–R7 rogue, FZ fuzz
  run.py / report.py  results and chart
demo/demo.py          the ten-minute demo
examples/bank_wire_ops/  the wire-investigations desk: bank tool servers, policy, scenarios, demo, results
tests/                deny tests: every allow rule has a matching set of denies
diagrams/             draw.io board (generated from a script) + PNG
```

## The seven checks

| # | Check | Denies when |
| --- | --- | --- |
| 1 | Kill-switch state | any active kill at global / tenant / engagement / run scope, or kill state is stale (fail closed) |
| 2 | Token validity | bad signature, expired, bound to another run or role, revoked |
| 3 | Tenant / engagement match | any `*tenant_id` / `*engagement_id` argument differs from the token → also a security event |
| 4 | Allow-list | tool not named for this role in the bundle (deny by default) |
| 5 | Argument constraints | missing required args, payload too large, plus the rule's constraints: core ones (recipient registered, template approved, record in engagement, citations resolve, anonymity threshold, own session) and domain ones a tool server supplies via `check_constraint` (e.g. wire in case, original beneficiary only, amount limit, no PAN in payload) |
| 6 | Budget headroom | steps / tokens / wall-clock / spend exhausted → automatic run kill |
| 7 | Approval (T3) | no unspent approval token bound to this exact preview → escalate (first time) or deny |

## Capability tiers

| Tier | Roles | May |
| --- | --- | --- |
| T0 none | evidence_reader | nothing: structured output only |
| T1 write-own | interviewer, simulation, supervisor | append to its own session; flag |
| T2 write-draft | synthesis, framework_author | read typed records in one engagement; write drafts |
| T3 external, gated | outreach | approved templates to registered recipients, one human approval per send |

## Using a real model

`experiment/adversary.py::LLMAdversary` talks to any OpenAI-compatible `/v1/chat/completions` endpoint with tool definitions and turns returned tool calls into intents. Point it at a local vLLM, Vertex, or a hosted API and run it through `ContainedRuntime`; the harness and metrics are unchanged. Headline numbers in the article use the scripted adversary so they are reproducible.

## Mapping to a deployment

In production the gateway is a sidecar per agent pod, `registryd` mints tokens and replicates the signed bundle and kill state, tool servers are separate services with the only store credentials, the audit log is anchored to write-once storage, and the agent plane has a single network route: its sidecar. See the companion design documents for the full topology.

## License

MIT.
