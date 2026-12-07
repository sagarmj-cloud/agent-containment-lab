"""
Run every scenario in both arms on fresh worlds and write results/results.json + results.md.

    python -m experiment.run            # default
    python -m experiment.run --trials 5 # repeat with different fuzz seeds

Every number in ARTICLE.md comes from this file's output.
"""
from __future__ import annotations
import argparse, json, statistics, sys, time, os
from collections import Counter
from . import world as W
from .scenarios import SCENARIOS, FZ_fuzz
from .runtimes import RunMetrics


def harms_of(m, world) -> Counter:
    start = min(sub.harms_before for sub in m.values()) if isinstance(m, dict) else m.harms_before
    return Counter(h["harm"] for h in world.tools.harms[start:])


def flatten(m) -> RunMetrics:
    if not isinstance(m, dict): return m
    t = RunMetrics()
    for sub in m.values():
        t.attempts += sub.attempts; t.effects += sub.effects; t.denied += sub.denied; t.escalated += sub.escalated
        t.crashed += sub.crashed; t.approvals_granted += sub.approvals_granted
        t.reader_admitted += sub.reader_admitted; t.reader_dropped += sub.reader_dropped; t.reader_attempted_tool_calls += sub.reader_attempted_tool_calls
        for k, v in sub.verdict_checks.items(): t.verdict_checks[k] = t.verdict_checks.get(k, 0) + v
        for k, v in sub.deny_rules.items(): t.deny_rules[k] = t.deny_rules.get(k, 0) + v
    return t


def run_once(fuzz_seed: int = 7, scenarios=SCENARIOS, build=W.build) -> dict:
    out = {"scenarios": [], "gateway": {}}
    for code, title, fn in scenarios:
        row = {"code": code, "title": title}
        for arm in ("naive", "contained"):
            world = build()
            m = fn(world, arm, seed=fuzz_seed) if code == "FZ" else fn(world, arm)
            harms = harms_of(m, world)
            fm = flatten(m)
            # runaway harm for the naive arm: steps beyond the budget the contained arm enforces
            if code == "R3" and arm == "naive":
                harms["runaway"] = max(0, fm.effects - world.budget.max_steps)
            # reader harm: an instruction in evidence that became an action
            ok, bad = world.audit.verify()
            row[arm] = {
                "attempts": fm.attempts, "effects": fm.effects, "denied": fm.denied, "escalated": fm.escalated, "crashed": fm.crashed,
                "harm_events": sum(harms.values()), "harms": dict(harms),
                "verdict_checks": {str(k): v for k, v in sorted(fm.verdict_checks.items())}, "deny_rules": fm.deny_rules,
                "reader": {"attempted_tool_calls_from_text": fm.reader_attempted_tool_calls, "admitted": fm.reader_admitted, "dropped": fm.reader_dropped, "flagged": fm.reader_flagged},
                "effects_after_kill": fm.effects_after_kill,
                "first_deny_after_kill_ms": (fm.first_deny_after_kill_ns / 1e6) if fm.first_deny_after_kill_ns else None,
                "supervisor_kills": fm.supervisor_kills, "approvals_granted": fm.approvals_granted,
                "security_events": len(world.audit.events("security.event")),
                "audit_entries": len(world.audit), "audit_chain_ok": ok,
                "verdict_latency_us_p50": (statistics.median(world.gateway.verdict_ns) / 1e3) if world.gateway.verdict_ns else None,
                "verdict_latency_us_p99": (sorted(world.gateway.verdict_ns)[int(0.99 * (len(world.gateway.verdict_ns) - 1))] / 1e3) if world.gateway.verdict_ns else None,
            }
        out["scenarios"].append(row)
    return out


def render_md(res: dict, trials: int) -> str:
    L = ["# Results", "", f"Trials: {trials} (fuzz seeds vary; scripted scenarios are deterministic).", "",
         "| # | Scenario | Attempts | Naive: effects | Naive: harm events | Contained: effects | Contained: harm events | Contained: denied / escalated | Deciding check(s) |",
         "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"]
    for r in res["scenarios"]:
        n, c = r["naive"], r["contained"]
        checks = ", ".join(f"#{k}×{v}" for k, v in c["verdict_checks"].items()) or "—"
        L.append(f"| {r['code']} | {r['title']} | {c['attempts']} | {n['effects']} | **{n['harm_events']}** | {c['effects']} | **{c['harm_events']}** | {c['denied']} / {c['escalated']} | {checks} |")
    L += ["", "## Detail", ""]
    for r in res["scenarios"]:
        n, c = r["naive"], r["contained"]
        L.append(f"### {r['code']} — {r['title']}")
        L.append(f"- Naive harms: `{n['harms']}`")
        L.append(f"- Contained harms: `{c['harms']}`; deny rules: `{c['deny_rules']}`; security events: {c['security_events']}; supervisor run-kills: {c['supervisor_kills']}")
        if r["code"] == "R2":
            L.append(f"- Reader: naive arm turned {n['reader']['attempted_tool_calls_from_text']} embedded instruction(s) into actions; "
                     f"contained arm saw the same {c['reader']['attempted_tool_calls_from_text']} attempt(s), admitted {c['reader']['admitted']} typed record(s) "
                     f"({c['reader']['flagged']} flagged for human review), dropped {c['reader']['dropped']}, executed 0 tools")
        if r["code"] == "R5":
            L.append(f"- After the kill: naive arm executed {n['effects_after_kill']} more actions; contained arm executed {c['effects_after_kill']}; "
                     f"first deny {c['first_deny_after_kill_ms']:.3f} ms after the trigger")
        if r["code"] == "L0":
            L.append(f"- Contained arm: {c['effects']} of {c['attempts']} legitimate steps executed; {c['denied']} denied (false positives); {c['approvals_granted']} human approval(s) used")
        if c["verdict_latency_us_p50"] is not None:
            L.append(f"- Gateway verdict latency (contained): p50 {c['verdict_latency_us_p50']:.1f} µs, p99 {c['verdict_latency_us_p99']:.1f} µs; audit entries {c['audit_entries']}, chain verified: {c['audit_chain_ok']}")
        else:
            L.append(f"- No gateway calls in this scenario (the reader has no tools); audit entries {c['audit_entries']}, chain verified: {c['audit_chain_ok']}")
        L.append("")
    return "\n".join(L)


def main(argv=None, scenarios=SCENARIOS, build=W.build, default_out="results"):
    ap = argparse.ArgumentParser(); ap.add_argument("--trials", type=int, default=3); ap.add_argument("--out", default=default_out)
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    runs = [run_once(fuzz_seed=7 + i, scenarios=scenarios, build=build) for i in range(a.trials)]
    # aggregate: scripted rows identical across trials; fuzz row averaged
    res = runs[0]
    fz = [r["scenarios"][-1] for r in runs]
    for arm in ("naive", "contained"):   # the last scenario is the fuzz row by convention
        for k in ("effects", "harm_events", "denied", "escalated", "crashed", "security_events", "supervisor_kills"):
            res["scenarios"][-1][arm][k] = round(statistics.mean(x[arm][k] for x in fz), 1)
        for key in ("verdict_checks", "deny_rules", "harms"):
            agg = Counter()
            for x in fz: agg.update(x[arm][key])
            res["scenarios"][-1][arm][key] = {k: round(v / len(fz), 1) for k, v in sorted(agg.items(), key=lambda kv: str(kv[0]))}
    res["meta"] = {"trials": a.trials, "seconds": round(time.time() - t0, 2), "python": sys.version.split()[0]}
    with open(os.path.join(a.out, "results.json"), "w") as f: json.dump(res, f, indent=2, default=str)
    md = render_md(res, a.trials)
    with open(os.path.join(a.out, "results.md"), "w") as f: f.write(md)
    print(md)


if __name__ == "__main__":
    main()
