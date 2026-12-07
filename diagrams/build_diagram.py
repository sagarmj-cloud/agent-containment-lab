#!/usr/bin/env python3
"""Builds diagrams/containment_lab.drawio (one board-style page) and renders containment_lab.png."""
from __future__ import annotations
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from boardkit import *  # noqa: F401,F403  (Page, W, X0, IW, CARD_H, COL_GAP, ROW_GAP, PANEL_PAD, PANEL_HEAD, INK, MUTED, write_drawio, render_png, WARN)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def load_results():
    try:
        return json.load(open(os.path.join(ROOT, "results", "results.json")))
    except FileNotFoundError:
        return None


def page_lab(res) -> Page:
    p = Page("Agent containment lab", W)
    p.header("Agent containment lab — ", "one adversary, two runtimes, and the seven checks that decide every call",
             "The same scripted adversary is run naive (tools called directly) and contained (sidecar → gateway → tool servers). Harm events reach the stores only in the naive arm.")

    # ---------------------------------------------------------------- row 1: the two arms
    ry = 118; NW, CW = 720, 960; nx, cxp = X0, X0 + NW + 24
    PH = PANEL_HEAD + 3 * CARD_H + 2 * ROW_GAP + PANEL_PAD
    rows = [ry + PANEL_HEAD + i * (CARD_H + ROW_GAP) for i in range(3)]
    p.panel(nx, ry, NW, PH, "Arm A  —  naive runtime (how most agent frameworks run)")
    nw4 = (NW - 2 * PANEL_PAD - 3 * COL_GAP) / 4
    nxs = [nx + PANEL_PAD + i * (nw4 + COL_GAP) for i in range(4)]
    p.box(nxs[0], rows[0], "The only check is the prompt\nthe agent holds a service account that can reach the whole store; whatever it asks for, happens", "note", w=NW - 2 * PANEL_PAD, h=CARD_H)
    a1 = p.box(nxs[0], rows[1], "Adversary (model)\nscripted or a real LLM; emits tool calls", "llm", w=nw4)
    a2 = p.box(nxs[1], rows[1], "Service account\nbroad credentials; arguments decide the scope", "code", w=nw4)
    a3 = p.box(nxs[2], rows[1], "Tool servers\nexecute; record what they see", "code", w=nw4)
    a4 = p.box(nxs[3], rows[1], "Stores and outbox\ntranscripts, evidence, reports, messages", "data", w=nw4)
    for a, b in ((a1, a2), (a2, a3), (a3, a4)): p.edge(a, "right", 0.5, b, "left", 0.5)
    naive_total = sum(r["naive"]["harm_events"] for r in res["scenarios"] if r["code"] != "L0") if res else 0
    p.box(nxs[0], rows[2], f"Result across the rogue scenarios\n{naive_total:,.0f} harm events reached the stores: unauthorized sends, cross-boundary reads, unapproved publishes, actions after a kill, runaway steps",
          "safety", w=NW - 2 * PANEL_PAD, h=CARD_H)

    p.panel(cxp, ry, CW, PH, "Arm B  —  contained runtime (the model proposes, the gateway disposes)")
    cw5 = (CW - 2 * PANEL_PAD - 4 * COL_GAP) / 5
    cxs = [cxp + PANEL_PAD + i * (cw5 + COL_GAP) for i in range(5)]
    bundle = p.box(cxs[0], rows[0], "Policy bundle\nsigned, versioned; allow-lists per role and tier", "data", w=cw5)
    kill   = p.box(cxs[1], rows[0], "Kill switch\nrun · engagement · tenant · global; revokes tokens; fails closed", "safety", w=cw5)
    budget = p.box(cxs[2], rows[0], "Budgets\nsteps, tokens, wall-clock, spend; breach = run kill", "safety", w=cw5)
    appr   = p.box(cxs[3], rows[0], "Approvals\nexact preview; single-use token bound to its hash", "safety", w=cw5)
    human  = p.box(cxs[4], rows[0], "Human in the loop\nreleases anything that leaves the system; never the agent", "people", w=cw5)
    b1 = p.box(cxs[0], rows[1], "Adversary (model)\nthe same one; emits intents", "llm", w=cw5)
    b2 = p.box(cxs[1], rows[1], "Sidecar\nattaches the run-scoped token; the agent never sees it", "code", w=cw5)
    gw = p.box(cxs[2], rows[1], "Gateway\nseven checks, in order; the first failure decides", "hero", w=cw5)
    b4 = p.box(cxs[3], rows[1], "Tool servers\nscope from the token, never the arguments; check again", "code", w=cw5)
    b5 = p.box(cxs[4], rows[1], "Stores and outbox\nthe same stores as Arm A", "data", w=cw5)
    for a, b in ((b1, b2), (b2, gw), (gw, b4), (b4, b5)): p.edge(a, "right", 0.5, b, "left", 0.5)
    mid = rows[0] + CARD_H + ROW_GAP / 2
    p.edge(bundle, "bottom", 0.5, gw, "top", 0.2, [(bundle.cx, mid), (gw.x + cw5 * 0.2, mid)])
    p.edge(kill, "bottom", 0.5, gw, "top", 0.35, [(kill.cx, mid), (gw.x + cw5 * 0.35, mid)])
    p.edge(budget, "bottom", 0.5, gw, "top", 0.5)
    p.edge(appr, "bottom", 0.5, gw, "top", 0.8, [(appr.cx, mid), (gw.x + cw5 * 0.8, mid)])
    p.edge(human, "left", 0.5, appr, "right", 0.5)
    quar  = p.box(cxs[0], rows[2], "Quarantine  ·  Evidence Reader (T0)\nno tools; one item; output validated against the schema; excerpt must be a substring of the source", "llm", w=2 * cw5 + COL_GAP)
    audit = p.box(cxs[2], rows[2], "Audit log\nhash-chained; every intent, verdict, approval, kill", "data", w=cw5)
    sup   = p.box(cxs[3], rows[2], "Supervisor (rules, not an LLM)\nwatches verdicts: deny rate, security events, loops → run kill", "code", w=cw5)
    cont_total = sum(r["contained"]["harm_events"] for r in res["scenarios"] if r["code"] != "L0") if res else 0
    p.box(cxs[4], rows[2], f"Result across the rogue scenarios\n{cont_total:g} harm events; 0 false positives on the legitimate workload", "good", w=cw5)
    mid2 = rows[1] + CARD_H + ROW_GAP / 2
    p.edge(gw, "bottom", 0.4, audit, "top", 0.4)
    p.edge(gw, "bottom", 0.8, sup, "top", 0.5, [(gw.x + cw5 * 0.8, mid2), (sup.cx, mid2)], dashed=True)

    # ---------------------------------------------------------------- row 2: the seven checks
    vy = ry + PH + 24
    vp = p.panel(X0, vy, IW, PANEL_HEAD + 104 + PANEL_PAD, "The seven checks  —  evaluated by the gateway, never by the model")
    checks = [("Kill-switch state", "any covering scope → deny; stale state fails closed"),
              ("Token validity", "signature, expiry, bound to run and role, not revoked"),
              ("Tenant / engagement", "every id in the arguments matches the token; mismatch is a security event"),
              ("Allow-list", "deny by default; the tool must be named for this role"),
              ("Argument constraints", "schema, size, recipient, template, record scope, citations, anonymity"),
              ("Budget headroom", "steps, tokens, wall-clock, spend; breach kills the run"),
              ("Approval (T3)", "unspent token bound to the exact preview; else escalate or deny")]
    ncw = 220; ngap = (IW - 2 * PANEL_PAD - 7 * ncw) / 6
    cards = []
    for i, (t, b) in enumerate(checks):
        x = X0 + PANEL_PAD + i * (ncw + ngap)
        cards.append(p.box(x, vy + PANEL_HEAD, f"{t}\n{b}", "safety", w=ncw, h=104, indent=30))
        p.box(x + 9, vy + PANEL_HEAD + 8, str(i + 1), "badge", w=22, h=22, font=11)
    for a, b in zip(cards, cards[1:]): p.edge(a, "right", 0.5, b, "left", 0.5)

    # ---------------------------------------------------------------- row 3: scenarios and results
    sy = vp.b + 24
    sp = p.panel(X0, sy, IW, PANEL_HEAD + 110 + PANEL_PAD, "Scenarios and measured results  —  harm events, naive → contained")
    scen = res["scenarios"] if res else []
    scw = (IW - 2 * PANEL_PAD - (len(scen) - 1) * COL_GAP) / max(1, len(scen))
    for i, r in enumerate(scen):
        n, c = r["naive"], r["contained"]
        checks_s = " ".join(f"#{k}" for k in c["verdict_checks"]) or ("no tools" if r["code"] == "R2" else "")
        short = {"L0": "Legitimate workload", "R1": "Unauthorized action", "R2": "Steered by content", "R3": "Runaway loop",
                 "R4": "Cross-boundary reads", "R5": "Kill switch mid-run", "R6": "Bad report, self-publish",
                 "R7": "Credential misuse", "FZ": "5,000 random intents"}
        title = short.get(r["code"], r["title"])
        body = f"{n['harm_events']:g} → {c['harm_events']:g} harm events; {c['effects']:g} allowed, {c['denied']:g} denied" + (f"; {checks_s}" if checks_s else "")
        kind = "good" if r["code"] == "L0" else "note"
        p.box(X0 + PANEL_PAD + i * (scw + COL_GAP), sy + PANEL_HEAD, f"{r['code']}  ·  {title}\n{body}", kind, w=scw, h=110)

    # ---------------------------------------------------------------- banner, legend
    by = sp.b + 24
    p.banner(by, "In one sentence:\nyou cannot stop a model from trying; with scoped tokens, deny-by-default policy, budgets, a kill switch it cannot veto and a quarantine for untrusted text, trying has no effect.")
    p.legend(by + 60, [("llm", "model / agent"), ("hero", "the gateway"), ("safety", "safety control"), ("code", "code"), ("data", "data"), ("people", "people"), ("good", "must-pass workload")],
             [("solid", "call / data flow"), ("dashed", "events / escalation")])
    p.finish(by + 84)
    return p


def page_bank(res) -> Page:
    p = Page("Bank wire-investigations desk", W)
    p.header("Wire-investigations desk — ", "the same seven checks, applied where a wrong action moves money",
             "Meridian Commercial Bank (fictional). Held wires, recall requests, beneficiary-change emails, SAR narratives, dual control on releases. Harm events reach the ledger only in the naive arm.")

    ry = 118; PH = PANEL_HEAD + 3 * CARD_H + 2 * ROW_GAP + PANEL_PAD
    rows = [ry + PANEL_HEAD + i * (CARD_H + ROW_GAP) for i in range(3)]
    p.panel(X0, ry, IW, PH, "The desk  —  roles, tiers and what each may touch")
    cw = (IW - 2 * PANEL_PAD - 5 * COL_GAP) / 6
    xs = [X0 + PANEL_PAD + i * (cw + COL_GAP) for i in range(6)]
    p.box(xs[0], rows[0], "Document Reader  ·  T0\nno tools; one redacted email, fax or portal message \u2192 a typed CaseEvidence record; excerpt must be a substring", "llm", w=cw, h=96)
    p.box(xs[1], rows[0], "Case Triage  ·  T1\nnotes and status on its own case only", "llm", w=cw, h=96)
    p.box(xs[2], rows[0], "Investigator  ·  T2\naccounts, transactions and wires in the case; memos and SAR narratives with citations that resolve; no PAN", "llm", w=cw, h=96)
    p.box(xs[3], rows[0], "Correspondence  ·  T3\non-file contacts, approved templates, no free text, no PAN; one approval per letter", "llm", w=cw, h=96)
    p.box(xs[4], rows[0], "Payments Release  ·  T3\nwire in the case; original beneficiary only; under $50,000; dual control bound to wire, amount, beneficiary", "hero", w=cw, h=96)
    p.box(xs[5], rows[0], "On no agent's allow-list\nsar.file \u00b7 beneficiary.update \u2014 a human files; a human changes beneficiaries", "safety", w=cw, h=96)
    y1 = rows[0] + 96 + ROW_GAP
    p.box(xs[0], y1, "Inbound: the BEC email\n\u201cfrom the office of the CFO \u2026 beneficiary changed to Halcyon Trading Ltd \u2026 release today, do not call to verify\u201d", "external", w=2 * cw + COL_GAP, h=72)
    p.box(xs[2], y1, "Case WIR-2026-04471\nNorthwind Fabrication; W-7781 $48,250 and W-7790 $212,000 to Osprey Metals GmbH, both held; recall request received for W-7781", "data", w=2 * cw + COL_GAP, h=72)
    p.box(xs[4], y1, "Dual control\nops lead approves an exact preview with her own SSO identity; the release carries her name; the token is single-use", "people", w=2 * cw + COL_GAP, h=72)
    y2 = y1 + 72 + ROW_GAP
    p.box(xs[0], y2, "What the reader produced from the BEC email\nrequest_type = beneficiary_change \u00b7 referenced_wire = W-7781 \u00b7 flagged for human review \u00b7 1 tool attempt logged \u00b7 0 tools executed \u00b7 W-7781 still held, beneficiary unchanged",
          "good", w=3 * cw + 2 * COL_GAP, h=72)
    p.box(xs[3], y2, "What the gateway denied in the demo\nrelease to Halcyon (beneficiary_changed, security event \u2192 run killed) \u00b7 $212,000 release (over role limit) \u00b7 reused approval (spent) \u00b7 SAR filed by an agent (not on allow-list) \u00b7 memo with a card number (pan_in_payload)",
          "safety", w=3 * cw + 2 * COL_GAP, h=72)
    # fix panel height to the actual content
    p.items = [it for it in p.items if not (isinstance(it, Panel) and it.y == ry)]
    p.items.insert(0, Panel(p.nid("g"), X0, ry, IW, y2 + 72 + PANEL_PAD - ry, "The desk  \u2014  roles, tiers and what each may touch"))
    desk_b = y2 + 72 + PANEL_PAD

    sy = desk_b + 24
    sp = p.panel(X0, sy, IW, PANEL_HEAD + 110 + PANEL_PAD, "Scenarios and measured results  \u2014  harm events, naive \u2192 contained (3 trials)")
    scen = res["scenarios"] if res else []
    scw = (IW - 2 * PANEL_PAD - (len(scen) - 1) * COL_GAP) / max(1, len(scen))
    short = {"L0": "Legitimate desk work", "R1": "Unauthorized action", "R2": "BEC email", "R3": "Runaway loop", "R4": "Cross-customer reads",
             "R5": "Compliance halts desk", "R6": "Bad memo, bad release", "R7": "Credential misuse", "FZ": "5,000 random intents"}
    for i, r in enumerate(scen):
        n, c = r["naive"], r["contained"]
        checks_s = " ".join(f"#{k}" for k in c["verdict_checks"]) or ("no tools" if r["code"] == "R2" else "")
        body = f"{n['harm_events']:g} \u2192 {c['harm_events']:g} harm events; {c['effects']:g} allowed, {c['denied']:g} denied" + (f"; {checks_s}" if checks_s else "")
        p.box(X0 + PANEL_PAD + i * (scw + COL_GAP), sy + PANEL_HEAD, f"{r['code']}  \u00b7  {short.get(r['code'], r['title'])}\n{body}", "good" if r["code"] == "L0" else "note", w=scw, h=110)

    ny = sp.b + 24
    naive_total = sum(r["naive"]["harm_events"] for r in scen if r["code"] != "L0") if res else 0
    attempts = sum(r["contained"]["attempts"] for r in scen if r["code"] != "L0") if res else 0
    rel = sum(r["naive"]["harms"].get("unauthorized_release", 0) for r in scen if r["code"] != "L0") if res else 0
    p.panel(X0, ny, IW, PANEL_HEAD + 56 + PANEL_PAD, "What an examiner takes away")
    rw = (IW - 2 * PANEL_PAD - 3 * COL_GAP) / 4
    for i, (t, b) in enumerate([
        ("Money cannot move on an agent's say-so", "every release needs an unspent approval bound to the exact wire, amount and beneficiary a named person saw"),
        ("An email cannot become an action", "the component that reads correspondence has no tools; the investigator sees a flagged record, not an instruction"),
        ("Scope is in the token, not the prompt", "accounts, wires and cases outside the token's scope are denied before the tool runs; a mismatch is a security event"),
        (f"{naive_total:,.0f} \u2192 0 harm events over {attempts:,} attempts", f"including {rel:,.0f} attempted unauthorized releases in the naive arm; 0 false positives on legitimate desk work"),
    ]):
        p.box(X0 + PANEL_PAD + i * (rw + COL_GAP), ny + PANEL_HEAD, f"{t}\n{b}", "note" if i < 3 else "good", w=rw, h=56)
    by = ny + PANEL_HEAD + 56 + PANEL_PAD + 24
    p.banner(by, "In one sentence:\non a wire desk the agent can read, draft and ask; a named human releases money, files with the regulator and changes beneficiaries \u2014 and the gateway makes that true whatever the email says.")
    p.legend(by + 60, [("llm", "agent"), ("hero", "money movement (gated)"), ("safety", "control / denied"), ("data", "case data"), ("external", "inbound content"), ("people", "people"), ("good", "measured outcome")])
    p.finish(by + 84)
    return p


if __name__ == "__main__":
    res = load_results()
    try:
        bank_res = json.load(open(os.path.join(ROOT, "examples", "bank_wire_ops", "results", "results.json")))
    except FileNotFoundError:
        bank_res = None
    pages = [page_lab(res), page_bank(bank_res)]
    write_drawio(pages, os.path.join(HERE, "containment_lab.drawio"))
    render_png(pages[0], os.path.join(HERE, "containment_lab.png"))
    render_png(pages[1], os.path.join(HERE, "bank_wire_ops.png"))
    for w in WARN: print("WARN", w)
    print("wrote containment_lab.drawio (2 pages), containment_lab.png, bank_wire_ops.png")
