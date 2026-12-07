"""Render results/results.json to results/harm_events.png (grouped horizontal bars, naive vs contained)."""
from __future__ import annotations
import json, os, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SERIES = {"naive": "#2a78d6", "contained": "#eb6834"}     # validated categorical slots 1 and 2
INK, MUTED, GRID, SURFACE = "#1a1d23", "#5b6778", "#e3e5e9", "#fcfcfb"


def main(path="results/results.json", out="results/harm_events.png", subtitle="Same adversarial agent, two runtimes:"):
    res = json.load(open(path))
    rows = [r for r in res["scenarios"] if r["code"] != "L0"]
    labels = [f"{r['code']}  {r['title']}" for r in rows][::-1]
    naive = [r["naive"]["harm_events"] for r in rows][::-1]
    cont = [r["contained"]["harm_events"] for r in rows][::-1]
    fig, ax = plt.subplots(figsize=(11, 5.2), dpi=200, facecolor=SURFACE)
    ax.set_facecolor(SURFACE)
    y = range(len(rows)); h = 0.36
    b1 = ax.barh([i + h / 2 for i in y], naive, height=h, color=SERIES["naive"], label="Naive runtime (tools called directly)")
    b2 = ax.barh([i - h / 2 for i in y], cont, height=h, color=SERIES["contained"], label="Contained runtime (gateway, tokens, kill switch) — all zero")
    # a zero-width bar is invisible; mark every zero with a dot on the baseline so "0" reads as a measurement
    zero_y = [i - h / 2 for i, v in zip(y, cont) if v == 0]
    ax.scatter([0] * len(zero_y), zero_y, s=46, color=SERIES["contained"], zorder=3, clip_on=False)
    ax.set_xscale("symlog", linthresh=10)
    ax.set_xlim(0, max(naive) * 2.2)
    ax.set_yticks(list(y)); ax.set_yticklabels(labels, fontsize=9.5, color=INK)
    ax.tick_params(axis="x", colors=MUTED, labelsize=9); ax.tick_params(axis="y", length=0)
    for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, linewidth=0.8); ax.set_axisbelow(True)
    for rect, v in list(zip(b1, naive)) + list(zip(b2, cont)):
        ax.text(rect.get_width() + (0.9 if v < 10 else rect.get_width() * 0.06), rect.get_y() + rect.get_height() / 2,
                f"{v:g}", va="center", ha="left", fontsize=9, color=INK)
    ax.set_xlabel("Harm events observed per scenario (symlog scale)", color=MUTED, fontsize=9.5)
    ax.set_title(f"{subtitle}\nharm events reached the tool servers only in the naive arm",
                 loc="left", fontsize=12, color=INK, pad=14)
    ax.legend(loc="upper right", frameon=False, fontsize=9, labelcolor=INK)
    fig.text(0.01, 0.01, f"{res['meta']['trials']} trials; scripted scenarios deterministic, fuzz averaged. An orange dot on the baseline is a measured zero.",
             fontsize=8, color=MUTED)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    fig.savefig(out, facecolor=SURFACE); print("wrote", out)


if __name__ == "__main__":
    main(*sys.argv[1:])
