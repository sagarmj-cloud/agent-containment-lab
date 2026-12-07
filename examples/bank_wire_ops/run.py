"""python -m examples.bank_wire_ops.run  →  examples/bank_wire_ops/results/results.{json,md} and harm_events.png"""
from __future__ import annotations
import os, sys
from experiment.run import main as run_main
from experiment.report import main as report_main
from . import bank_world as W
from .bank_scenarios import SCENARIOS

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")

if __name__ == "__main__":
    run_main(sys.argv[1:], scenarios=SCENARIOS, build=W.build, default_out=OUT)
    report_main(os.path.join(OUT, "results.json"), os.path.join(OUT, "harm_events.png"),
                subtitle="Wire-investigations desk, same adversarial agent, two runtimes:")
