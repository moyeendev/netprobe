"""Re-run the congestion detector offline on stored evaluation runs.

Reports (a) onset, recovery and decision latency of the congestion runs for other
thresholds, window sizes and persistence values, and (b) false onsets in the delay
runs, which contain no load. No privileges or network access are needed.

    python examples/evaluation/detector_sensitivity.py --runs evaluation-results/runs
"""

from __future__ import annotations

import argparse
from itertools import product
from pathlib import Path

from netprobe.analysis.correlate import correlate
from netprobe.core.storage import load_manifest, load_records


def load(run_dir: Path):
    recs = [r for r in load_records(run_dir) if r.probe != "congestion"]
    return recs, load_manifest(run_dir)


def detect(run, **cfg):
    recs, manifest = run
    return correlate(recs, manifest=manifest, congestion=cfg)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", default="evaluation-results/runs")
    root = Path(ap.parse_args().runs)
    load_runs = [load(d) for d in sorted(root.glob("congestion_*"))]
    idle = {d.name: load(d) for d in sorted(root.glob("delay_*"))}
    if not load_runs or not idle:
        raise SystemExit(f"no congestion_* or delay_* runs in {root}")

    print("thresholds (half, default, double; every combination)")
    seen = set()
    for ratio, min_ms, loss, drop in product((0.25, 0.5, 1.0), (1.0, 2.0, 4.0),
                                             (0.005, 0.01, 0.02), (0.1, 0.2, 0.4)):
        for run in load_runs:
            c = detect(run, rtt_rise_ratio=ratio, rtt_rise_min_ms=min_ms,
                       loss_threshold=loss, thr_drop_ratio=drop)
            seen.add((c.onset_s, c.recovery_s))
    print("  (onset, recovery) [s]:", sorted(seen, key=str))

    print("window and persistence")
    for window, persist in product((0.5, 1.0, 2.0), (1, 2, 3)):
        cs = [detect(run, window_s=window, persist=persist) for run in load_runs]
        lat = [c.detection_latency_s for c in cs if c.detection_latency_s is not None]
        span = f"{min(lat):.2f}-{max(lat):.2f}" if lat else "none"
        print(f"  {window} s x {persist}: onset {sorted({c.onset_s for c in cs}, key=str)},"
              f" latency {span} s, detected {len(lat)}/{len(cs)}")

    print("false onsets in runs without load")
    for name, cfg in (("default", {}), ("persist 3", {"persist": 3}),
                      ("loss threshold 5 %", {"loss_threshold": 0.05})):
        hits = [n for n, run in idle.items() if detect(run, **cfg).onset_s is not None]
        lossy = [n for n in idle if "_loss_" in n]
        found = [detect(run, **cfg).onset_s for run in load_runs]
        print(f"  {name}: {sum(n in lossy for n in hits)}/{len(lossy)} with random loss, "
              f"{sum(n not in lossy for n in hits)}/{len(idle) - len(lossy)} without; "
              f"congestion runs: onset {found}")


if __name__ == "__main__":
    main()
