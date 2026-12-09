"""Demo workload generator for live presentations and manual testing.

Usage (while the dashboard or `python cli.py start` is running):
    python tests/simulate_activity.py
    python tests/simulate_activity.py --path ./monitored_files --delay 0.4
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config as config_mod


def run_demo(target_dir: Path, delay: float = 0.4) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    print(f"[Demo] Generating real filesystem activity inside: {target_dir}")

    # 1. Normal create, modify, rename
    doc = target_dir / "lecture_notes.txt"
    print("1) Creating lecture_notes.txt...")
    doc.write_text("Operating Systems File Access Demo\n", encoding="utf-8")
    time.sleep(delay)

    print("2) Modifying lecture_notes.txt...")
    with doc.open("a", encoding="utf-8") as fh:
        fh.write("Appended line for modify event.\n")
    time.sleep(delay)

    renamed = target_dir / "lecture_notes_v2.txt"
    print("3) Renaming lecture_notes.txt -> lecture_notes_v2.txt...")
    doc.rename(renamed)
    time.sleep(delay)

    # 2. Suspicious script creation
    script = target_dir / "helper_script.ps1"
    print("4) Creating suspicious extension file (helper_script.ps1)...")
    script.write_text("# harmless demo file\nWrite-Host 'demo'\n", encoding="utf-8")
    time.sleep(delay)

    # 3. Ransomware-like rename
    victim = target_dir / "financial_report.csv"
    victim.write_text("quarter,revenue\nQ1,1000\n", encoding="utf-8")
    time.sleep(delay)
    locked = target_dir / "financial_report.csv.locked"
    print("5) Simulating ransomware rename (financial_report.csv -> .locked)...")
    victim.rename(locked)
    time.sleep(delay)

    # 4. Mass deletion burst
    print("6) Creating and rapidly deleting 6 files to trigger mass_deletion alert...")
    temp_files = [target_dir / f"batch_{i}.txt" for i in range(6)]
    for tf in temp_files:
        tf.write_text("temporary demo artifact\n", encoding="utf-8")
    time.sleep(delay)
    for tf in temp_files:
        tf.unlink()
        time.sleep(0.05)

    # Cleanup remaining demo files
    time.sleep(delay)
    for leftover in (renamed, script, locked):
        if leftover.exists():
            leftover.unlink()

    print("[Demo] Done! Check the Dashboard, Alerts, and History tabs.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate filesystem activity for demo")
    parser.add_argument(
        "--path",
        default=str(config_mod.DEFAULT_WATCH_DIR),
        help="Target directory to exercise (default: ./monitored_files)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.45,
        help="Seconds between demo steps (default: 0.45)",
    )
    args = parser.parse_args()
    resolved = config_mod.validate_watch_path(args.path, must_exist=False)
    run_demo(resolved, delay=args.delay)


if __name__ == "__main__":
    main()
