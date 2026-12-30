"""Exercise a single large source file separately from many small sources."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def measure(count, limit):
    with tempfile.TemporaryDirectory() as tmp:
        source = "from flask import Flask, request\nsite = Flask(__name__)\n"
        source += "".join(
            f"\n@site.get('/entry/{i}')\ndef view{i}():\n"
            f"    text{i} = request.args.get('filter', '')\n    return 'set' if text{i} else 'none'\n"
            for i in range(count)
        )
        (Path(tmp) / "pages.py").write_bytes(source.encode())
        start = time.perf_counter()
        try:
            run = subprocess.run(
                [sys.executable, "-m", "gvskb", "scan", tmp, "--format", "json", "--stdout"],
                capture_output=True,
                timeout=limit,
                env=dict(
                    os.environ,
                    GVSKB_MODE="offline",
                    GVSKB_AUDIT_DIR="off",
                    GVSKB_UPDATE_CHECK="off",
                    GVSKB_AUTO_UPDATE="off",
                    GVSKB_FIELD_LABELS="off",
                    PYTHONUTF8="1",
                ),
            )
        except subprocess.TimeoutExpired:
            print(count, "timeout", limit)
            return False
        seconds = time.perf_counter() - start
        if run.returncode:
            print(count, "scan exit", run.returncode)
            return False
        report = json.loads(run.stdout)
        gate = report["gate"]
        print(count, round(seconds, 3), gate["verdict"], len(report["scanned_files"]))
        return (
            seconds <= limit
            and gate["verdict"] == "approved"
            and gate["complete"]
            and not gate["deployment_hold"]
            and len(report["scanned_files"]) == 1
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--counts", type=int, nargs="+", default=[300, 600, 1200, 1500])
    args = parser.parse_args()
    if not all(measure(n, 20) for n in args.counts):
        raise SystemExit(1)
