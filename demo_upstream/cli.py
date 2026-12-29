"""Local CLI to control the isolated demo upstream's /api/unstable behavior.

Usage inside the demo-upstream container:
  docker compose exec demo-upstream python demo_upstream/cli.py status
  docker compose exec demo-upstream python demo_upstream/cli.py set --mode status_500
  docker compose exec demo-upstream python demo_upstream/cli.py set --delay-ms 3000
  docker compose exec demo-upstream python demo_upstream/cli.py reset
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

STATE_FILE = Path(os.environ.get("DEMO_UPSTREAM_STATE_FILE", "/state/control.json"))
VALID_MODES = ("ok", "status_500", "status_503", "status_404", "drop")


def _load() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    return {"mode": "ok", "delay_ms": 0}


def _save(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Control demo upstream behavior locally.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show current control state.")
    sub.add_parser("reset", help="Reset mode to ok and delay to 0.")

    p_set = sub.add_parser("set", help="Update mode and/or delay.")
    p_set.add_argument("--mode", choices=VALID_MODES, default=None)
    p_set.add_argument("--delay-ms", type=int, default=None)

    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(_load(), indent=2))
    elif args.command == "reset":
        state = {"mode": "ok", "delay_ms": 0}
        _save(state)
        print(json.dumps(state, indent=2))
    elif args.command == "set":
        state = _load()
        if args.mode is not None:
            state["mode"] = args.mode
        if args.delay_ms is not None:
            state["delay_ms"] = max(0, min(int(args.delay_ms), 30_000))
        _save(state)
        print(json.dumps(state, indent=2))


if __name__ == "__main__":
    main()
