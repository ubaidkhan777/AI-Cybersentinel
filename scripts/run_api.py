r"""Start the live detection backend (capture + models + API).

Run from an ADMINISTRATOR prompt with the venv active:
    python scripts\run_api.py --iface "Wi-Fi"
    python scripts\run_api.py --no-capture        (API only, e.g. to browse stored incidents)
    python scripts\run_api.py --no-capture --db data\demo.db     (browse the demo data)
Then open http://127.0.0.1:8000/docs
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-capture", action="store_true")
    ap.add_argument("--db", default=None, help="SQLite file (default: cybersentinel.db in the project)")
    args = ap.parse_args()
    if args.iface:
        os.environ["CYBERSENTINEL_IFACE"] = args.iface
    if args.db:
        os.environ["CYBERSENTINEL_DB"] = str(Path(args.db).resolve())
    if args.no_capture:
        os.environ["CYBERSENTINEL_CAPTURE"] = "0"

    import uvicorn
    uvicorn.run("cybersentinel.api.main:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
