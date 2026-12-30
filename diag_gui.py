"""Visual web UI for the diagnostic readout analyzer (runs locally, opens in the browser).

Usage:
  python diag_gui.py [--port N] [--no-browser]
"""
import argparse
import sys

from diag_tool import webapp


def main(argv=None):
    ap = argparse.ArgumentParser(description="Diagnostic readout analyzer - web UI (local only)")
    ap.add_argument("--port", type=int, default=0, help="TCP port on 127.0.0.1 (default: a free port)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    a = ap.parse_args(argv)
    webapp.serve(a.port, not a.no_browser)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
