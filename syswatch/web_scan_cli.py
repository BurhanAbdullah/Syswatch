#!/usr/bin/env python3
"""Entry point for the scheduled web access log scan on Linux servers.

Run by syswatch-webscan.timer: one scan pass per run. See
syswatch/agent/web_access_logs.py for what is flagged and how it is reported.
"""
import sys

from syswatch.agent import web_access_logs


if __name__ == "__main__":
    raise SystemExit(web_access_logs.run_cli(sys.argv[1:], service_state=True))
