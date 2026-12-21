#!/usr/bin/env python3
"""Entry point for the scheduled web checks on Linux servers.

  web_scan_cli.py            scan web access logs (default)
  web_scan_cli.py files      check website folders against the saved baseline
  web_scan_cli.py files init record a new baseline of the website folders

Run by the syswatch-webscan timer. See syswatch/agent/web_access_logs.py and
syswatch/agent/web_files.py for what is flagged and how it is reported.
"""
import os
import sys

from syswatch import platform_runtime
from syswatch.agent import web_access_logs, web_files


def main(argv):
    if argv and argv[0] == 'files':
        state = platform_runtime.prepare_environment(service=True)
        import causal_engine  # type: ignore
        return web_files.run_cli(argv[1:], state_dir=str(state),
                                 notifier=web_access_logs.notify_server,
                                 engine=causal_engine.engine)
    return web_access_logs.run_cli(argv, service_state=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
