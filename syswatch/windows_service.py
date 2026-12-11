"""Native Windows Service Control Manager (SCM) integration, stdlib + ctypes only.

``syswatch.exe service`` is started by the SCM (registered by the installer
under the built-in, unprivileged ``NT AUTHORITY\\LocalService`` account). It
implements the SCM protocol directly against advapi32:

    StartServiceCtrlDispatcherW -> ServiceMain -> RegisterServiceCtrlHandlerExW
    -> SetServiceStatus(START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED)

STOP and SHUTDOWN shut the loopback HTTP server down cleanly. Crashes are
handled by the SCM failure actions configured by the installer (restart).
No pywin32 dependency, no elevation at runtime.
"""
from __future__ import annotations

import ctypes
import sys
import threading
from ctypes import wintypes

SERVICE_NAME = "SYSWATCH"

SERVICE_WIN32_OWN_PROCESS = 0x00000010
SERVICE_STOPPED, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_RUNNING = 1, 2, 3, 4
SERVICE_ACCEPT_STOP, SERVICE_ACCEPT_SHUTDOWN = 0x1, 0x4
SERVICE_CONTROL_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN = 0x1, 0x4, 0x5
NO_ERROR, ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR = 0, 120, 1066
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [("dwServiceType", wintypes.DWORD), ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD), ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD), ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD)]


SERVICE_MAIN = ctypes.WINFUNCTYPE(None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))
HANDLER_EX = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID)


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [("lpServiceName", wintypes.LPWSTR), ("lpServiceProc", SERVICE_MAIN)]


class _Service:
    def __init__(self, run_server, shutdown_server):
        self.advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self.advapi.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
        self.advapi.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER_EX, wintypes.LPVOID]
        self.advapi.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
        self.run_server, self.shutdown_server = run_server, shutdown_server
        self.stopped = threading.Event()
        self.handle = None
        self.checkpoint = 0
        self.exit_code = 0
        # Keep callback objects alive for the life of the process.
        self._main = SERVICE_MAIN(self._service_main)
        self._handler = HANDLER_EX(self._control)

    def _status(self, state: int, wait_hint: int = 0, error: int = NO_ERROR, specific: int = 0) -> None:
        accepted = 0 if state in (SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED) else \
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        self.checkpoint = 0 if state in (SERVICE_RUNNING, SERVICE_STOPPED) else self.checkpoint + 1
        status = SERVICE_STATUS(SERVICE_WIN32_OWN_PROCESS, state, accepted, error, specific, self.checkpoint, wait_hint)
        self.advapi.SetServiceStatus(self.handle, ctypes.byref(status))

    def _control(self, control, _event_type, _event_data, _context):
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            self._status(SERVICE_STOP_PENDING, wait_hint=10000)
            threading.Thread(target=self.shutdown_server, daemon=True).start()
            return NO_ERROR
        if control == SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR
        return ERROR_CALL_NOT_IMPLEMENTED

    def _service_main(self, _argc, _argv):
        self.handle = self.advapi.RegisterServiceCtrlHandlerExW(SERVICE_NAME, self._handler, None)
        if not self.handle:
            return
        self._status(SERVICE_START_PENDING, wait_hint=30000)
        ready = threading.Event()
        failure: list[BaseException] = []

        def serve():
            try:
                self.run_server(ready)
            except BaseException as exc:  # reported to the SCM as a service-specific error
                failure.append(exc)
                ready.set()
            finally:
                self.stopped.set()

        threading.Thread(target=serve, name="syswatch-http", daemon=True).start()
        ready.wait(60)
        if failure:
            self.exit_code = 3
            self._status(SERVICE_STOPPED, error=ERROR_SERVICE_SPECIFIC_ERROR, specific=3)
            return
        self._status(SERVICE_RUNNING)
        self.stopped.wait()
        self._status(SERVICE_STOPPED)

    def dispatch(self) -> int:
        table = (SERVICE_TABLE_ENTRYW * 2)(SERVICE_TABLE_ENTRYW(SERVICE_NAME, self._main),
                                           SERVICE_TABLE_ENTRYW(None, SERVICE_MAIN()))
        if not self.advapi.StartServiceCtrlDispatcherW(table):
            err = ctypes.get_last_error()
            if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:
                print("SYSWATCH: 'service' mode must be started by the Windows Service Control Manager "
                      "(use: sc.exe start SYSWATCH).", file=sys.stderr)
            else:
                print(f"SYSWATCH: StartServiceCtrlDispatcherW failed with error {err}", file=sys.stderr)
            return 2
        return self.exit_code


def run_as_service(run_server, shutdown_server) -> int:
    """run_server(ready_event) must block while serving; shutdown_server() must make it return."""
    return _Service(run_server, shutdown_server).dispatch()
