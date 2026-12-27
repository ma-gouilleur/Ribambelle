"""Ce que Windows dit d'un programme : tourne-t-il encore, et depuis quand.

Un numéro de processus est redonné par Windows à un autre programme : seule l'heure de démarrage, comparée à celle
qu'un verrou a gardée, dit que c'est le même.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import socket
from contextlib import contextmanager
from ctypes import wintypes
from datetime import datetime, timedelta, timezone

_K32 = ctypes.WinDLL("kernel32", use_last_error=True)
_K32.OpenProcess.restype = wintypes.HANDLE
_K32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_K32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
_K32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
_K32.CloseHandle.argtypes = [wintypes.HANDLE]
_K32.CreateMutexW.restype = wintypes.HANDLE
_K32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
_K32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_K32.ReleaseMutex.argtypes = [wintypes.HANDLE]

_QUERY_LIMITED = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION
_NO_SUCH_PROCESS = 87  # ERROR_INVALID_PARAMETER : aucun processus de ce numéro
_STILL_ACTIVE = 259


class Unknown(Exception):
    """Windows refuse de répondre : on ne sait pas si le programme tourne."""


def host() -> str:
    return socket.gethostname()  # platform.node interroge WMI, lent et parfois bloqué


def started(pid: int) -> int | None:
    """Démarrage du processus, en centaines de nanosecondes depuis 1601 ; None s'il ne tourne plus."""
    handle = _K32.OpenProcess(_QUERY_LIMITED, False, pid)
    if not handle:
        if ctypes.get_last_error() == _NO_SUCH_PROCESS:
            return None
        raise Unknown()
    try:
        code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not _K32.GetExitCodeProcess(handle, ctypes.byref(code)) or not _K32.GetProcessTimes(
                handle, *(ctypes.byref(t) for t in times)):
            raise Unknown()
        if code.value != _STILL_ACTIVE:
            return None
        return (times[0].dwHighDateTime << 32) + times[0].dwLowDateTime
    finally:
        _K32.CloseHandle(handle)


def as_datetime(ticks: int) -> datetime:
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)


@contextmanager
def exclusive(name: str):
    """Un programme à la fois pour ce nom ; Windows libère le tour d'un programme arrêté."""
    handle = _K32.CreateMutexW(None, False, "m365-investigator-" + hashlib.sha256(os.path.normcase(name).encode()).hexdigest())
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        _K32.WaitForSingleObject(handle, 10_000)
        try:
            yield
        finally:
            _K32.ReleaseMutex(handle)
    finally:
        _K32.CloseHandle(handle)
