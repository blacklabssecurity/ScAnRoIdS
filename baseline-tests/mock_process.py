"""Run mock commands in a process tree that can be stopped on timeout."""

import os
import signal
import subprocess
import sys
from contextlib import contextmanager


@contextmanager
def windows_job():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    def api(name, result, *args):
        function = getattr(kernel, name)
        function.restype = result
        function.argtypes = args
        return function

    handle, boolean, dword = wintypes.HANDLE, wintypes.BOOL, wintypes.DWORD
    create = api("CreateJobObjectW", handle, ctypes.c_void_p, wintypes.LPCWSTR)
    open_process = api("OpenProcess", handle, dword, boolean, dword)
    assign = api("AssignProcessToJobObject", boolean, handle, handle)
    terminate = api("TerminateJobObject", boolean, handle, wintypes.UINT)
    close = api("CloseHandle", boolean, handle)
    job = create(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())

    def attach(pid):
        # Assigning a process requires PROCESS_SET_QUOTA and PROCESS_TERMINATE.
        process = open_process(0x0100 | 0x0001, False, pid)
        if not process:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not assign(job, process):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            close(process)

    def stop():
        if not terminate(job, 1):
            raise ctypes.WinError(ctypes.get_last_error())

    try:
        yield attach, stop
    finally:
        close(job)


def run_bash(bash, script, args, *, cwd, env, timeout):
    command = [bash, "--noprofile", "--norc", "-c", script, "mock-gh", *args]
    if sys.platform == "win32":
        # Hold Bash before it can start descendants until the Job Object owns it.
        command[4] = 'IFS= read -r start && [[ $start == start ]] || exit 125\n' + script
        with windows_job() as (attach, stop):
            process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                attach(process.pid)
                process.stdin.reconfigure(newline="\n")
            except BaseException:
                process.kill()
                process.communicate(timeout=10)
                raise
            return collect(process, stop, "start\n", timeout)

    process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               start_new_session=True)

    def stop():
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    return collect(process, stop, None, timeout)


def collect(process, stop, input_text, timeout):
    try:
        stdout, stderr = process.communicate(input_text, timeout=timeout)
        return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)
    except BaseException:
        # The leader may have exited while a grandchild still holds its pipes open.
        stop()
        process.communicate(timeout=10)
        raise
    finally:
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
