#!/usr/bin/env python3
#
# Remote debugging tests. Each test starts a real debug server on this machine and debugs through it
# over the loopback interface.
#
# The servers are the ones shipped with the debugger. If they are not in Binary Ninja's bundled
# plugin directory, set LLDB_SERVER_DIR (Linux, macOS) or DBGSRV_PATH (Windows).
#
# The Windows Remote adapter has its own tests in x2winrpc_test.py.

import os
import platform
import signal
import socket
import subprocess
import tempfile
import time
import unittest

import binaryninja
from binaryninja import load
from binaryninja.enums import SettingsScope
try:
    from debugger import DebuggerController, DebugStopReason
except ImportError:
    from binaryninja.debugger import DebuggerController, DebugStopReason

from debugger_test import name_to_fpath

HOST = '127.0.0.1'
TIMEOUT_MS = 20000
FAILED_TO_STOP = [DebugStopReason.ProcessExited, DebugStopReason.InternalError, DebugStopReason.TimedOut]


def parent_pid(pid):
    if platform.system() == 'Windows':
        command = ['powershell', '-NoProfile', '-Command',
                   f'(Get-CimInstance Win32_Process -Filter "ProcessId={pid}").ParentProcessId']
    else:
        command = ['ps', '-o', 'ppid=', '-p', str(pid)]
    output = subprocess.run(command, capture_output=True, text=True, timeout=30).stdout.strip()
    return int(output) if output else 0


def tracer_pid(pid):
    """Return the process that is debugging pid. Linux and macOS only."""
    if platform.system() == 'Darwin':
        # macOS makes the debugger the parent of a process it attaches to
        return parent_pid(pid)
    with open(f'/proc/{pid}/status') as f:
        return next(int(line.split()[1]) for line in f if line.startswith('TracerPid:'))


def is_ptrace_restricted():
    path = '/proc/sys/kernel/yama/ptrace_scope'
    if not os.path.exists(path):
        return False
    with open(path) as f:
        scope = int(f.read())
    # 3 forbids attaching altogether, the other restrictions do not apply to root
    return scope == 3 or (scope != 0 and os.geteuid() != 0)


def child_dbgsrv_pids():
    query = f"Name='dbgsrv.exe' AND ParentProcessId={os.getpid()}"
    command = f'(Get-CimInstance Win32_Process -Filter "{query}").ProcessId'
    output = subprocess.run(['powershell', '-NoProfile', '-Command', command], capture_output=True, text=True,
                            check=True, timeout=30).stdout
    return {int(pid) for pid in output.split()}


class RemoteDebuggingTest(unittest.TestCase):
    adapter_type = None

    def setUp(self):
        self.arch = 'arm64' if platform.machine().lower() in ['arm64', 'aarch64'] else 'x86_64'
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.temp_dir = temp_dir.name

    def find_server(self, path):
        if not os.path.isfile(path):
            self.fail(f'debug server not found: {path}')
        return path

    def start_server(self, args):
        log = open(os.path.join(self.temp_dir, 'server.log'), 'w+')
        self.addCleanup(log.close)
        # Cleanup must also kill any server or debuggee that the server spawned
        server = subprocess.Popen(args, cwd=self.temp_dir, stdout=log, stderr=subprocess.STDOUT,
                                  start_new_session=True)

        def stop():
            if platform.system() == 'Windows':
                subprocess.run(['taskkill', '/PID', str(server.pid), '/T', '/F'], capture_output=True, timeout=30)
            else:
                try:
                    os.killpg(server.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            server.wait(timeout=10)

        self.addCleanup(stop)
        return server

    def create_debugger(self, binary='exitcode'):
        bv = load(name_to_fpath(binary, self.arch))
        self.addCleanup(bv.file.close)
        dbg = DebuggerController(bv)
        dbg.adapter_type = self.adapter_type

        self.add_session_cleanup(dbg)
        return dbg

    def add_session_cleanup(self, dbg):
        """Cleanups run in reverse order, so call this again after starting a server that must outlive the session"""
        def end_session():
            try:
                if dbg.connected:
                    dbg.quit_and_wait(TIMEOUT_MS)
                    self.assertFalse(dbg.connected, 'failed to quit the target')
            finally:
                dbg.disconnect_from_debug_server()

        self.addCleanup(end_session)

    def configure_debug_server(self, dbg, port):
        settings = dbg.adapter_settings
        scope = SettingsScope.SettingsResourceScope
        self.assertTrue(settings.set_string('debugServer.ipAddress', HOST, dbg.data, scope))
        self.assertTrue(settings.set_integer('debugServer.port', port, dbg.data, scope))
        return settings

    def assert_descends_from(self, pid, server):
        # A local session would behave the same, so this is what shows that the server is in use
        while pid > 1 and pid != server.pid:
            pid = parent_pid(pid)
        self.assertEqual(pid, server.pid, 'the debug server is not in use')

    def check_memory_read_write(self, dbg, entry_bytes):
        """Check memory access while stopped at the entry point, whose bytes in the file are entry_bytes"""
        self.assertEqual(dbg.read_memory(dbg.ip, len(entry_bytes)), entry_bytes)

        # Skip the bytes at the entry point, see https://github.com/Vector35/debugger/issues/124
        address = dbg.ip + 10
        original = dbg.read_memory(address, 256)
        self.assertEqual(len(original), 256)
        for data in [b'\xAA' * 256, original]:
            self.assertTrue(dbg.write_memory(address, data))
            self.assertEqual(dbg.read_memory(address, 256), data)


class LldbTest(RemoteDebuggingTest):
    adapter_type = 'LLDB'

    def server_path(self, name):
        directory = os.environ.get('LLDB_SERVER_DIR') or os.path.join(binaryninja.bundled_plugin_path(), 'lldb', 'bin')
        return self.find_server(os.path.join(directory, name))

    def wait_for_port(self, server, read):
        # The server picks a free port and reports it once it is listening. Connecting to check
        # readiness is not an option, since a stub accepts only one connection.
        data = b''
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and server.poll() is None:
            data += read()
            port = data.strip(b'\0\n ')
            if port:
                return int(port)
            time.sleep(0.05)
        with open(os.path.join(self.temp_dir, 'server.log'), errors='replace') as log:
            self.fail(f'debug server did not report a port: {log.read()}')


@unittest.skipIf(platform.system() == 'Windows', 'LLDB remote debugging is tested on Linux and macOS')
class LldbRemoteProcessTest(LldbTest):
    """Connecting to a process that a gdb-remote stub has already launched"""

    def start_stub(self, command_line):
        """Start a gdb-remote stub that launches command_line, and return its port"""
        pipe_path = os.path.join(self.temp_dir, 'port')
        os.mkfifo(pipe_path)
        pipe = os.open(pipe_path, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, pipe)

        # lldb-server cannot act as a stub on macOS
        if platform.system() == 'Darwin':
            command = [self.server_path('debugserver')]
        else:
            command = [self.server_path('lldb-server'), 'gdbserver']
        server = self.start_server(command + ['--named-pipe', pipe_path, f'{HOST}:0', '--'] + command_line)

        def read():
            try:
                return os.read(pipe, 16)
            except BlockingIOError:
                return b''

        return self.wait_for_port(server, read)

    def connect_and_run_to_entry(self, arguments):
        port = self.start_stub([name_to_fpath('exitcode', self.arch)] + arguments)
        dbg = self.create_debugger()
        entry_bytes = dbg.data.read(dbg.data.entry_point, 8)
        dbg.remote_host = HOST
        dbg.remote_port = port

        self.assertNotIn(dbg.connect_and_wait(TIMEOUT_MS), FAILED_TO_STOP)
        # The stub stops before the program runs, so continuing reaches the entry point breakpoint
        self.assertEqual(dbg.go_and_wait(TIMEOUT_MS), DebugStopReason.Breakpoint)
        self.assertEqual(dbg.ip, dbg.data.entry_point)
        return dbg, entry_bytes

    def test_connect_step_and_run_to_exit(self):
        dbg, _ = self.connect_and_run_to_entry(['7'])
        self.assertEqual(dbg.step_into_and_wait(timeout=TIMEOUT_MS), DebugStopReason.SingleStep)
        # The exit code shows that the process is the one the stub launched with its own arguments
        self.assertEqual(dbg.go_and_wait(TIMEOUT_MS), DebugStopReason.ProcessExited)
        self.assertEqual(dbg.exit_code, 7)

    def test_memory_read_write(self):
        dbg, entry_bytes = self.connect_and_run_to_entry([])
        self.check_memory_read_write(dbg, entry_bytes)


class DebugServerTests:
    """
    Tests shared by the adapters that connect to a debug server. A subclass provides
    connect_to_server(dbg), which starts a server, connects dbg to it and returns its process, and
    assert_attached_through(pid, server).
    """

    def launch_to_entry(self, dbg, command_line=''):
        dbg.cmd_line = command_line
        self.assertNotIn(dbg.launch_and_wait(TIMEOUT_MS), FAILED_TO_STOP)
        self.assertEqual(dbg.ip, dbg.data.entry_point)

    def test_launch_twice_on_one_connection(self):
        dbg = self.create_debugger()
        server = self.connect_to_server(dbg)
        for exit_code in [7, 3]:
            self.launch_to_entry(dbg, str(exit_code))
            self.assert_descends_from(dbg.active_pid, server)
            self.assertEqual(dbg.go_and_wait(TIMEOUT_MS), DebugStopReason.ProcessExited)
            self.assertEqual(dbg.exit_code, exit_code)

    def test_reconnect_to_another_server(self):
        dbg = self.create_debugger()
        first = self.connect_to_server(dbg)
        self.launch_to_entry(dbg, '7')
        self.assertEqual(dbg.go_and_wait(TIMEOUT_MS), DebugStopReason.ProcessExited)

        dbg.disconnect_from_debug_server()
        # With the first server gone, only a new connection can launch anything remotely
        first.kill()
        first.wait(timeout=10)
        second = self.connect_to_server(dbg)
        self.launch_to_entry(dbg, '3')
        self.assert_descends_from(dbg.active_pid, second)
        self.assertEqual(dbg.go_and_wait(TIMEOUT_MS), DebugStopReason.ProcessExited)
        self.assertEqual(dbg.exit_code, 3)

    def test_memory_read_write(self):
        dbg = self.create_debugger()
        entry_bytes = dbg.data.read(dbg.data.entry_point, 8)
        server = self.connect_to_server(dbg)
        self.launch_to_entry(dbg)
        self.assert_descends_from(dbg.active_pid, server)
        self.check_memory_read_write(dbg, entry_bytes)

    def test_attach_and_detach(self):
        options = {'creationflags': subprocess.CREATE_NO_WINDOW} if platform.system() == 'Windows' else {}
        target = subprocess.Popen([name_to_fpath('helloworld_loop', self.arch)], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.STDOUT, **options)
        self.addCleanup(target.wait, 10)
        self.addCleanup(target.kill)

        dbg = self.create_debugger('helloworld_loop')
        server = self.connect_to_server(dbg)
        self.assertIn(target.pid, [process.pid for process in dbg.processes])
        dbg.pid_attach = target.pid
        self.assertNotIn(dbg.attach_and_wait(TIMEOUT_MS), FAILED_TO_STOP)
        self.assertEqual(dbg.active_pid, target.pid)
        self.assert_attached_through(target.pid, server)
        self.assertTrue(dbg.regs)

        dbg.detach_and_wait(TIMEOUT_MS)
        self.assertFalse(dbg.connected)
        self.assertIsNone(target.poll(), 'the target did not survive the detach')


@unittest.skipIf(platform.system() == 'Windows', 'LLDB remote debugging is tested on Linux and macOS')
class LldbDebugServerTest(DebugServerTests, LldbTest):
    """lldb-server in platform mode"""

    def connect_to_server(self, dbg):
        # A new name for each server, so that a later one never reads the port of an earlier one
        port_path = os.path.join(tempfile.mkdtemp(dir=self.temp_dir), 'port')
        server = self.start_server([self.server_path('lldb-server'), 'platform', '--server',
                                    '--listen', f'{HOST}:0', '--socket-file', port_path])

        def read():
            if not os.path.exists(port_path):
                return b''
            with open(port_path, 'rb') as f:
                return f.read()

        settings = self.configure_debug_server(dbg, self.wait_for_port(server, read))
        scope = SettingsScope.SettingsResourceScope
        remote_platform = 'remote-macosx' if platform.system() == 'Darwin' else 'remote-linux'
        self.assertTrue(settings.set_string('debugServer.platform', remote_platform, dbg.data, scope))
        # Auto install must stay off on localhost, where it can delete the executable
        self.assertTrue(settings.set_bool('debugServer.disableAutoInstall', True, dbg.data, scope))

        self.assertTrue(dbg.connect_to_debug_server())
        self.add_session_cleanup(dbg)
        return server

    def assert_attached_through(self, pid, server):
        self.assert_descends_from(tracer_pid(pid), server)

    @unittest.skipIf(is_ptrace_restricted(), 'ptrace_scope does not allow attaching to a process')
    def test_attach_and_detach(self):
        super().test_attach_and_detach()


@unittest.skipUnless(platform.system() == 'Windows', 'DbgEng is only available on Windows')
@unittest.skipIf(platform.machine().lower() == 'arm64', 'only the x64 dbgsrv.exe is shipped')
class DbgEngDebugServerTest(DebugServerTests, RemoteDebuggingTest):
    """dbgsrv.exe"""

    adapter_type = 'DBGENG'

    def connect_to_server(self, dbg):
        path = self.find_server(os.environ.get('DBGSRV_PATH') or os.path.join(
            binaryninja.bundled_plugin_path(), 'dbgeng', 'amd64', 'dbgsrv.exe'))
        # dbgsrv.exe cannot report a port of its own choosing, so pick a free one for it
        with socket.socket() as s:
            s.bind((HOST, 0))
            port = s.getsockname()[1]
        self.other_dbgsrv_pids = child_dbgsrv_pids()
        server = self.start_server([path, '-t', f'tcp:port={port}'])
        self.configure_debug_server(dbg, port)

        # This retries for a while, so it does not matter whether dbgsrv.exe is listening yet
        self.assertTrue(dbg.connect_to_debug_server(), 'failed to connect to dbgsrv.exe')
        self.add_session_cleanup(dbg)
        return server

    def assert_attached_through(self, pid, server):
        # Windows does not tell which process is debugging pid. Without the server connection, the
        # adapter would have started a dbgsrv.exe of its own.
        self.assertEqual(child_dbgsrv_pids() - self.other_dbgsrv_pids, {server.pid})


if __name__ == '__main__':
    unittest.main()
