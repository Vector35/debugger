#!/usr/bin/env python3
#
# unit tests for debugger

import os
import sys
import time
import platform
import shutil
import threading
import subprocess
import tempfile
import unittest

from binaryninja import load, Settings
from binaryninja.enums import SettingsScope
try:
    from debugger import DebuggerController, DebugStopReason, DebugBreakpointType, DebuggerEventType, ModuleNameAndOffset, DebugAdapterConnectionStatus
except:
    from binaryninja.debugger import DebuggerController, DebugStopReason, DebugBreakpointType, DebuggerEventType, ModuleNameAndOffset, DebugAdapterConnectionStatus

# 'helloworld' -> '{BN_SOURCE_ROOT}\public\debugger\test\binaries\Windows-x64\helloworld.exe' (windows)
# 'helloworld' -> '{BN_SOURCE_ROOT}/public/debugger/test/binaries/Darwin/arm64/helloworld' (linux, macOS)
def name_to_fpath(testbin, arch=None, os_str=None):
    if arch is None:
        arch = platform.machine()

    if os_str is None:
        os_str = platform.system()

    if os_str == 'Windows' and not testbin.endswith('.exe'):
        testbin += '.exe'

    signed = ''
    if os_str == 'Darwin':
        signed = '-signed'

    base_path = os.path.dirname(os.path.realpath(__file__))
    path = os.path.realpath(os.path.join(base_path, 'binaries', f'{os_str}-{arch}{signed}', testbin))
    return path


def shared_lib_filename():
    os_str = platform.system()
    if os_str == 'Darwin':
        return 'shared_lib.dylib'
    elif os_str == 'Windows':
        return 'shared_lib.dll'
    else:
        return 'shared_lib.so'


def is_wow64(fpath):
    if 'x86' not in fpath:
        return False
    a, b = platform.architecture()
    return a == '64bit' and b.startswith('Windows')


def can_attach_to_unrelated_process():
    """Attaching to a process that is not a descendant needs root, or a Yama scope of 0 (or no Yama)"""
    if os.name != 'posix':
        return False
    if os.geteuid() == 0:
        return True
    try:
        with open('/proc/sys/kernel/yama/ptrace_scope') as f:
            return f.read().strip() == '0'
    except OSError:
        return True


def sleep_and_go(dbg):
    return dbg.go_and_wait()


def sleep_and_step_into(dbg):
    return dbg.step_into_and_wait()


class DebuggerAPI(unittest.TestCase):
    # Always skip the base class so it will never be executed
    @unittest.skip("do not run the base test class")
    def setUp(self) -> None:
        self.arch = ''
        self.adapter_type = None  # None means use default adapter

    def create_debugger(self, bv):
        """Helper to create debugger with the correct adapter type"""
        dbg = DebuggerController(bv)
        if self.adapter_type:
            dbg.adapter_type = self.adapter_type
        return dbg

    def test_repeated_use(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)

        def run_once():
            dbg = self.create_debugger(bv)
            dbg.cmd_line = 'foobar'
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

            # continue execution to the entry point, and check the stop reason
            reason = sleep_and_step_into(dbg)
            self.assertEqual(reason, DebugStopReason.SingleStep)
            reason = sleep_and_step_into(dbg)
            self.assertEqual(reason, DebugStopReason.SingleStep)
            reason = sleep_and_step_into(dbg)
            self.assertEqual(reason, DebugStopReason.SingleStep)
            # go until executing done
            reason = sleep_and_go(dbg)
            self.assertEqual(reason, DebugStopReason.ProcessExited)

        # Do the same thing for 10 times
        n = 10
        for i in range(n):
            run_once()

    def test_debug_shared_library(self):
        # Analyze a shared library, but point the executable path at the program that loads it.
        # The debugger must launch the loader, not try to exec the library directly (which on macOS
        # made dyld fall back to launching /bin/sh, failing under SIP).
        # See https://github.com/Vector35/debugger/issues/540 and
        # https://github.com/Vector35/debugger/issues/1104
        lib_path = name_to_fpath(shared_lib_filename(), self.arch)
        exec_path = name_to_fpath('load_shared_lib', self.arch)
        if not (os.path.exists(lib_path) and os.path.exists(exec_path)):
            self.skipTest('shared library test binaries not built (configure with -DBUILD_DEBUGGER_TEST_BINARIES=ON)')
        bv = load(lib_path)
        dbg = self.create_debugger(bv)
        dbg.executable_path = exec_path

        # The program entry-point breakpoint comes from the analyzed library, which the loader never
        # hits, so stop at the system entry point instead to inspect the launched process.
        settings = Settings()
        previous = settings.get_bool('debugger.stopAtSystemEntryPoint')
        settings.set_bool('debugger.stopAtSystemEntryPoint', True)
        try:
            # The bug either failed to launch (InternalError, SIP enabled) or launched /bin/sh.
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            module_names = [(m.name or '') for m in dbg.modules]
            # The loader executable must be the launched program, not the library or /bin/sh.
            self.assertTrue(any(os.path.realpath(exec_path) == os.path.realpath(name) for name in module_names),
                            f"loader executable not among launched modules: {module_names}")
            self.assertFalse(any('/bin/sh' in name for name in module_names),
                             f"debugger incorrectly launched /bin/sh: {module_names}")
            # Running to completion exercises loading the dependent library and calling into it; the
            # loader returns 0 only if the shared library was actually loaded and invoked.
            self.assertEqual(sleep_and_go(dbg), DebugStopReason.ProcessExited)
            self.assertEqual(dbg.exit_code, 0)
        finally:
            settings.set_bool('debugger.stopAtSystemEntryPoint', previous)
            if dbg.connected:
                dbg.quit_and_wait()

    def test_load_module_symbols(self):
        # Load symbols from the debugger backend on demand, then remove them, checking that the number
        # of symbols in the BinaryView increases when they are loaded and returns to the original value
        # when they are removed (i.e. nothing is left behind). See
        # https://github.com/Vector35/debugger/issues/210
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        try:
            self.assertGreater(len(dbg.modules), 0)
            # No backend symbols are loaded by default.
            self.assertEqual(len(dbg.modules_with_loaded_symbols), 0)

            def symbol_count():
                return len(dbg.data.get_symbols())

            before = symbol_count()
            # Track the feature's *own* data variables by address. Loading symbols defines a data variable
            # at each symbol address; pinning those down lets the removal check ignore data variables that
            # appear for reasons unrelated to this feature -- e.g. the null-pointer data variable at 0x0 that
            # stack-variable annotation creates, or reference-site variables that analysis materializes --
            # which otherwise make the global data-variable count an unstable, environment-dependent oracle.
            sym_addrs_before = {s.address for s in dbg.data.get_symbols()}
            data_var_addrs_before = {v.address for v in dbg.data.data_vars.values()}

            def describe(addrs):
                # Render an address set for an assertion failure message: each address with its data
                # variable type (if any) and the symbols defined there.
                lines = []
                for a in sorted(addrs):
                    dv = dbg.data.data_vars.get(a)
                    type_desc = repr(dv.type) if dv is not None else None
                    syms = [(s.type.name, s.name) for s in dbg.data.get_symbols(a, 1)]
                    lines.append(f"      {a:#x} type={type_desc} symbols={syms}")
                return "\n".join(lines)

            # We do not know up front which module the backend has symbols for, so try each one until a
            # module actually contributes symbols. Skip the main executable so the symbols are added into
            # otherwise-unannotated address space, making the add/remove counts unambiguous.
            main_path = os.path.realpath(fpath)
            loaded_module = None
            added = 0
            for m in dbg.modules:
                name = m.name or m.short_name
                if not name:
                    continue
                if os.path.realpath(name) == main_path:
                    continue
                count = dbg.load_symbols_for_module(name)
                if count > 0:
                    loaded_module = name
                    added = count
                    break

            if loaded_module is None:
                self.skipTest('no non-main module reported backend symbols for this adapter')

            self.assertGreater(added, 0)
            self.assertEqual(len(dbg.modules_with_loaded_symbols), 1)
            # The per-module count (surfaced in the Modules widget's Symbols column) matches what was added.
            self.assertEqual(dbg.loaded_symbol_count_for_module(loaded_module), added)

            # The addresses where this load introduced symbols. The feature defines one data variable per
            # symbol address; restrict to addresses that did not already have a data variable so the checks
            # below concern only what the feature itself created.
            loaded_addrs = {s.address for s in dbg.data.get_symbols()} - sym_addrs_before
            feature_dv_addrs = loaded_addrs - data_var_addrs_before
            self.assertGreater(len(feature_dv_addrs), 0)

            # Loading symbols increases the number of symbols in the BinaryView, and each gets a data
            # variable so it renders in the views.
            after_load = symbol_count()
            self.assertGreater(after_load, before)
            current_dv_addrs = {v.address for v in dbg.data.data_vars.values()}
            self.assertTrue(feature_dv_addrs.issubset(current_dv_addrs),
                            "loaded symbols did not all get a data variable:\n"
                            + describe(feature_dv_addrs - current_dv_addrs))

            # Removing the symbols must undefine every data variable the feature created, leaving nothing
            # behind. Data variables that exist for unrelated reasons (stack-variable annotation, analysis
            # reference sites, ...) are ignored by construction.
            removed = dbg.remove_symbols_for_module(loaded_module)
            self.assertEqual(removed, added)
            self.assertLess(symbol_count(), after_load)
            # Every symbol the feature added must be gone. As with data variables, check the feature's own
            # addresses rather than the global symbol count: that count drifts with symbols created for
            # unrelated reasons (analysis, stack-variable annotation) and with background analysis that is
            # still settling when the baseline is captured, which is stable on some platforms but not others.
            leaked_syms = {a for a in loaded_addrs if dbg.data.get_symbols(a, 1)}
            self.assertEqual(leaked_syms, set(),
                             "symbols the feature added were not removed:\n" + describe(leaked_syms))
            leaked = feature_dv_addrs & {v.address for v in dbg.data.data_vars.values()}
            self.assertEqual(leaked, set(),
                             "data variables the feature created were not removed:\n" + describe(leaked))
            self.assertEqual(len(dbg.modules_with_loaded_symbols), 0)
            self.assertEqual(dbg.loaded_symbol_count_for_module(loaded_module), 0)

            # Regression: a load/remove/load cycle must recreate the data variables. Removal undefines them
            # without blacklisting their addresses; if it blacklisted them, this re-load's auto data
            # variables would be suppressed and the reloaded symbols would not render in the linear view.
            self.assertGreater(dbg.load_symbols_for_module(loaded_module), 0)
            # A correct re-load recreates a data variable at each of the feature's addresses; the blacklist
            # bug would leave them undefined.
            reloaded_dv_addrs = {v.address for v in dbg.data.data_vars.values()}
            self.assertTrue(feature_dv_addrs.issubset(reloaded_dv_addrs),
                            "re-load did not recreate the feature's data variables:\n"
                            + describe(feature_dv_addrs - reloaded_dv_addrs))
            self.assertEqual(dbg.loaded_symbol_count_for_module(loaded_module), added)

            # Loading the same module twice must not register it twice or accumulate duplicate tracking.
            # This is checked via the debugger's own tracking rather than the BinaryView's global symbol
            # count: some backends (e.g. DbgEng) resolve a module's symbols lazily and may enumerate them
            # slightly differently across calls, so the global count is not a stable idempotency oracle.
            self.assertGreater(dbg.load_symbols_for_module(loaded_module), 0)
            self.assertEqual(len(dbg.modules_with_loaded_symbols), 1)
            self.assertGreater(dbg.remove_symbols_for_module(loaded_module), 0)
            self.assertEqual(len(dbg.modules_with_loaded_symbols), 0)
        finally:
            if dbg.connected:
                dbg.quit_and_wait()

    def test_return_code(self):
        # return code tests
        fpath = name_to_fpath('exitcode', self.arch)
        bv = load(fpath)

        # some systems return byte, or low byte of 32-bit code and others return 32-bit code
        testvals = [('-11', [245, 4294967285]),
                    ('-1', [4294967295, 255]),
                    ('-3', [4294967293, 253]),
                    ('0', [0]),
                    ('3', [3]),
                    ('7', [7]),
                    ('123', [123])]

        for arg, expected in testvals:
            dbg = self.create_debugger(bv)
            dbg.cmd_line = arg

            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            reason = sleep_and_go(dbg)
            self.assertEqual(reason, DebugStopReason.ProcessExited)
            exit_code = dbg.exit_code
            self.assertIn(exit_code, expected)

    def expect_segfault(self, reason):
        if platform.system() == 'Linux':
            self.assertEqual(reason, DebugStopReason.SignalSegv)
        else:
            self.assertEqual(reason, DebugStopReason.AccessViolation)

    def test_exception_segfault(self):
        fpath = name_to_fpath('do_exception', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)

        dbg.cmd_line = 'segfault'
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        # time.sleep(1)
        reason = sleep_and_go(dbg)
        self.expect_segfault(reason)
        dbg.quit_and_wait()

    # # This would not work until we fix the test binary
    # def test_exception_illegalinstr(self):
    #     fpath = name_to_fpath('do_exception', self.arch)
    #     bv = load(fpath)
    #     dbg = DebuggerController(bv)
    #     dbg.cmd_line = 'illegalinstr'
    #     self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
    #     dbg.go()
    #     reason = dbg.go()
    #     if platform.system() in ['Windows', 'Linux']:
    #         expected = DebugStopReason.AccessViolation
    #     else:
    #         expected = DebugStopReason.IllegalInstruction
    #
    #     self.assertEqual(reason, expected)
    #     dbg.quit_and_wait()

    def expect_divide_by_zero(self, reason):
        if platform.system() == 'Linux':
            self.assertEqual(reason, DebugStopReason.SignalFpe)
        else:
            self.assertEqual(reason, DebugStopReason.Calculation)

    def test_exception_divzero(self):
        fpath = name_to_fpath('do_exception', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        if not self.arch == 'arm64':
            dbg.cmd_line = 'divzero'
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            reason = sleep_and_go(dbg)
            self.expect_divide_by_zero(reason)
            dbg.quit_and_wait()

    def test_step_into(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'foobar'
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        reason = sleep_and_step_into(dbg)
        self.assertEqual(reason, DebugStopReason.SingleStep)
        reason = sleep_and_step_into(dbg)
        self.assertEqual(reason, DebugStopReason.SingleStep)
        reason = sleep_and_go(dbg)
        self.assertEqual(reason, DebugStopReason.ProcessExited)

    def test_breakpoint(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        # TODO: right now we are not returning whether the operation succeeds, so we cannot use assertTrue/assertFalse
        # breakpoint set/clear should fail at 0
        self.assertIsNone(dbg.add_breakpoint(0))
        self.assertIsNone(dbg.delete_breakpoint(0))

        # breakpoint set/clear should succeed at entrypoint
        entry = dbg.data.entry_point
        self.assertIsNone(dbg.delete_breakpoint(entry))
        self.assertIsNone(dbg.add_breakpoint(entry))

        self.assertEqual(dbg.ip, entry)
        dbg.quit_and_wait()

    def test_add_breakpoint_twice(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        entry = dbg.data.entry_point
        addr = entry + dbg.data.get_instruction_length(entry)
        dbg.add_breakpoint(addr)
        dbg.add_breakpoint(addr)
        dbg.delete_breakpoint(addr)

        self.assertEqual(sleep_and_go(dbg), DebugStopReason.ProcessExited)

    def test_readd_disabled_breakpoint(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        entry = dbg.data.entry_point
        addr = entry + dbg.data.get_instruction_length(entry)
        dbg.add_breakpoint(addr)
        dbg.disable_breakpoint(addr)
        dbg.add_breakpoint(addr)

        self.assertTrue(all(bp.enabled for bp in dbg.breakpoints if bp.address == addr))
        self.assertEqual(sleep_and_go(dbg), DebugStopReason.Breakpoint)
        self.assertEqual(dbg.ip, addr)
        dbg.quit_and_wait()

    def test_remove_breakpoint_after_exit(self):
        """Removing a logical breakpoint after DbgEng teardown must not call the backend."""
        if self.adapter_type != 'DBGENG':
            self.skipTest('Regression is specific to DbgEng teardown')

        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        self.assertEqual(sleep_and_go(dbg), DebugStopReason.ProcessExited)

        entry = dbg.data.entry_point
        dbg.add_breakpoint(entry)
        self.assertTrue(any(bp.address == entry for bp in dbg.breakpoints))
        dbg.delete_breakpoint(entry)
        self.assertFalse(any(bp.address == entry for bp in dbg.breakpoints))

    def test_breakpoint_saved_in_database(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        software = ModuleNameAndOffset(dbg.input_file, 0x100)
        dbg.add_breakpoint(software)
        self.assertTrue(dbg.set_breakpoint_script_path(software, 'script.py'))
        self.assertTrue(dbg.set_breakpoint_script_in_background(software, True))
        self.assertTrue(dbg.set_breakpoint_skip_count(software, 3))

        with tempfile.TemporaryDirectory() as directory:
            database = os.path.join(directory, 'breakpoints.bndb')
            self.assertTrue(bv.create_database(database))
            reloaded_bv = load(database)
            breakpoints = {bp.offset: bp for bp in self.create_debugger(reloaded_bv).breakpoints}
            # Both views keep the database open, which stops Windows from deleting the directory
            reloaded_bv.file.close()
            bv.file.close()

        self.assertEqual(breakpoints[0x100].script_path, 'script.py')
        self.assertTrue(breakpoints[0x100].script_in_background)
        self.assertEqual(breakpoints[0x100].skip_count, 3)

    def run_breakpoint_script(self, body, approved=True):
        """Launch with a script at the entry point that runs the body, and return the stop reason and what it recorded"""
        bv = load(name_to_fpath('helloworld', self.arch))
        dbg = self.create_debugger(bv)
        dbg.breakpoint_scripts_approved = approved
        entry = ModuleNameAndOffset(dbg.input_file, bv.entry_point - bv.start)
        dbg.add_breakpoint(entry)

        with tempfile.TemporaryDirectory() as directory:
            script = os.path.join(directory, 'script.py')
            output = os.path.join(directory, 'output.txt')
            with open(script, 'w') as f:
                f.write(f'def record(value):\n    with open({output!r}, "w") as f:\n        f.write(str(value))\n' + body)
            self.assertTrue(dbg.set_breakpoint_script_path(entry, script))
            reason = dbg.launch_and_wait()
            recorded = None
            if os.path.exists(output):
                with open(output) as f:
                    recorded = f.read()
            if reason != DebugStopReason.ProcessExited:
                dbg.quit_and_wait()
            return reason, recorded

    def stop_at_entry_point(self):
        """Make the launch stop at the entry point. Call it after a debugger controller is created, as its settings are
        registered then."""
        settings = Settings()
        for name, value in {'debugger.stopAtSystemEntryPoint': False, 'debugger.stopAtEntryPoint': True}.items():
            self.addCleanup(settings.set_bool, name, settings.get_bool(name))
            self.assertTrue(settings.set_bool(name, value))

    def test_breakpoint_script_returning_false_resumes_the_target(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\nreturn False\n')
        self.assertEqual(reason, DebugStopReason.ProcessExited)
        self.assertEqual(recorded, 'ran')

    def test_breakpoint_script_not_returning_false_stops_the_target(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, 'ran')

    def test_breakpoint_script_returning_a_false_value_stops_the_target(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\nreturn 0\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, 'ran')

    def test_breakpoint_script_raising_stops_the_target(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\nraise RuntimeError("failed")\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, 'ran')

    def test_breakpoint_script_variables(self):
        reason, recorded = self.run_breakpoint_script('record(f"{address == dbg.ip} {bv.start == dbg.data.start}")\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, 'True True')

    def test_breakpoint_script_with_a_syntax_error_stops_the_target(self):
        reason, recorded = self.run_breakpoint_script('x = (\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertIsNone(recorded)

    def test_breakpoint_script_exiting_stops_the_target(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\nimport sys\nsys.exit()\n')
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, 'ran')

    def test_breakpoint_script_cannot_control_the_target(self):
        reason, recorded = self.run_breakpoint_script(
            'results = [dbg.go_and_wait().name, dbg.step_into_and_wait().name, dbg.pause_and_wait().name, dbg.go()]\n'
            'dbg.pause()\n'
            'dbg.restart()\n'
            'dbg.detach_and_wait()\n'
            'dbg.quit_and_wait()\n'
            'record(results)\n')
        # The target is still stopped at the breakpoint, and each call that reports a result failed
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertEqual(recorded, "['InternalError', 'InternalError', 'InternalError', False]")

    def test_breakpoint_script_does_not_run_unless_approved(self):
        reason, recorded = self.run_breakpoint_script('record("ran")\nreturn False\n', approved=False)
        self.assertEqual(reason, DebugStopReason.Breakpoint)
        self.assertIsNone(recorded)

    def run_background_breakpoint_script(self, body):
        """Launch with a background script at the entry point, and return the debugger controller and the files that
        coordinate the script. The script waits for the release file, which can only be created once the launch has
        returned, so it only finishes if the breakpoint does not wait for it."""
        bv = load(name_to_fpath('helloworld', self.arch))
        dbg = self.create_debugger(bv)
        self.stop_at_entry_point()
        dbg.breakpoint_scripts_approved = True
        entry = ModuleNameAndOffset(dbg.input_file, bv.entry_point - bv.start)
        dbg.add_breakpoint(entry)

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        script = os.path.join(directory.name, 'script.py')
        release = os.path.join(directory.name, 'release')
        output = os.path.join(directory.name, 'output.txt')
        with open(script, 'w') as f:
            f.write('import os, time\n'
                    'deadline = time.time() + 30\n'
                    f'while not os.path.exists({release!r}) and time.time() < deadline:\n'
                    '    time.sleep(0.05)\n'
                    f'with open({output + ".tmp"!r}, "w") as f:\n'
                    '    f.write(f"{dbg.get_breakpoint_script_in_background(address)} {address == dbg.ip}")\n'
                    f'os.replace({output + ".tmp"!r}, {output!r})\n' + body)
        self.assertTrue(dbg.set_breakpoint_script_path(entry, script))
        self.assertTrue(dbg.set_breakpoint_script_in_background(entry, True))
        self.assertEqual(dbg.launch_and_wait(), DebugStopReason.Breakpoint)
        self.assertFalse(os.path.exists(output))
        open(release, 'w').close()

        def wait_for(condition):
            deadline = time.time() + 30
            while not condition() and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(condition())

        wait_for(lambda: os.path.exists(output))
        with open(output) as f:
            self.assertEqual(f.read(), 'True True')
        return dbg, wait_for

    def test_breakpoint_script_in_background(self):
        dbg, _ = self.run_background_breakpoint_script('')
        # The target is still stopped at the breakpoint
        self.assertEqual(dbg.connection_status, DebugAdapterConnectionStatus.DebugAdapterConnectedStatus)
        dbg.quit_and_wait()

    def test_breakpoint_script_in_background_can_resume_the_target(self):
        dbg, wait_for = self.run_background_breakpoint_script('dbg.go()\n')
        wait_for(lambda: dbg.connection_status == DebugAdapterConnectionStatus.DebugAdapterNotConnectedStatus)

    def add_hello_breakpoint(self):
        """Add a breakpoint at hello(), which main() calls four times, and return the debugger and its location"""
        bv = load(name_to_fpath('helloworld_func', self.arch))
        dbg = self.create_debugger(bv)
        hello = (bv.get_functions_by_name('hello') or bv.get_functions_by_name('_hello') or
                 # The Windows binaries have no symbols, so use the only function that main calls four times
                 [f for f in bv.functions if len({s.address for s in f.caller_sites}) == 4 and
                  len({s.function.start for s in f.caller_sites}) == 1])[0]
        location = ModuleNameAndOffset(dbg.input_file, hello.start - bv.start)
        dbg.add_breakpoint(location)
        self.addCleanup(dbg.quit_and_wait)
        return dbg, location

    def test_breakpoint_skip_count(self):
        dbg, location = self.add_hello_breakpoint()

        # The launch has to stop at the entry point, which is not a hit of the breakpoint
        self.stop_at_entry_point()

        def count_stops():
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            stops = 0
            while dbg.go_and_wait() != DebugStopReason.ProcessExited:
                stops += 1
                self.assertLessEqual(stops, 4)
            return stops

        self.assertEqual(count_stops(), 4)
        self.assertTrue(dbg.set_breakpoint_skip_count(location, 3))
        self.assertEqual(dbg.get_breakpoint_skip_count(location), 3)
        self.assertEqual(count_stops(), 1)
        # The hits are counted again from zero after a relaunch
        self.assertEqual(count_stops(), 1)
        self.assertTrue(dbg.set_breakpoint_skip_count(location, 4))
        self.assertEqual(count_stops(), 0)

    def count_script_runs(self, dbg, location, condition=None):
        """Run the target to its end with a script at the breakpoint, and return how many times the script ran"""
        self.stop_at_entry_point()
        with tempfile.TemporaryDirectory() as directory:
            script = os.path.join(directory, 'script.py')
            output = os.path.join(directory, 'output.txt')
            with open(script, 'w') as f:
                f.write(f'with open({output!r}, "a") as f:\n    f.write("x")\nreturn False\n')
            dbg.breakpoint_scripts_approved = True
            self.assertTrue(dbg.set_breakpoint_script_path(location, script))
            if condition is not None:
                self.assertTrue(dbg.set_breakpoint_condition(location, condition))
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            self.assertEqual(dbg.go_and_wait(), DebugStopReason.ProcessExited)
            if not os.path.exists(output):
                return 0
            with open(output) as f:
                return len(f.read())

    def test_breakpoint_script_runs_for_hits_after_the_skip_count(self):
        dbg, location = self.add_hello_breakpoint()
        self.assertTrue(dbg.set_breakpoint_skip_count(location, 3))
        self.assertEqual(self.count_script_runs(dbg, location), 1)

    def test_breakpoint_script_does_not_run_when_the_condition_is_false(self):
        dbg, location = self.add_hello_breakpoint()
        self.assertEqual(self.count_script_runs(dbg, location, '1 == 0'), 0)

    def test_breakpoint_condition(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        entry = dbg.data.entry_point
        dbg.add_breakpoint(entry)

        arch_name = bv.arch.name
        if arch_name == 'x86':
            reg1, reg2 = '$eax', '$ebx'
        elif arch_name == 'x86_64':
            reg1, reg2 = '$rax', '$rbx'
        else:
            reg1, reg2 = '$x0', '$x1'

        cond1 = f"{reg1} == 0x1234"
        self.assertTrue(dbg.set_breakpoint_condition(entry, cond1))
        self.assertEqual(dbg.get_breakpoint_condition(entry), cond1)

        cond2 = f"{reg2} != 0"
        self.assertTrue(dbg.set_breakpoint_condition(entry, cond2))
        self.assertEqual(dbg.get_breakpoint_condition(entry), cond2)

        self.assertTrue(dbg.set_breakpoint_condition(entry, ""))
        self.assertEqual(dbg.get_breakpoint_condition(entry), "")

        self.assertFalse(dbg.set_breakpoint_condition(0x12345678, f"{reg1} == 0"))
        self.assertEqual(dbg.get_breakpoint_condition(0x12345678), "")
        dbg.quit_and_wait()

    def test_breakpoints_list_and_repr(self):
        """Test that dbg.breakpoints returns correctly and repr includes condition"""
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        entry = dbg.data.entry_point
        second_addr = entry + 4

        # Add breakpoint without condition
        dbg.add_breakpoint(entry)
        # Add breakpoint with condition
        dbg.add_breakpoint(second_addr)
        arch_name = bv.arch.name
        if arch_name == 'x86':
            reg = 'eax'
        elif arch_name == 'x86_64':
            reg = 'rax'
        else:
            reg = 'x0'
        condition = f"{reg} == 0x1234"
        self.assertTrue(dbg.set_breakpoint_condition(second_addr, condition))

        # Access dbg.breakpoints - this should not raise an error
        # (regression test for issue #953 where None condition caused AttributeError)
        breakpoints = dbg.breakpoints
        self.assertGreaterEqual(len(breakpoints), 2)

        # Test repr contains condition when set
        bp_repr = repr(breakpoints)
        self.assertIn(condition, bp_repr)

        # Test individual breakpoint repr
        for bp in breakpoints:
            bp_str = repr(bp)
            if bp.address == second_addr:
                self.assertIn("condition=", bp_str)
                self.assertIn(condition, bp_str)
            elif bp.address == entry:
                # Breakpoint without condition should not have condition in repr
                self.assertNotIn("condition=", bp_str)

        dbg.quit_and_wait()

    def test_hardware_breakpoint(self):
        """Test hardware breakpoint add and delete"""
        if platform.system() == 'Linux' and self.adapter_type != 'ptrace_x86/64':
            self.skipTest('Hardware breakpoints not yet supported on Linux')
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        entry = dbg.data.entry_point

        # Test adding hardware execution breakpoint
        self.assertTrue(dbg.add_hardware_breakpoint(entry, DebugBreakpointType.BNHardwareExecuteBreakpoint))

        # Test adding hardware write watchpoint at a different address
        # Note: Hardware data breakpoints must be aligned to their size on x86/x64
        # A 4-byte watchpoint must be at a 4-byte aligned address
        watch_addr = (entry + 0x100) & ~0x3  # Align to 4-byte boundary
        self.assertTrue(dbg.add_hardware_breakpoint(watch_addr, DebugBreakpointType.BNHardwareWriteBreakpoint, size=4))

        # Test deleting hardware breakpoints
        self.assertTrue(dbg.delete_hardware_breakpoint(entry, DebugBreakpointType.BNHardwareExecuteBreakpoint))
        self.assertTrue(dbg.delete_hardware_breakpoint(watch_addr, DebugBreakpointType.BNHardwareWriteBreakpoint, size=4))

        dbg.quit_and_wait()

    def test_breakpoint_skip_count_and_script_of_a_watchpoint(self):
        if platform.system() == 'Linux' and self.adapter_type != 'ptrace_x86/64':
            self.skipTest('Hardware breakpoints not yet supported on Linux')
        bv = load(name_to_fpath('helloworld', self.arch))
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        entry = dbg.data.entry_point
        if entry % 4 != 0:
            self.skipTest('The entry point cannot have a watchpoint')

        # A watchpoint at the address of a breakpoint does not take the place of the breakpoint
        self.assertTrue(dbg.add_hardware_breakpoint(entry, DebugBreakpointType.BNHardwareWriteBreakpoint, size=4))
        self.assertFalse(dbg.set_breakpoint_skip_count(entry, 2))
        self.assertFalse(dbg.set_breakpoint_script_path(entry, 'script.py'))
        dbg.add_breakpoint(entry)
        self.assertTrue(dbg.set_breakpoint_skip_count(entry, 2))
        self.assertTrue(dbg.set_breakpoint_script_path(entry, 'script.py'))
        self.assertEqual(dbg.get_breakpoint_skip_count(entry), 2)
        self.assertEqual(dbg.get_breakpoint_script_path(entry), 'script.py')

        # Deleting the breakpoint leaves the watchpoint
        dbg.delete_breakpoint(entry)
        self.assertEqual([bp.type for bp in dbg.breakpoints if bp.address == entry],
                         [DebugBreakpointType.BNHardwareWriteBreakpoint])
        dbg.quit_and_wait()

    def test_register_read_write(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        arch_name = bv.arch.name
        if arch_name == 'x86':
            (xax, xbx) = ('eax', 'ebx')
            (testval_a, testval_b) = (0xDEADBEEF, 0xCAFEBABE)
        elif arch_name == 'x86_64':
            (xax, xbx) = ('rax', 'rbx')
            (testval_a, testval_b) = (0xAAAAAAAADEADBEEF, 0xBBBBBBBBCAFEBABE)
        else:
            (xax, xbx) = ('x0', 'x1')
            (testval_a, testval_b) = (0xAAAAAAAADEADBEEF, 0xBBBBBBBBCAFEBABE)

        rax = dbg.get_reg_value(xax)
        rbx = dbg.get_reg_value(xbx)

        dbg.set_reg_value(xax, testval_a)
        self.assertEqual(dbg.get_reg_value(xax), testval_a)
        dbg.set_reg_value(xbx, testval_b)
        self.assertEqual(dbg.get_reg_value(xbx), testval_b)

        dbg.set_reg_value(xax, rax)
        self.assertEqual(dbg.get_reg_value(xax), rax)
        dbg.set_reg_value(xbx, rbx)
        self.assertEqual(dbg.get_reg_value(xbx), rbx)

        dbg.quit_and_wait()

    def test_memory_read_write(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        # Due to https://github.com/Vector35/debugger/issues/124, we have to skip the bytes at the entry point
        addr = dbg.ip + 10
        data = dbg.read_memory(addr, 256)
        self.assertFalse(dbg.write_memory(0, b'heheHAHAherherHARHAR'), False)
        data2 = b'\xAA' * 256
        dbg.write_memory(addr, data2)

        self.assertEqual(len(dbg.read_memory(0, 256)), 0)
        self.assertEqual(dbg.read_memory(addr, 256), data2)
        dbg.write_memory(addr, data)
        self.assertEqual(dbg.read_memory(addr, 256), data)

        dbg.quit_and_wait()

    # @unittest.skip
    def test_thread(self):
        fpath = name_to_fpath('helloworld_thread', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        dbg.go()
        time.sleep(1)
        dbg.pause_and_wait()

        # print('switching to bad thread')
        # self.assertFalse(dbg.thread_select(999))

        threads = dbg.threads
        self.assertGreater(len(threads), 1)

        dbg.go()
        time.sleep(1)
        dbg.pause_and_wait()

        threads = dbg.threads
        self.assertGreater(len(threads), 1)
        dbg.quit_and_wait()

    def test_go_and_wait_timeout(self):
        fpath = name_to_fpath('helloworld_thread', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        try:
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            reason = dbg.go_and_wait(5000)
            self.assertEqual(reason, DebugStopReason.TimedOut)
        finally:
            dbg.quit_and_wait()

    @unittest.skipIf(platform.system() == 'Windows', 'Skip restart test on Windows for now')
    def test_restart(self):
        fpath = name_to_fpath('helloworld_thread', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        dbg.go()
        time.sleep(1)
        dbg.pause_and_wait()
        self.assertGreater(len(dbg.threads), 1)

        ret = dbg.restart_and_wait()
        self.assertNotIn(ret, [DebugStopReason.ProcessExited, DebugStopReason.InternalError])

        dbg.go()
        time.sleep(1)
        ret = dbg.restart_and_wait()
        self.assertNotIn(ret, [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        dbg.quit_and_wait()

    def test_assembly_code(self):
        if self.arch == 'x86_64':
            fpath = name_to_fpath('asmtest', 'x86_64')
            bv = load(fpath)
            dbg = self.create_debugger(bv)
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            # Align the stack so the binary does not crash
            dbg.set_reg_value('rsp', dbg.get_reg_value('rsp') & 0xfffffffffffffff0)

            entry = dbg.data.entry_point
            self.assertEqual(dbg.ip, entry)

            # TODO: we can use BN to disassemble the binary and find out how long is the instruction
            # step into nop
            sleep_and_step_into(dbg)
            self.assertEqual(dbg.ip, entry+1)
            # step into call, return
            sleep_and_step_into(dbg)
            sleep_and_step_into(dbg)
            # back
            self.assertEqual(dbg.ip, entry+6)
            sleep_and_step_into(dbg)
            # step into call, return
            sleep_and_step_into(dbg)
            sleep_and_step_into(dbg)
            # back
            self.assertEqual(dbg.ip, entry+12)

            reason = sleep_and_go(dbg)
            self.assertEqual(reason, DebugStopReason.ProcessExited)

    def test_attach(self):
        can_attach = self.adapter_type == 'ptrace_x86/64' and can_attach_to_unrelated_process()
        if platform.system() == 'Linux' and not can_attach:
            self.skipTest('Cannot attach to pid unless running as root')
        from attach_test_runner import run_attach_test
        fpath = name_to_fpath('helloworld_loop', self.arch)
        worker = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'attach_test_runner.py')
        run_attach_test([fpath], lambda pid: [sys.executable, worker, fpath, str(pid),
                                            self.adapter_type or ''], timeout=60)


@unittest.skipUnless(platform.system() == 'Linux', 'GDB MI local launch is only supported on Linux')
class GdbMiLinuxTest(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'arm64' if platform.machine() in ['arm64', 'aarch64'] else platform.machine()
        self.adapter_type = 'GDB MI'

    def create_debugger(self, bv):
        dbg = super().create_debugger(bv)

        # Debugger settings are registered lazily when the first controller is
        # constructed, so configure them here rather than in setUp.
        if not hasattr(self, '_entry_settings_configured'):
            settings = Settings()
            previous_system_entry = settings.get_bool('debugger.stopAtSystemEntryPoint')
            previous_program_entry = settings.get_bool('debugger.stopAtEntryPoint')
            self.assertTrue(settings.set_bool('debugger.stopAtSystemEntryPoint', False))
            self.assertTrue(settings.set_bool('debugger.stopAtEntryPoint', True))
            self.addCleanup(settings.set_bool, 'debugger.stopAtEntryPoint', previous_program_entry)
            self.addCleanup(settings.set_bool, 'debugger.stopAtSystemEntryPoint', previous_system_entry)
            self._entry_settings_configured = True

        return dbg

    @unittest.skip('GDB MI cannot attach to a process')
    def test_attach(self):
        pass

    def test_restart_stress(self):
        fpath = name_to_fpath('helloworld_thread', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)

        try:
            reason = dbg.launch_and_wait(20000)
            self.assertNotIn(reason, [DebugStopReason.ProcessExited, DebugStopReason.InternalError,
                                      DebugStopReason.TimedOut])

            # Restart while the inferior is running, which exercises connector
            # shutdown concurrently with GDB/MI asynchronous records.
            for _ in range(5):
                dbg.go()
                time.sleep(0.05)
                reason = dbg.restart_and_wait(20000)
                self.assertNotIn(reason, [DebugStopReason.ProcessExited, DebugStopReason.InternalError,
                                          DebugStopReason.TimedOut])
        finally:
            if dbg.connected:
                dbg.quit_and_wait()

    def test_local_launch_stops_at_stripped_pie_entry_point(self):
        gdb_path = shutil.which('gdb')
        strip_path = shutil.which('strip')
        if gdb_path is None:
            self.skipTest('gdb is not installed')
        if strip_path is None:
            self.skipTest('strip is not installed')

        source_path = name_to_fpath('helloworld_pie', self.arch)
        if not os.path.exists(source_path):
            self.skipTest('PIE test binary not built (configure with -DBUILD_DEBUGGER_TEST_BINARIES=ON)')

        with tempfile.TemporaryDirectory() as temp_dir:
            stripped_path = os.path.join(temp_dir, 'helloworld_pie_stripped')
            shutil.copy2(source_path, stripped_path)
            subprocess.run([strip_path, '--strip-all', stripped_path], check=True)

            bv = load(stripped_path)
            dbg = self.create_debugger(bv)
            dbg.executable_path = stripped_path
            dbg.set_adapter_property('gdb.path', gdb_path)

            try:
                reason = dbg.launch_and_wait(20000)
                self.assertEqual(reason, DebugStopReason.Breakpoint)

                remote_base = dbg.get_remote_base()
                self.assertIsNotNone(remote_base)
                expected_entry = remote_base + (bv.entry_point - bv.start)
                self.assertEqual(dbg.ip, expected_entry)
            finally:
                if dbg.connected:
                    dbg.quit_and_wait()


class PtraceAdapterTests:
    """The tests for what only the PTRACE adapter does. They come on top of the ones of DebuggerAPI."""

    def create_debugger(self, bv):
        dbg = super().create_debugger(bv)

        # Debugger settings are registered lazily when the first controller is constructed
        if not hasattr(self, '_entry_settings_configured'):
            settings = Settings()
            previous_system_entry = settings.get_bool('debugger.stopAtSystemEntryPoint')
            previous_program_entry = settings.get_bool('debugger.stopAtEntryPoint')
            self.assertTrue(settings.set_bool('debugger.stopAtSystemEntryPoint', False))
            self.assertTrue(settings.set_bool('debugger.stopAtEntryPoint', True))
            self.addCleanup(settings.set_bool, 'debugger.stopAtEntryPoint', previous_program_entry)
            self.addCleanup(settings.set_bool, 'debugger.stopAtSystemEntryPoint', previous_system_entry)
            self._entry_settings_configured = True

        return dbg

    def ptrace_fixture(self):
        if self.arch != 'x86_64':
            self.skipTest('These lifecycle fixtures require a native x86-64 Linux build')
        directory = os.environ.get('PTRACE_TEST_BUILD_DIR')
        if not directory:
            self.skipTest('Set PTRACE_TEST_BUILD_DIR to the standalone ptrace test build')
        fixture = os.path.join(directory, 'progs')
        self.assertTrue(os.path.isfile(fixture), fixture)
        return fixture

    def _step_until_exit_after_marker(self, mode, expected_code=9):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = mode
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        marker = bv.get_symbols_by_name('marker')[0].address
        dbg.add_breakpoint(marker)
        self.assertEqual(dbg.go_and_wait(20000), DebugStopReason.Breakpoint)
        self.assertEqual(dbg.ip, marker)
        self.assertGreaterEqual(len(list(dbg.threads)), 2)
        for _ in range(2000):
            reason = dbg.step_into_and_wait(timeout=20000)
            if reason == DebugStopReason.ProcessExited:
                break
            self.assertIn(reason, [DebugStopReason.SingleStep, DebugStopReason.Breakpoint], f'unexpected stop {reason}')
        else:
            self.fail('the exit of the target was not reported')
        self.assertEqual(dbg.exit_code, expected_code)

    @unittest.skip('Needs the controller teardown synchronization that lands with the core change')
    def test_relaunch_after_a_target_that_exits_at_once(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'hello'
        hogs = [subprocess.Popen(['yes'], stdout=subprocess.DEVNULL) for _ in range(2 * (os.cpu_count() or 4))]
        try:
            for i in range(250):
                reason = dbg.launch_and_wait(20000)
                self.assertNotIn(reason, [DebugStopReason.InvalidStatusOrOperation, DebugStopReason.TimedOut],
                                 f'launch {i} was refused')
                self.assertEqual(dbg.go_and_wait(20000), DebugStopReason.ProcessExited)
                self.assertFalse(dbg.connected, f'the controller is still connected after the exit in cycle {i}')
        finally:
            for hog in hogs:
                hog.kill()
                hog.wait()

    @unittest.skip('Needs the controller teardown synchronization that lands with the core change')
    def test_pause_after_the_target_exited(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        for _ in range(5):
            dbg.cmd_line = 'exitleader'
            self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            pid = dbg.active_pid
            self.assertTrue(dbg.go())

            def gone():
                try:
                    return all(open(f'/proc/{pid}/task/{t}/stat').read().rsplit(')', 1)[1].split()[0] in 'ZX'
                       for t in os.listdir(f'/proc/{pid}/task'))
                except OSError:
                    return True
            deadline = time.time() + 20
            while not gone() and time.time() < deadline:
                time.sleep(0.01)
            self.assertTrue(gone(), 'the target did not exit')
            self.assertIn(dbg.pause_and_wait(10000), [DebugStopReason.ProcessExited, DebugStopReason.InvalidStatusOrOperation])
            dbg.quit_and_wait(10000)

    def test_exit_group_by_stepped_leader(self):
        self._step_until_exit_after_marker('exitleader')

    def test_exit_group_by_stepped_thread(self):
        self._step_until_exit_after_marker('exitthread')

    def test_remove_module_relative_breakpoint(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'bploop'
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        try:
            self.assertEqual(dbg.go_and_wait(20000), DebugStopReason.SignalUsr1)
            pid = dbg.active_pid
            marker = bv.get_symbols_by_name('marker')[0].address
            module = next(m for m in dbg.modules if os.path.realpath(m.name) == os.path.realpath(dbg.executable_path))
            location = ModuleNameAndOffset(module.short_name, marker - module.address)

            def raw_byte():
                with open(f'/proc/{pid}/mem', 'rb', buffering=0) as memory:
                    memory.seek(marker)
                    return memory.read(1)
            original = raw_byte()
            dbg.add_breakpoint(location)
            self.assertEqual(raw_byte(), b'\xcc')
            self.assertEqual(dbg.go_and_wait(20000), DebugStopReason.Breakpoint)
            self.assertEqual(dbg.ip, marker)
            dbg.delete_breakpoint(location)
            self.assertEqual(raw_byte(), original, 'the breakpoint byte is still in the target')
            self.assertEqual(dbg.go_and_wait(timeout=1500), DebugStopReason.TimedOut, 'the target still stops at the removed breakpoint')
            dbg.pause_and_wait(10000)
            self.assertEqual(raw_byte(), original)
        finally:
            dbg.quit_and_wait(10000)

    def test_single_step_through_system_calls(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'syscalls'
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        reasons = set()
        for _ in range(60000):
            reason = dbg.step_into_and_wait(timeout=20000)
            if reason == DebugStopReason.ProcessExited:
                break
            reasons.add(reason)
        else:
            self.fail('the target did not exit while being stepped')
        self.assertTrue(reasons <= {DebugStopReason.SingleStep, DebugStopReason.Breakpoint, DebugStopReason.SignalUsr1},
                        f'unexpected stop reasons while stepping: {reasons}')
        self.assertNotEqual(dbg.exit_code, 128 + 5, 'the target was killed by a SIGTRAP that the debugger delivered')

    @unittest.skip('Needs the controller teardown synchronization that lands with the core change')
    def test_quit_after_queued_resume_operations(self):
        # Resume operations queued behind a running Go must not run after Quit is requested.
        # Otherwise the second Go resumes the target and Quit never gets to run.
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'loop'
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        pid = dbg.active_pid
        self.assertEqual(dbg.go_and_wait(timeout=1000), DebugStopReason.TimedOut)
        self.assertEqual(dbg.step_return_and_wait(timeout=500), DebugStopReason.TimedOut)
        self.assertEqual(dbg.go_and_wait(timeout=500), DebugStopReason.TimedOut)
        started = time.time()
        dbg.quit_and_wait(10000)
        self.assertLess(time.time() - started, 5)
        deadline = time.time() + 5
        while os.path.exists(f'/proc/{pid}') and time.time() < deadline:
            try:
                with open(f'/proc/{pid}/stat') as f:
                    if f.read().rsplit(')', 1)[1].split()[0] == 'Z':
                        break
            except OSError:
                break
            time.sleep(0.05)
        self.assertFalse(os.path.exists(f'/proc/{pid}') and open(f'/proc/{pid}/stat').read().rsplit(')', 1)[1].split()[0] != 'Z',
                         'target survived quit')

    @unittest.skip('Needs the controller teardown synchronization that lands with the core change')
    def test_restart_from_blocked_output_callback(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'bploop'
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        old_pid = dbg.active_pid
        finished = threading.Event()
        outcomes = []
        entered = threading.Event()

        def callback(event):
            if event.type != DebuggerEventType.StdoutMessageEventType or entered.is_set():
                return
            entered.set()
            try:
                # The dispatcher stays inside this callback while restart must stop the
                # old target. Its engine must continue delivering internal stop/exit events.
                dbg.restart()
                deadline = time.monotonic() + 5
                while dbg.connected and dbg.active_pid == old_pid and time.monotonic() < deadline:
                    time.sleep(0.01)
                outcomes.append(not dbg.connected or dbg.active_pid != old_pid)
            finally:
                finished.set()

        handle = dbg.register_event_callback(callback, 'ptrace blocked callback restart')
        try:
            dbg.go()
            self.assertTrue(finished.wait(10), 'Restart could not progress while the public callback was blocked')
            self.assertEqual(outcomes, [True])
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if dbg.connected and dbg.active_pid != old_pid and not dbg.running:
                    break
                time.sleep(0.02)
            self.assertTrue(dbg.connected)
            self.assertNotEqual(dbg.active_pid, old_pid)
            self.assertFalse(dbg.running)
        finally:
            dbg.remove_event_callback(handle)
            dbg.quit_and_wait(10000)

    def test_simultaneous_module_breakpoints(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        dbg.cmd_line = 'multiload'
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        try:
            dbg.go_and_wait(20000)
            first = [module for module in dbg.modules if module.name.endswith('/libtest.so')]
            self.assertEqual(len(first), 1)
            self.assertGreater(dbg.load_symbols_for_module(first[0].short_name), 0)
            symbol = bv.get_symbols_by_name('libfunc')[0]
            address = symbol.address
            offset = address - first[0].address
            dbg.add_breakpoint(ModuleNameAndOffset(first[0].short_name, offset))
            dbg.go_and_wait(20000)
            copies = [module for module in dbg.modules if module.name.endswith('/libtest.so')]
            self.assertEqual(len(copies), 2)
            self.assertEqual(len({module.short_name for module in copies}), 2)
            other = next(module for module in copies if module.address != first[0].address)
            dbg.add_breakpoint(ModuleNameAndOffset(other.short_name, offset))
            hits = set()
            for _ in range(2):
                self.assertEqual(dbg.go_and_wait(20000), DebugStopReason.Breakpoint)
                hits.add(dbg.ip)
            self.assertEqual(hits, {address, other.address + offset})
        finally:
            dbg.quit_and_wait(10000)

    def test_module_breakpoint_name_roundtrip(self):
        bv = load(self.ptrace_fixture())
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(20000), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        try:
            module = next(module for module in dbg.modules if os.path.realpath(module.name) == os.path.realpath(dbg.executable_path))
            address = dbg.ip + 8
            offset = address - module.address
            with open(f'/proc/{dbg.active_pid}/mem', 'rb', buffering=0) as memory:
                def raw_byte(at=address):
                    memory.seek(at)
                    return memory.read(1)
                original = raw_byte()
                for name in (module.name, module.short_name):
                    location = ModuleNameAndOffset(name, offset)
                    survivor = address + 8
                    survivor_original = raw_byte(survivor)
                    dbg.add_breakpoint(location)
                    dbg.add_breakpoint(survivor)
                    self.assertEqual(raw_byte(), b'\xcc')
                    dbg.delete_breakpoint(location)
                    self.assertEqual(raw_byte(), original)
                    self.assertEqual(raw_byte(survivor), b'\xcc')
                    self.assertTrue(dbg.has_breakpoint(survivor))
                    dbg.delete_breakpoint(survivor)
                    self.assertEqual(raw_byte(survivor), survivor_original)
                    self.assertTrue(dbg.add_hardware_breakpoint(location, DebugBreakpointType.BNHardwareExecuteBreakpoint, 1))
                    self.assertTrue(dbg.delete_hardware_breakpoint(location, DebugBreakpointType.BNHardwareExecuteBreakpoint, 1))
        finally:
            dbg.quit_and_wait(10000)

    def set_redirects(self, dbg, bv, redirects):
        settings = dbg.adapter_settings
        self.assertIsNotNone(settings)
        self.assertTrue(settings.contains('launch.redirectFileDescriptors'))
        self.assertTrue(settings.set_string_list('launch.redirectFileDescriptors', redirects, bv,
                                                 SettingsScope.SettingsResourceScope))

    def test_redirect_stdout(self):
        fpath = name_to_fpath('helloworld', self.arch)
        expected = subprocess.run([fpath], capture_output=True, timeout=30).stdout
        self.assertTrue(expected)

        bv = load(fpath)
        dbg = self.create_debugger(bv)
        dbg.executable_path = fpath
        with tempfile.TemporaryDirectory() as temp_dir:
            out_path = os.path.join(temp_dir, 'out.txt')
            self.set_redirects(dbg, bv, ['1>' + out_path])
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            self.assertEqual(sleep_and_go(dbg), DebugStopReason.ProcessExited)
            with open(out_path, 'rb') as f:
                self.assertEqual(f.read(), expected)

    def test_redirect_stdin(self):
        fpath = name_to_fpath('cat', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        dbg.executable_path = fpath
        with tempfile.TemporaryDirectory() as temp_dir:
            in_path = os.path.join(temp_dir, 'in.txt')
            out_path = os.path.join(temp_dir, 'out.txt')
            with open(in_path, 'w') as f:
                f.write('read from a file\n')
            self.set_redirects(dbg, bv, ['0<' + in_path, '1>' + out_path])
            self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
            self.assertEqual(sleep_and_go(dbg), DebugStopReason.ProcessExited)
            with open(out_path) as f:
                self.assertEqual(f.read(), 'read from a file\n')

    def test_redirect_bad_file(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        dbg.executable_path = fpath
        self.set_redirects(dbg, bv, ['0</nonexistent/directory/file'])
        self.assertIn(dbg.launch_and_wait(), [DebugStopReason.InternalError])

    def test_detach_lets_the_target_run(self):
        fpath = name_to_fpath('helloworld_loop', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        pid = dbg.active_pid
        self.assertGreater(pid, 0)
        try:
            dbg.go()
            time.sleep(1)
            dbg.pause_and_wait()
            dbg.detach_and_wait()
            time.sleep(0.5)

            with open(f'/proc/{pid}/status') as f:
                state = [line for line in f if line.startswith('State:')][0].split()[1]
            # Not stopped by the tracing, and not a zombie either
            self.assertNotIn(state, ['t', 'T', 'Z'])
        finally:
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                pass

    def wait_until_stopped(self, dbg, timeout=10):
        deadline = time.monotonic() + timeout
        while dbg.running and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(dbg.running)

    def test_backend_syscall_commands(self):
        fpath = name_to_fpath('helloworld', self.arch)
        bv = load(fpath)
        dbg = self.create_debugger(bv)
        self.assertNotIn(dbg.launch_and_wait(), [DebugStopReason.ProcessExited, DebugStopReason.InternalError])
        try:
            self.assertIn('syscall-info', dbg.execute_backend_command('help'))
            # Stopped at the entry point, and not at a system call
            self.assertIn('not stopped at a system call', dbg.execute_backend_command('syscall-info'))

            # Run to a system call and back out of it: an entry, and then the exit of the same call
            dbg.execute_backend_command('syscall')
            self.wait_until_stopped(dbg)
            self.assertIn('system call entry', dbg.execute_backend_command('syscall-info'))
            call = dbg.get_adapter_property('syscall')
            self.assertEqual(call['op'], 'entry')
            self.assertEqual(len(call['args']), 6)
            dbg.execute_backend_command('syscall')
            self.wait_until_stopped(dbg)
            self.assertIn('system call exit', dbg.execute_backend_command('syscall-info'))
            self.assertEqual(dbg.get_adapter_property('syscall')['op'], 'exit')

            # sysemu stops at an entry and never at an exit, because the call is not made
            dbg.execute_backend_command('sysemu')
            self.wait_until_stopped(dbg)
            self.assertEqual(dbg.get_adapter_property('syscall')['op'], 'entry')

            self.assertIn('unknown command', dbg.execute_backend_command('no-such-command'))
        finally:
            dbg.quit_and_wait()

    def test_stripped_pie_entry_point(self):
        strip_path = shutil.which('strip')
        if strip_path is None:
            self.skipTest('strip is not installed')

        source_path = name_to_fpath('helloworld_pie', self.arch)
        if not os.path.exists(source_path):
            self.skipTest('PIE test binary not built')

        with tempfile.TemporaryDirectory() as temp_dir:
            stripped_path = os.path.join(temp_dir, 'helloworld_pie_stripped')
            shutil.copy2(source_path, stripped_path)
            subprocess.run([strip_path, '--strip-all', stripped_path], check=True)

            bv = load(stripped_path)
            dbg = self.create_debugger(bv)
            dbg.executable_path = stripped_path

            try:
                reason = dbg.launch_and_wait(20000)
                self.assertEqual(reason, DebugStopReason.Breakpoint)

                remote_base = dbg.get_remote_base()
                self.assertIsNotNone(remote_base)
                self.assertEqual(dbg.ip, remote_base + (bv.entry_point - bv.start))
            finally:
                if dbg.connected:
                    dbg.quit_and_wait()


@unittest.skipUnless(platform.system() == 'Linux', 'The PTRACE adapter only works on Linux')
@unittest.skipIf(platform.machine() in ['arm64', 'aarch64'], 'The PTRACE adapter only supports x86 and x86_64')
class PtraceLinuxx64Test(PtraceAdapterTests, DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86_64'
        self.adapter_type = 'ptrace_x86/64'


@unittest.skipUnless(platform.system() == 'Linux', 'The PTRACE adapter only works on Linux')
@unittest.skipIf(platform.machine() in ['arm64', 'aarch64'], 'The PTRACE adapter only supports x86 and x86_64')
class PtraceLinuxx86Test(PtraceAdapterTests, DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86'
        self.adapter_type = 'ptrace_x86/64'


@unittest.skipIf(platform.machine() not in ['arm64', 'aarch64'], "Only run arm64 tests on arm Mac or Linux")
class DebuggerArm64Test(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'arm64'
        # Use LLDB on macOS/Linux, DbgEng on Windows
        if platform.system() in ['Darwin', 'Linux']:
            self.adapter_type = 'LLDB'
        else:
            self.adapter_type = 'DBGENG'


@unittest.skipIf(platform.system() == 'Linux' and platform.machine() in ['arm64', 'aarch64'], 'x86 tests not supported on arm64 macOS or Linux')
class Debuggerx64Test(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86_64'
        # Use LLDB on macOS/Linux, DbgEng on Windows
        if platform.system() in ['Darwin', 'Linux']:
            self.adapter_type = 'LLDB'
        else:
            self.adapter_type = 'DBGENG'


@unittest.skipIf(platform.machine() in ['arm64', 'aarch64'], 'x86 tests not supported on macOS or arm64 Linux')
class Debuggerx86Test(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86'
        # Use LLDB on macOS/Linux, DbgEng on Windows
        if platform.system() in ['Darwin', 'Linux']:
            self.adapter_type = 'LLDB'
        else:
            self.adapter_type = 'DBGENG'


# Windows Native Adapter Tests - only run on Windows
@unittest.skipUnless(platform.system() == 'Windows', 'Windows Native adapter only works on Windows')
@unittest.skipIf(platform.system() == 'Linux' and platform.machine() in ['arm64', 'aarch64'], 'x86 tests not supported on arm64 Linux')
class WindowsNativex64Test(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86_64'
        self.adapter_type = 'WINDOWS_NATIVE'


@unittest.skipUnless(platform.system() == 'Windows', 'Windows Native adapter only works on Windows')
@unittest.skipIf(platform.machine() in ['arm64', 'aarch64'], 'x86 tests not supported on arm64')
class WindowsNativex86Test(DebuggerAPI):
    def setUp(self) -> None:
        self.arch = 'x86'
        self.adapter_type = 'WINDOWS_NATIVE'


def filter_test_suite(suite, keyword):
    result = unittest.TestSuite()
    for child in suite._tests:
        if type(child) == unittest.suite.TestSuite:
            result.addTest(filter_test_suite(child, keyword))
        elif keyword.lower() in child._testMethodName.lower():
            result.addTest(child)
    return result


def main():
    test_keyword = None
    if len(sys.argv) > 1:
        test_keyword = sys.argv[1]

    runner = unittest.TextTestRunner(verbosity=2)
    # Hack way to load the tests from the current file
    test_suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    # if test keyword supplied, filter
    if test_keyword:
        test_suite = filter_test_suite(test_suite, test_keyword)

    sys.exit(0 if runner.run(test_suite).wasSuccessful() else 1)


if __name__ == "__main__":
    main()
