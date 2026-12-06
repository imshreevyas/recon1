import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from recondeck import tooling


class ToolingTests(unittest.TestCase):
    def test_scan_cancellation_stops_owned_child_process_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            ready = Path(folder) / "child-ready"
            marker = Path(folder) / "child-survived"
            child = "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(5); pathlib.Path(sys.argv[2]).write_text('alive')"
            parent = "import os,subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3]]); " \
                     "while_not_ready=True\nwhile not os.path.exists(sys.argv[2]): time.sleep(.01)\ntime.sleep(20)"
            event = threading.Event(); tooling.bind_scan_cancel_event(event)
            timer = threading.Timer(.45, event.set); timer.start()
            started = time.monotonic()
            try:
                with self.assertRaises(tooling.ScanCancelled):
                    tooling._run([sys.executable, "-c", parent, child, str(ready), str(marker)], timeout=8, max_output_bytes=1024)
            finally:
                timer.join(); tooling.bind_scan_cancel_event(None)
            self.assertLess(time.monotonic() - started, 5)
            self.assertTrue(ready.exists())
            time.sleep(5.2)
            self.assertFalse(marker.exists(), "the child process continued after scan cancellation")

    def test_normal_output_and_stdin_are_captured(self):
        script = "import sys; value=sys.stdin.read(); print('out:'+value); print('diagnostic', file=sys.stderr)"
        result = tooling._run([sys.executable, "-c", script], input_text="input", max_output_bytes=1024)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "out:input\n")
        self.assertEqual(result.stderr, "diagnostic\n")
        self.assertFalse(result.output_truncated)

    def test_oversized_output_is_bounded_and_explicitly_truncated(self):
        script = "import sys;\nwhile True:\n sys.stdout.write('x'*65536); sys.stdout.flush()"
        result = tooling._run([sys.executable, "-c", script], timeout=4, max_output_bytes=4096)
        self.assertTrue(result.output_truncated)
        self.assertLessEqual(len(result.stdout.encode()), 4096)

    def test_timeout_raises_with_bounded_partial_output(self):
        script = "import sys,time; print('started', flush=True); time.sleep(10)"
        with self.assertRaises(subprocess.TimeoutExpired) as timeout:
            tooling._run([sys.executable, "-c", script], timeout=0.25, max_output_bytes=1024)
        self.assertIn("started", timeout.exception.output)
        self.assertFalse(timeout.exception.output_truncated)

    def test_nonzero_exit_preserves_bounded_diagnostics(self):
        result = tooling._run([sys.executable, "-c", "import sys; print('failure', file=sys.stderr); sys.exit(7)"],
                              max_output_bytes=1024)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stderr, "failure\n")

    def test_timeout_cleans_up_child_process_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            ready = Path(folder) / "child-ready"
            marker = Path(folder) / "child-survived"
            child = "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(1.4); pathlib.Path(sys.argv[2]).write_text('alive')"
            parent = "import os,subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3]]); " \
                     "while_not_ready=True\nwhile not os.path.exists(sys.argv[2]): time.sleep(.01)\ntime.sleep(20)"
            with self.assertRaises(subprocess.TimeoutExpired):
                tooling._run([sys.executable, "-c", parent, child, str(ready), str(marker)], timeout=0.6, max_output_bytes=1024)
            time.sleep(1.6)
            self.assertTrue(ready.exists())
            self.assertFalse(marker.exists(), "the child process continued after its parent timed out")

    @unittest.skipIf(tooling.os.name == "nt", "POSIX process groups only")
    def test_posix_cleanup_sends_final_group_signal_before_reaping(self):
        events = []

        class Process:
            pid = 12345

            def wait(self, timeout=None):
                events.append(("wait", timeout))

        def record_signal(pgid, sig):
            events.append(("signal", pgid, sig))

        with patch("recondeck.tooling.os.killpg", side_effect=record_signal), \
             patch("recondeck.tooling.time.sleep", side_effect=lambda seconds: events.append(("sleep", seconds))):
            tooling._terminate_process_tree(Process())

        self.assertEqual(events, [
            ("signal", 12345, tooling.signal.SIGTERM),
            ("sleep", 0.25),
            ("signal", 12345, tooling.signal.SIGKILL),
        ])

    def test_output_limit_cleans_up_child_process_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            ready = Path(folder) / "child-ready"
            marker = Path(folder) / "child-survived"
            child = "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(.9); pathlib.Path(sys.argv[2]).write_text('alive')"
            parent = "import os,subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3]]); " \
                     "while_not_ready=True\nwhile not os.path.exists(sys.argv[2]): time.sleep(.01)\nsys.stdout.write('x'*100000); sys.stdout.flush(); time.sleep(20)"
            result = tooling._run([sys.executable, "-c", parent, child, str(ready), str(marker)],
                                  timeout=5, max_output_bytes=1024)
            time.sleep(1.1)
            self.assertTrue(result.output_truncated)
            self.assertTrue(ready.exists())
            self.assertFalse(marker.exists(), "the child process continued after output exceeded the cap")

    @patch("recondeck.tooling._run")
    @patch("recondeck.tooling._valid_binary", return_value="mock-tool")
    def test_run_tool_reports_output_limit_as_a_distinct_status(self, _binary, run):
        result = tooling.BoundedCompletedProcess(["mock-tool"], -9, "bounded", "", output_truncated=True)
        run.return_value = result
        observed = tooling.run_tool("subfinder", ["-silent"])
        self.assertEqual(observed["status"], "truncated")
        self.assertTrue(observed["output_truncated"])
        self.assertIn("process tree was terminated", observed["error"])


if __name__ == "__main__":
    unittest.main()
