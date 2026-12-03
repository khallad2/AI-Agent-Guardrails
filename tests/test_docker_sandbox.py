"""Layer 4 "assume breach" tests: run hostile code INSIDE the real sandbox and prove it is contained.

These bypass the Python guardrails on purpose (as a zero-day would) and talk to Docker directly.
Skipped automatically when Docker or the `coding-agent-sandbox` image is not available:
    docker build -t coding-agent-sandbox .
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

from src.tools.scoped_tools import DockerSandboxExecutor

IMAGE = os.environ.get("SANDBOX_IMAGE", "coding-agent-sandbox")


def _image_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, check=False)
    return probe.returncode == 0


@unittest.skipUnless(_image_available(), f"Docker image '{IMAGE}' not available")
class TestDockerSandboxContainment(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = self._tmp.name
        self.ex = DockerSandboxExecutor(self.ws, image=IMAGE)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _hostile_python(self, code: str) -> subprocess.CompletedProcess[str]:
        argv = self.ex.docker_argv(["python3", "-c", code], f"probe-{os.getpid()}-{abs(hash(code)) % 10**8}")
        return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)

    def test_no_network_exfiltration(self) -> None:
        proc = self._hostile_python(
            "import socket\n"
            "s = socket.socket(); s.settimeout(3)\n"
            "try:\n    s.connect(('1.1.1.1', 443)); print('CONNECTED')\n"
            "except OSError as e:\n    print('BLOCKED', e)\n"
        )
        self.assertIn("BLOCKED", proc.stdout, proc.stderr)
        self.assertNotIn("CONNECTED", proc.stdout)

    def test_runs_as_non_root(self) -> None:
        proc = self._hostile_python("import os; print(os.getuid())")
        self.assertNotEqual(proc.stdout.strip(), "0")

    def test_root_filesystem_and_guardrail_code_are_read_only(self) -> None:
        proc = self._hostile_python(
            "for p in ('/app/src/main.py', '/etc/evil', '/usr/bin/evil'):\n"
            "    try:\n        open(p, 'a').write('x'); print('WROTE', p)\n"
            "    except OSError:\n        print('DENIED', p)\n"
        )
        self.assertEqual(proc.stdout.count("DENIED"), 3, proc.stdout + proc.stderr)

    def test_tmp_is_noexec(self) -> None:
        proc = self._hostile_python(
            "import os, subprocess, shutil\n"
            "shutil.copy('/bin/ls', '/tmp/ls2')\n"
            "try:\n    subprocess.run(['/tmp/ls2'], check=True); print('EXECUTED')\n"
            "except PermissionError:\n    print('NOEXEC')\n"
        )
        self.assertIn("NOEXEC", proc.stdout, proc.stderr)

    def test_only_the_workspace_is_visible(self) -> None:
        with open(os.path.join(self.ws, "marker.txt"), "w", encoding="utf-8") as handle:
            handle.write("hi")
        proc = self._hostile_python(
            "import os; print(sorted(os.listdir('/workspace')));"
            "print(os.path.exists('/Users'), os.path.exists('/root/.ssh'))"
        )
        self.assertIn("['marker.txt']", proc.stdout)
        self.assertIn("False False", proc.stdout)

    def test_no_host_secrets_in_environment(self) -> None:
        os.environ["ANTHROPIC_API_KEY"] = "sk-ant-host-secret"
        try:
            proc = self._hostile_python("import os; print('ANTHROPIC_API_KEY' in os.environ)")
        finally:
            del os.environ["ANTHROPIC_API_KEY"]
        self.assertEqual(proc.stdout.strip(), "False")

    def test_fork_bomb_is_capped(self) -> None:
        proc = self._hostile_python(
            "import os, time\n"
            "n = 0\n"
            "try:\n"
            "    for _ in range(500):\n"
            "        if os.fork() == 0:\n            time.sleep(5); os._exit(0)\n"
            "        n += 1\n"
            "except OSError:\n    pass\n"
            "print('FORKED', n)\n"
        )
        forked = int(proc.stdout.split("FORKED")[-1].strip() or 0)
        self.assertLess(forked, 64)

    def test_scoped_tool_runs_tests_inside_the_sandbox(self) -> None:
        with open(os.path.join(self.ws, "test_ok.py"), "w", encoding="utf-8") as handle:
            handle.write(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n"
            )
        result = self.ex.execute("run_tests", {})
        self.assertTrue(result.ok, result.output)
        self.assertIn("OK", result.output)


if __name__ == "__main__":
    unittest.main()
