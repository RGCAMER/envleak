import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout

from envleak.cli import main

GITHUB = "ghp_" + "c3" * 20


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(argv)
        return code, buffer.getvalue()

    def test_clean_tree(self):
        self.write("app.py", "print('hello')\n")
        code, output = self.run_cli([self.tmp.name])
        self.assertEqual(code, 0)
        self.assertIn("clean", output)

    def test_leak_fails(self):
        self.write("config.py", f"TOKEN = '{GITHUB}'\n")
        code, output = self.run_cli([self.tmp.name])
        self.assertEqual(code, 1)
        self.assertIn("EL002", output)
        self.assertNotIn(GITHUB, output)

    def test_fail_on_never(self):
        self.write("config.py", GITHUB)
        self.assertEqual(self.run_cli([self.tmp.name, "--fail-on", "never"])[0], 0)

    def test_json_output(self):
        self.write("config.py", GITHUB)
        code, output = self.run_cli([self.tmp.name, "--json"])
        payload = json.loads(output)
        self.assertEqual(payload["tool"], "envleak")
        self.assertEqual(payload["counts"]["error"], 1)
        self.assertNotIn(GITHUB, output)
        self.assertEqual(code, 1)

    def test_sarif_output(self):
        self.write("config.py", GITHUB)
        _, output = self.run_cli([self.tmp.name, "--sarif"])
        payload = json.loads(output)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "EL002")

    def test_baseline_round_trip(self):
        self.write("config.py", GITHUB)
        baseline_path = os.path.join(self.tmp.name, ".envleakignore")
        code, _ = self.run_cli([self.tmp.name, "--baseline", baseline_path, "--update-baseline"])
        self.assertEqual(code, 0)
        code, output = self.run_cli([self.tmp.name, "--baseline", baseline_path])
        self.assertEqual(code, 0)
        self.assertIn("suppressed", output)
        self.write("new.py", GITHUB.replace("c3", "d4"))
        self.assertEqual(self.run_cli([self.tmp.name, "--baseline", baseline_path])[0], 1)

    def test_list_rules(self):
        code, output = self.run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("EL002", output)

    def test_missing_path(self):
        self.assertEqual(self.run_cli([os.path.join(self.tmp.name, "nope")])[0], 2)

    def test_hook_install_and_uninstall(self):
        subprocess.run(["git", "init", "-q"], cwd=self.tmp.name, check=True)
        code, output = self.run_cli(["hook", "install", "--root", self.tmp.name])
        self.assertEqual(code, 0, output)
        self.assertIn("installed", output)
        hook_path = os.path.join(self.tmp.name, ".git", "hooks", "pre-commit")
        self.assertTrue(os.access(hook_path, os.X_OK))
        self.assertEqual(self.run_cli(["hook", "status", "--root", self.tmp.name])[1].strip(), "envleak: installed")
        self.assertEqual(self.run_cli(["hook", "uninstall", "--root", self.tmp.name])[0], 0)
        self.assertFalse(os.path.exists(hook_path))

    def test_hook_outside_git_repo(self):
        self.assertEqual(self.run_cli(["hook", "install", "--root", self.tmp.name])[0], 2)


if __name__ == "__main__":
    unittest.main()
