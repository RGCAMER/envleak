import os
import subprocess
import tempfile
import unittest

from envleak.scan import dedupe, scan_file, scan_history, scan_staged, scan_text, scan_tree

GITHUB = "ghp_" + "a1" * 20
AWS = "AKIA" + "Z7XQ4RT9LMN2P5VW"
STRIPE = "sk_live_" + "b2" * 12
RANDOM = "a8Fk2LmQ9zXp4Rt7W1"


def rules(findings):
    return [finding.rule for finding in findings]


class ScanTextTest(unittest.TestCase):
    def test_github_token(self):
        findings = scan_text(f"TOKEN={GITHUB}\n", "app.py")
        self.assertIn("EL002", rules(findings))
        self.assertEqual(findings[0].line, 1)

    def test_aws_key(self):
        self.assertIn("EL001", rules(scan_text(f"key: {AWS}", "a.py")))

    def test_stripe_key(self):
        self.assertIn("EL005", rules(scan_text(f"stripe = '{STRIPE}'", "a.py")))

    def test_private_key_block(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"
        self.assertIn("EL008", rules(scan_text(text, "id_rsa")))

    def test_entropy_assignment(self):
        self.assertIn("EL100", rules(scan_text(f'API_KEY = "{RANDOM}"', "a.py")))

    def test_placeholder_skipped(self):
        self.assertEqual(scan_text('API_KEY = "${API_KEY}"', "a.py"), [])

    def test_no_duplicate_same_secret(self):
        findings = scan_text(f"{GITHUB}\n{GITHUB}\n", "a.py")
        self.assertEqual(len(findings), 1)

    def test_fingerprint_is_stable(self):
        first = scan_text(GITHUB, "a.py")[0].fingerprint
        second = scan_text(GITHUB, "a.py")[0].fingerprint
        self.assertEqual(first, second)
        self.assertNotEqual(first, scan_text(GITHUB, "b.py")[0].fingerprint)


class ScanTreeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_finds_secret_in_tree(self):
        self.write("app/config.py", f"TOKEN = '{GITHUB}'\n")
        self.write("README.md", "# hello\n")
        self.assertEqual(len(scan_tree(self.tmp.name)), 1)

    def test_respects_gitignore(self):
        self.write(".gitignore", "fixtures/\n")
        self.write("fixtures/keys.txt", GITHUB)
        self.assertEqual(scan_tree(self.tmp.name), [])

    def test_skips_binary(self):
        path = os.path.join(self.tmp.name, "blob.bin")
        with open(path, "wb") as handle:
            handle.write(b"\x00\x01" + GITHUB.encode())
        self.assertEqual(scan_file(path), [])

    def test_reports_relative_paths(self):
        self.write("src/x.py", GITHUB)
        findings = scan_tree(self.tmp.name)
        self.assertEqual(findings[0].path, "src/x.py")


class GitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")

    def git(self, *args):
        return subprocess.run(["git"] + list(args), cwd=self.tmp.name, check=True, stdout=subprocess.PIPE)

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_staged_scan(self):
        self.write("clean.py", "print('hi')\n")
        self.git("add", ".")
        self.assertEqual(scan_staged(self.tmp.name), [])
        self.write("leak.py", f"TOKEN = '{GITHUB}'\n")
        self.git("add", "leak.py")
        findings = scan_staged(self.tmp.name)
        self.assertIn("leak.py", [finding.path for finding in findings])

    def test_history_scan_finds_deleted_secret(self):
        self.write("old.py", f"TOKEN = '{GITHUB}'\n")
        self.git("add", ".")
        self.git("commit", "-qm", "add secret")
        os.unlink(os.path.join(self.tmp.name, "old.py"))
        self.git("add", "-A")
        self.git("commit", "-qm", "remove secret")
        findings = scan_history(self.tmp.name)
        self.assertTrue(any(finding.path == "old.py" and finding.rule == "EL002" for finding in findings))
        self.assertTrue(all(finding.commit for finding in findings))


class DedupeTest(unittest.TestCase):
    def test_same_finding_twice(self):
        findings = scan_text(GITHUB, "a.py") + scan_text(GITHUB, "a.py")
        self.assertEqual(len(dedupe(findings)), 1)


if __name__ == "__main__":
    unittest.main()
