import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from secret_sweeper import main, scan_files, scan_history, scan_text

# Built at run time so this file never holds a key-shaped string itself.
GITHUB = "gh" + "p_" + "a1B2" * 9
GOOGLE = "AI" + "za" + "x" * 35
AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
HUGGINGFACE = "hf" + "_" + "aB" * 17
NPM = "npm" + "_" + "aB" * 18
GITLAB = "glpat-" + "aB" * 10



def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   cwd=root, check=True, capture_output=True)


class SecretSweeper(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q")

    def test_finds_and_masks(self):
        hits = list(scan_text(f"token = '{GITHUB}'\nkey={GOOGLE}\n"))
        self.assertEqual([(n, name) for n, name, _ in hits], [(1, "GitHub token"), (2, "Google API key")])
        self.assertNotIn(GITHUB, str(hits))
        self.assertEqual(hits[0][2], GITHUB[:6] + "...")

    def test_private_key_and_aws(self):
        text = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + AWS
        self.assertEqual([name for _, name, _ in scan_text(text)], ["Private key", "AWS access key"])

    def test_huggingface_token(self):
        hits = list(scan_text(f"HF_TOKEN = '{HUGGINGFACE}'\n"))
        self.assertEqual(hits, [(1, "Hugging Face token", HUGGINGFACE[:6] + "...")])
        self.assertNotIn(HUGGINGFACE, str(hits))
        self.assertEqual(list(scan_text("hf" + "_" + "aB" * 16)), [])

    def test_npm_token(self):
        hits = list(scan_text(f"NPM_TOKEN = '{NPM}'\n"))
        self.assertEqual(hits, [(1, "npm token", NPM[:6] + "...")])
        self.assertNotIn(NPM, str(hits))
        self.assertEqual(list(scan_text("npm" + "_" + "aB" * 17)), [])
    
    def test_gitlab_token(self):
        hits = list(scan_text(f"GITLAB_TOKEN = '{GITLAB}'\n"))
        self.assertEqual(hits, [(1, "GitLab personal access token", GITLAB[:6] + "...")])
        self.assertNotIn(GITLAB, str(hits))
        self.assertEqual(list(scan_text("glpat-" + "aB" * 9)), [])

    def test_anthropic_key_reported_once(self):
        hits = list(scan_text("sk" + "-ant-" + "a1B2c3" * 6))
        self.assertEqual([name for _, name, _ in hits], ["Anthropic key"])

    def test_clean_text_and_ignore_comment(self):
        self.assertEqual(list(scan_text("sk-short\nhello = 'world'\n")), [])
        self.assertEqual(list(scan_text(f"{GITHUB}  # secret-sweeper: ignore")), [])

    def test_only_tracked_files(self):
        (self.root / "app.py").write_text(f"KEY = '{GOOGLE}'\n")
        (self.root / "notes.txt").write_text(GITHUB)
        git(self.root, "add", "app.py")
        self.assertEqual(scan_files(self.root), ["app.py:1  Google API key  AIzaxx..."])

    def test_history_finds_deleted_secret(self):
        f = self.root / "config.py"
        f.write_text(f"TOKEN = '{GITHUB}'\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "add config")
        f.write_text("TOKEN = os.environ['TOKEN']\n")
        git(self.root, "commit", "-qam", "remove token")
        self.assertEqual(scan_files(self.root), [])
        history = scan_history(self.root)
        self.assertEqual(len(history), 1)
        self.assertIn("config.py  GitHub token", history[0])

    def test_exit_code(self):
        self.assertFalse(main([str(self.root)]))
        (self.root / "a.py").write_text(AWS)
        git(self.root, "add", ".")
        self.assertTrue(main([str(self.root)]))

    def test_json_output_is_valid_and_masked(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertFalse(main([str(self.root), "--json"]))
        self.assertEqual(json.loads(buf.getvalue()), [])

        (self.root / "a.py").write_text(f"KEY = '{AWS}'\n")
        git(self.root, "add", "a.py")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertTrue(main([str(self.root), "--json"]))
        data = json.loads(buf.getvalue())
        self.assertEqual(data, [{"file": "a.py", "line": 1, "rule": "AWS access key", "value": AWS[:6] + "..."}])
        self.assertNotIn(AWS, buf.getvalue())

    def test_json_history_file_name_with_double_space(self):
        (self.root / "odd  name.py").write_text(AWS)
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "x")
        buf = io.StringIO()
        with redirect_stdout(buf):
            main([str(self.root), "--json", "--history"])
        self.assertEqual({(r["file"], r["rule"]) for r in json.loads(buf.getvalue())},
                         {("odd  name.py", "AWS access key")})


if __name__ == "__main__":
    unittest.main()
