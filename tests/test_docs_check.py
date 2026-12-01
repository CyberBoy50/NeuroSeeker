"""Tests for docs-check (README vs --help drift detection)."""

import tempfile
import unittest
from pathlib import Path

from neuroseeker.docs_check import check_docs, extract_example_commands

GOOD_README = """# NeuroSeeker

```bash
python3 -m neuroseeker estimate --mode host --targets 2 --model gpt-4o-mini
python3 -m neuroseeker recon --target localhost --mode black-box
python3 -m neuroseeker docs-check --readme README.md
```
"""

BAD_README = """# NeuroSeeker

```bash
python3 -m neuroseeker estimate --mode host --bogus-flag 3
python3 -m neuroseeker frobnicate --target localhost
```
"""

FAKE_HELP = {
    "": "usage: neuroseeker",
    "recon": "usage: neuroseeker recon --target --scope --authorized --mode --intent --live --headers-file --config-file --output",
    "scan": "usage: neuroseeker scan --target --mode --model --max-cost --dry-run --out-dir",
    "verify": "usage: neuroseeker verify --findings --release --checksums --output",
    "estimate": "usage: neuroseeker estimate --mode --targets --model --max-cost --output",
    "docs-check": "usage: neuroseeker docs-check --readme",
    "report": "usage: neuroseeker report --findings --mode --scope-targets --out-dir",
}


class TestDocsCheck(unittest.TestCase):
    def _readme(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(lambda: Path(f.name).unlink(missing_ok=True))
        return f.name

    def test_extract_commands(self):
        cmds = extract_example_commands(GOOD_README)
        self.assertEqual(len(cmds), 3)
        self.assertTrue(all(c.startswith("python3 -m neuroseeker") for c in cmds))

    def test_extract_ignores_non_neuroseeker_lines(self):
        cmds = extract_example_commands("```bash\ndocker build -t x .\n```\n")
        self.assertEqual(cmds, [])

    def test_good_readme_has_no_drift(self):
        result = check_docs(self._readme(GOOD_README), cli_help=FAKE_HELP)
        self.assertEqual(result["drift"], [])
        self.assertEqual(len(result["ok"]), 3)

    def test_bad_flag_reported_as_drift(self):
        result = check_docs(self._readme(BAD_README), cli_help=FAKE_HELP)
        self.assertEqual(len(result["drift"]), 2)
        self.assertTrue(any("bogus-flag" in d for d in result["drift"]))
        self.assertTrue(any("frobnicate" in d for d in result["drift"]))

    def test_missing_readme_raises(self):
        with self.assertRaises(FileNotFoundError):
            check_docs("/tmp/no-such-readme-neuroseeker.md", cli_help=FAKE_HELP)


if __name__ == "__main__":
    unittest.main()
