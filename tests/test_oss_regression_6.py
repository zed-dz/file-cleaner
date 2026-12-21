import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import file_cleaner as fc


class RestoreOutput(unittest.TestCase):
    def test_dry_run_reports_files_still_in_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            for name, size in (("a", 512), ("b", 1024)):
                (data / name).write_bytes(b"x" * size)
                (data / (name + ".copy")).write_bytes(b"x" * size)

            report = str(Path(tmp) / "report.json")
            held = Path(tmp) / "held"
            with redirect_stdout(io.StringIO()):
                fc.main(["scan", str(data), "--report", report])
                fc.main(["delete", "--report", report, "--quarantine", str(held), "--apply"])

            # A new file blocks one restore, but its quarantined copy still takes space.
            (data / "a.copy").write_bytes(b"new")
            with redirect_stdout(io.StringIO()) as out:
                fc.main(["restore", "--from", str(held)])

            assert "Quarantine: 2 files (1.5 KB)" in out.getvalue()
            self.assertFalse((data / "b.copy").exists())
