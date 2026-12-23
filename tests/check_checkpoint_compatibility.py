"""Exercise both CLI versions against a new synthetic directory on hosted CI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path("skills/colossus/scripts/portable_survey.py")
PREVIOUS = Path("previous-survey") / SCRIPT


class CheckpointCompatibility(unittest.TestCase):
    def test_bidirectional_resume_and_compare(self):
        folder = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"])).resolve()
        root = folder / "fixture with spaces"
        root.mkdir()
        for name in ("caf\u00e9.txt", "two words.txt", "third.txt"):
            (root / name).write_bytes(b"fixture")

        def run(script, output, expected, *args):
            proc = subprocess.run(
                [sys.executable, "-B", str(script), "--root", str(root),
                 "--output", str(output), "--seconds", "30", *args],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, expected, proc.stderr)
            self.assertIn("\n  ", proc.stdout)
            data = output.read_text(encoding="utf8")
            state = json.loads(data)
            self.assertEqual(state["version"], 3)
            if script == SCRIPT:
                self.assertEqual(data, json.dumps(state, separators=(",", ":")))
                self.assertLess(len(data), len(json.dumps(state, indent=2)))
            else:
                self.assertIn("\n  ", data)
            return json.loads(proc.stdout)

        for index, (writer, reader) in enumerate(((PREVIOUS, SCRIPT), (SCRIPT, PREVIOUS))):
            partial = folder / f"partial-{index}.json"
            before = folder / f"before-{index}.json"
            after = folder / f"after-{index}.json"
            self.assertFalse(run(writer, partial, 2, "--batch-entries", "2")["complete"])
            original = partial.read_bytes()
            resumed = run(reader, before, 0, "--resume", str(partial))
            self.assertEqual(partial.read_bytes(), original)
            self.assertTrue(resumed["complete"])
            self.assertEqual(resumed["logical_bytes"], 21)
            compared = run(writer, after, 0, "--before", str(before))
            self.assertEqual(compared["comparison"]["observed_net_allocation_reduction_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
