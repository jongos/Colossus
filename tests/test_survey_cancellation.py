"""Cancellation must retain a resumable checkpoint, including root validation."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "skills/colossus/scripts/portable_survey.py"
spec = importlib.util.spec_from_file_location("survey_cancel", source)
survey = importlib.util.module_from_spec(spec)
spec.loader.exec_module(survey)


class ResumeCancellation(unittest.TestCase):
    def test_resume_root_interrupt_saves_and_resumes(self):
        # All data is disposable synthetic CI data; retain it for runner disposal.
        fixture = Path(tempfile.mkdtemp(prefix="colossus-resume-cancel-")).resolve()
        root = fixture / "root"
        root.mkdir()
        (root / "a").write_bytes(b"synthetic")
        state = survey.run(survey.start([str(root)]), budget=1, seconds=30)
        with patch.object(survey.os, "scandir", side_effect=KeyboardInterrupt):
            resumed = survey.run(state, seconds=30)
        self.assertIs(resumed, state)
        self.assertEqual(state["stop_reason"], "cancelled")
        self.assertFalse(survey.summarize(state)["complete"])
        output = fixture / "cancelled.json"
        survey.save_new(str(output), state)
        loaded = survey.load(str(output), [str(root)])
        survey.run(loaded, seconds=30)
        self.assertTrue(survey.summarize(loaded)["complete"], loaded)
        self.assertEqual((root / "a").read_bytes(), b"synthetic")


if __name__ == "__main__":
    unittest.main()
