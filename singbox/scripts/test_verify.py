import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "singbox" / "scripts"))
import verify


class SingBoxArtifactVerificationTests(unittest.TestCase):
    def _make_artifacts(self, root: Path):
        (root / "sample.json").write_text(
            json.dumps({"version": 4, "rules": [{"domain": ["example.com"]}]}),
            encoding="utf-8",
        )
        (root / "sample.srs").write_bytes(b"compiled-rule-set")

    def test_verifies_json_and_decompiled_srs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_artifacts(root)

            def decompile(command, **kwargs):
                target = Path(command[command.index("--output") + 1])
                target.write_text(
                    json.dumps({"version": 4, "rules": [{"domain": ["example.com"]}]}),
                    encoding="utf-8",
                )
                return SimpleNamespace(returncode=0, stderr="")

            with patch("verify.subprocess.run", side_effect=decompile):
                self.assertEqual(verify.verify(root), 0)

    def test_accepts_canonical_version_three_from_srs_decompile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_artifacts(root)

            def decompile(command, **kwargs):
                target = Path(command[command.index("--output") + 1])
                target.write_text(
                    json.dumps({"version": 3, "rules": [{"domain": ["example.com"]}]}),
                    encoding="utf-8",
                )
                return SimpleNamespace(returncode=0, stderr="")

            with patch("verify.subprocess.run", side_effect=decompile):
                self.assertEqual(verify.verify(root), 0)

    def test_accepts_optimized_version_two_from_srs_decompile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_artifacts(root)

            def decompile(command, **kwargs):
                target = Path(command[command.index("--output") + 1])
                target.write_text(
                    json.dumps({"version": 2, "rules": [{"domain": ["example.com"]}]}),
                    encoding="utf-8",
                )
                return SimpleNamespace(returncode=0, stderr="")

            with patch("verify.subprocess.run", side_effect=decompile):
                self.assertEqual(verify.verify(root), 0)

    def test_rejects_unsupported_version_one_from_srs_decompile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_artifacts(root)

            def decompile(command, **kwargs):
                target = Path(command[command.index("--output") + 1])
                target.write_text(
                    json.dumps({"version": 1, "rules": [{"domain": ["example.com"]}]}),
                    encoding="utf-8",
                )
                return SimpleNamespace(returncode=0, stderr="")

            with patch("verify.subprocess.run", side_effect=decompile):
                self.assertEqual(verify.verify(root), 1)

    def test_fails_when_json_has_no_matching_srs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sample.json").write_text(
                json.dumps({"version": 4, "rules": [{"domain": ["example.com"]}]}),
                encoding="utf-8",
            )
            (root / "other.srs").write_bytes(b"not-empty")
            with patch("verify.subprocess.run") as run:
                self.assertEqual(verify.verify(root), 1)
                run.assert_called_once()

    def test_fails_when_srs_cannot_be_decompiled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_artifacts(root)
            with patch(
                "verify.subprocess.run",
                return_value=SimpleNamespace(returncode=1, stderr="invalid SRS"),
            ):
                self.assertEqual(verify.verify(root), 1)


if __name__ == "__main__":
    unittest.main()
