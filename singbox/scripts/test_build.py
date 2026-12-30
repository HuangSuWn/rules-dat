import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "singbox" / "scripts"))
from build import RuleParser


class SingBoxBuildFailureTests(unittest.TestCase):
    def test_fails_when_any_required_source_returns_none(self):
        parser = RuleParser()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            with patch.object(parser, "parse_link_file_to_json", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "规则源解析失败"):
                    parser.generate_json_file(["https://invalid.example/rules.yaml"], output, "test")


if __name__ == "__main__":
    unittest.main()
