import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("honk_verify_tool", HERE / "verify-honk.py")
verify_honk = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(verify_honk)


class HonkParserVerificationTests(unittest.TestCase):
    def test_geosite_verification_accepts_empty_categories(self):
        calls = []

        def fake_run(tool, *args):
            calls.append(args)
            if args[-1] == "list":
                return "EMPTY 0\\nVALID 1\\n"
            if args[-2] == "show" and args[-1] == "VALID":
                return "VALID full valid.example\\n"
            raise AssertionError(f"unexpected Honk command: {args}")

        with patch.object(verify_honk, "run", side_effect=fake_run):
            verify_honk.verify_geosite(Path("honk-tool"), Path("geosite.dat"))

        self.assertFalse(any(args[-1] == "EMPTY" for args in calls))

    def test_geoip_verification_accepts_empty_non_cn_categories(self):
        calls = []

        def fake_run(tool, *args):
            calls.append(args)
            if args[-1] == "list":
                return "CN 2\\nEMPTY 0\\n"
            if args[-2:] == ("show", "CN"):
                return "CN 8.8.8.0/24\\nCN 2001:db8::/32\\n"
            if args[-2:] == ("lookup", "8.8.8.1"):
                return "CN 8.8.8.0/24\\n"
            if args[-2:] == ("lookup", "2001:db8::1"):
                return "CN 2001:db8::/32\\n"
            raise AssertionError(f"unexpected Honk command: {args}")

        with patch.object(verify_honk, "run", side_effect=fake_run):
            verify_honk.verify_geoip(Path("honk-tool"), Path("geoip.dat"))

        self.assertFalse(any(args[-1] == "EMPTY" for args in calls if len(args) >= 2 and args[-2] == "show"))


if __name__ == "__main__":
    unittest.main()
