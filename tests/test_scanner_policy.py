import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from sfss.scanner_policy import read_max_files, pending_policy_errors

class ScannerPolicyTests(unittest.TestCase):
    def test_missing_or_ambiguous_configuration_is_not_claimed_active(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'clamd.conf'
            for contents in ('# MaxFiles 10000\n','MaxFiles 10000\nMaxFiles 50000\n','MaxFiles 0\n'):
                path.write_text(contents)
                with self.assertRaises(ValueError):read_max_files(str(path))
            path.write_text('MaxFiles 10000 # archive ceiling\n')
            self.assertEqual(10000,read_max_files(str(path)))
    def test_pending_policy_must_match_deployed_configuration(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'clamd.conf';path.write_text('MaxFiles 10000\n')
            settings=SimpleNamespace(clamav_config_file=str(path))
            store=SimpleNamespace(get_config=lambda *args:'50000')
            self.assertTrue(pending_policy_errors(settings,store))
            path.write_text('MaxFiles 50000\n')
            self.assertEqual([],pending_policy_errors(settings,store))
