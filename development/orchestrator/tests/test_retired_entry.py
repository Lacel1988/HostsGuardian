"""Regression for the retired logical-pilot dispatch option."""
import contextlib
import io
import sys
import unittest
from unittest.mock import patch
from orchestrator import managed


class RetiredEntryTests(unittest.TestCase):
    def test_logical_pilot_option_cannot_dispatch(self):
        args = ["--profile", "unused", "--request", "unused", "--logical-pilot", "unused"]
        with patch.object(managed, "run_operation") as dispatch:
            if sys.platform == "win32":
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(managed.main(args), 1)
            else:
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        managed.main(args)
                self.assertEqual(error.exception.code, 2)
            dispatch.assert_not_called()
