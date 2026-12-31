"""Synthetic positive and negative controls; no Moodle bootstrap or source execution."""
import tempfile
import unittest
from pathlib import Path
from pilot_shared import inspect

class DeprecationSignalsTests(unittest.TestCase):
    def check(self, source):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "probe.php"
            path.write_text(source, encoding="utf-8")
            return inspect("deprecation_signals.php", path)

    def test_reviewed_calls_and_locations(self):
        rows = self.check(r"""<?php
\GET_PLUGIN_LIST('mod');
file_encode_url('a', 'b');
disable_output_buffering();
calendar_add_month(1, 2026);
calendar_sub_month(1, 2026);
get_plugin_types();
get_plugin_directory('mod', 'assign');
badges_get_default_issuer();
""")
        self.assertEqual([r["name"] for r in rows], [
            "get_plugin_list", "file_encode_url", "disable_output_buffering",
            "calendar_add_month", "calendar_sub_month", "get_plugin_types",
            "get_plugin_directory", "badges_get_default_issuer"])
        self.assertEqual([r["line"] for r in rows], list(range(2, 10)))
        self.assertEqual(rows[0]["qualification"], "explicit-global")
        self.assertEqual(rows[1]["qualification"], "unqualified-candidate")
        self.assertEqual(rows[2]["stage"], "final-deprecated")
        self.assertEqual(rows[1]["sourceLine"], 659)

    def test_nonmatching_contexts(self):
        self.assertEqual(self.check(r"""<?php
// get_plugin_types()
$s = 'file_encode_url()';
function &get_plugin_list() { return $x; }
function get_plugin_directory() {}
$obj->get_plugin_list();
$obj?->get_plugin_types();
core_component::get_plugin_list('mod');
new get_plugin_types();
other\get_plugin_list();
get_plugin_list_extra();
"""), [])

    def test_unqualified_call_is_only_candidate(self):
        rows = self.check("""<?php
namespace local_example;
function get_plugin_list() {}
get_plugin_list();
""")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["qualification"], "unqualified-candidate")

class DeprecationInventoryTests(unittest.TestCase):
    def test_invalid_reference_is_not_success(self):
        from unittest.mock import patch
        import deprecation_pilot as pilot
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scope = root / pilot.SCOPE
            scope.mkdir(parents=True)
            (scope / "source.php").write_text("<?php", encoding="utf-8")
            inv = {"scannedPhp": ["source.php"], "excludedPhp": []}
            with patch.object(pilot, "ROOT", root), patch.object(pilot, "scan", return_value=inv), \
                    patch.object(pilot, "inspect", return_value=[{"name": "not-reviewed"}]):
                with self.assertRaises(ValueError):
                    pilot.evaluate()

    def test_empty_findings_remain_evidence_not_compatibility(self):
        from unittest.mock import patch
        import deprecation_pilot as pilot
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scope = root / pilot.SCOPE
            scope.mkdir(parents=True)
            (scope / "source.php").write_text("<?php", encoding="utf-8")
            inv = {"scannedPhp": ["source.php"], "excludedPhp": ["tests/test.php"]}
            with patch.object(pilot, "ROOT", root), patch.object(pilot, "scan", return_value=inv), \
                    patch.object(pilot, "inspect", return_value=[]):
                self.assertEqual(pilot.evaluate(), {**inv, "findings": []})
