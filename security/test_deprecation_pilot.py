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


    def test_every_catalogue_name_detected_with_exact_metadata(self):
        from deprecation_pilot import load_catalog
        entries, digest = load_catalog()
        source = "<?php\n" + "\n".join("\\" + name.upper() + "();" for name in entries)
        rows = self.check(source)
        self.assertEqual(len(rows), len(entries))
        self.assertEqual([r["line"] for r in rows], list(range(2, len(entries) + 2)))
        for row, (name, metadata) in zip(rows, entries.items()):
            self.assertEqual(row["name"], name)
            self.assertEqual(row["qualification"], "explicit-global")
            self.assertEqual({k: v for k, v in row.items()
                              if k not in ("name", "line", "qualification")}, metadata)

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

    def test_catalogue_matches_reviewed_declaration_locations(self):
        from deprecation_pilot import load_catalog
        entries, digest = load_catalog()
        expected = {
            "get_core_subsystems": 49, "get_plugin_types": 81, "get_plugin_list": 114,
            "get_plugin_list_with_class": 139, "get_plugin_directory": 153,
            "normalize_component": 170, "get_component_directory": 184,
            "rc4encrypt": 198, "rc4decrypt": 212, "endecrypt": 228,
            "disable_output_buffering": 282, "print_grade_menu": 302,
            "reset_password_and_mail": 349, "moodle_process_email": 402,
            "question_make_default_categories": 432, "question_delete_course": 487,
            "question_delete_course_category": 507, "check_igbinary322_version": 562,
            "calendar_sub_month": 583, "calendar_add_month": 604, "imagecopybicubic": 637,
            "file_encode_url": 659, "badges_get_default_issuer": 700,
        }
        self.assertEqual({name: row["sourceLine"] for name, row in entries.items()}, expected)
        self.assertEqual({name for name, row in entries.items() if row["stage"] == "final-deprecated"},
                         {"disable_output_buffering"})
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_modified_finding_metadata_rejected(self):
        from unittest.mock import patch
        import deprecation_pilot as pilot
        entries, _ = pilot.load_catalog()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scope = root / pilot.SCOPE
            scope.mkdir(parents=True)
            (scope / "source.php").write_text("<?php", encoding="utf-8")
            inv = {"scannedPhp": ["source.php"], "excludedPhp": []}
            row = {"name": "get_plugin_list", "line": 1, "qualification": "explicit-global",
                   **entries["get_plugin_list"], "sourceLine": 999}
            with patch.object(pilot, "ROOT", root), patch.object(pilot, "scan", return_value=inv), \
                    patch.object(pilot, "inspect", return_value=[row]):
                with self.assertRaises(ValueError):
                    pilot.evaluate(entries)
