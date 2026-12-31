import importlib.machinery
import importlib.util
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import yaml


SCRIPT = os.path.join(os.path.dirname(__file__), "..", "oem-image-sbom")
LOADER = importlib.machinery.SourceFileLoader("oem_image_sbom", SCRIPT)
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
SBOM = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(SBOM)


class TestGetSBOM(unittest.TestCase):
    def _manifest(self, data):
        stream = tempfile.NamedTemporaryFile(mode="w", suffix=".manifest", delete=False)
        try:
            yaml.safe_dump(data, stream)
            return stream.name
        finally:
            stream.close()

    def test_missing_optional_sections_are_empty(self):
        filename = self._manifest({})
        try:
            self.assertEqual(SBOM.get_sbom(filename), {})
        finally:
            os.unlink(filename)

    def test_empty_yaml_document_is_empty_sbom(self):
        stream = tempfile.NamedTemporaryFile(
            mode="w", suffix=".manifest", delete=False
        )
        try:
            stream.close()
            self.assertEqual(SBOM.get_sbom(stream.name), {})
        finally:
            os.unlink(stream.name)

    def test_package_name_apostrophes_are_removed(self):
        filename = self._manifest({
            "squashfs": {
                "system": {
                    "manifest": {
                        "o'brien": {"source": "obrien-src", "version": "1.0"}
                    }
                }
            }
        })
        try:
            self.assertEqual(
                SBOM.get_sbom(filename)["obrien-src"]["packages"], ["obrien"]
            )
        finally:
            os.unlink(filename)

    def test_snap_version_uses_debian_ordering(self):
        filename = self._manifest({
            "squashfs": {
                "one": {
                    "manifest": {
                        "snap:example": {
                            "revision": 10,
                            "version": "1.9",
                            "tracking": "stable",
                        }
                    }
                },
                "two": {
                    "manifest": {
                        "snap:example": {
                            "revision": 10,
                            "version": "1.10",
                            "tracking": "candidate",
                        }
                    }
                },
            }
        })
        try:
            with patch.object(SBOM.apt_pkg, "version_compare", return_value=-1):
                result = SBOM.get_sbom(filename)
            self.assertEqual(result["snap:example"]["version"], "1.10")
            self.assertEqual(result["snap:example"]["tracking"], "candidate")
        finally:
            os.unlink(filename)

    def test_malformed_section_reports_context(self):
        filename = self._manifest({"deb": []})
        try:
            with self.assertRaisesRegex(SBOM.SBOMError, "deb section"):
                SBOM.get_sbom(filename)
        finally:
            os.unlink(filename)


class TestCompareSBOM(unittest.TestCase):
    def test_snap_metadata_changes_are_reported_independently(self):
        first = {
            "snap:demo": {"version": "1", "revision": 1, "tracking": "stable"}
        }
        second = {
            "snap:demo": {"version": "1", "revision": 2, "tracking": "candidate"}
        }
        self.assertEqual(
            SBOM.compare_sbom(first, second),
            {
                "CHANGE": {
                    "snap:demo": {
                        "revision": "1 -> 2",
                        "tracking": "stable -> candidate",
                    }
                }
            },
        )

    def test_invalid_sbom_record_is_rejected(self):
        with self.assertRaisesRegex(SBOM.SBOMError, "version"):
            SBOM.compare_sbom({"demo": {}}, {"demo": {"version": "1"}})

    def test_snap_with_empty_version_is_valid(self):
        sbom = {
            "snap:demo": {
                "version": "",
                "revision": 0,
                "tracking": "",
            }
        }
        self.assertEqual(SBOM.compare_sbom(sbom, sbom), {})

    def test_non_string_package_name_is_rejected(self):
        with self.assertRaisesRegex(SBOM.SBOMError, "package names must be strings"):
            SBOM.compare_sbom({1: {"version": "1"}}, {})


    def test_exit_code_is_one_for_differences(self):
        first = {"demo": {"version": "1", "packages": ["demo"]}}
        second = {"demo": {"version": "2", "packages": ["demo"]}}
        with patch.object(SBOM, "load_sbom_file", side_effect=[first, second]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    SBOM.main(["old.sbom", "new.sbom", "--exit-code"]), 1
                )

    def test_exit_code_is_zero_for_identical_sboms(self):
        sbom = {"demo": {"version": "1", "packages": ["demo"]}}
        with patch.object(SBOM, "load_sbom_file", side_effect=[sbom, sbom]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    SBOM.main(["old.sbom", "new.sbom", "--exit-code"]), 0
                )

    def test_exit_code_defaults_to_zero_for_differences(self):
        first = {"demo": {"version": "1", "packages": ["demo"]}}
        second = {"demo": {"version": "2", "packages": ["demo"]}}
        with patch.object(SBOM, "load_sbom_file", side_effect=[first, second]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(SBOM.main(["old.sbom", "new.sbom"]), 0)

    def test_exit_code_rejects_single_manifest(self):
        with self.assertRaises(SystemExit) as error:
            SBOM.main(["image.manifest", "--exit-code"])
        self.assertEqual(error.exception.code, 2)

if __name__ == "__main__":
    unittest.main()
