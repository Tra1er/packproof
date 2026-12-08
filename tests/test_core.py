import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from packproof.core import build_package, export_inventory, package_plan, scan_folder, verify_package


class PackProofCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def write(self, name, data=b"example"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_inventory_and_required_files(self):
        self.write("site/index.html", b"<h1>Hello</h1>")
        self.write("site/assets/logo.svg", b"<svg/>")
        report = scan_folder(self.root, ["site/index.html", "site/missing.css", "../outside", "./site/assets/logo.svg"])
        self.assertEqual(report["counts"]["files"], 2)
        self.assertEqual([x["status"] for x in report["required"]], ["found", "missing", "invalid", "found"])

    def test_exact_duplicates_are_content_based(self):
        self.write("a.txt", b"same content")
        self.write("folder/b.txt", b"same content")
        self.write("c.txt", b"different!")
        report = scan_folder(self.root)
        self.assertEqual(report["counts"]["duplicate_groups"], 1)
        self.assertEqual(report["counts"]["duplicate_files"], 2)
        group = report["duplicate_groups"][0]
        self.assertEqual(set(group["paths"]), {"a.txt", "folder/b.txt"})

    def test_sensitive_temp_empty_and_os_junk_flags(self):
        self.write(".env", b"TOKEN=not-read")
        self.write(".env.example", b"TOKEN=example")
        self.write("backup.tmp", b"tmp")
        self.write("empty.txt", b"")
        self.write("Thumbs.db", b"junk")
        report = scan_folder(self.root)
        by_path = {item["path"]: item for item in report["files"]}
        self.assertIn("sensitive", {f["kind"] for f in by_path[".env"]["flags"]})
        self.assertNotIn("sensitive", {f["kind"] for f in by_path[".env.example"]["flags"]})
        self.assertIn("temporary", {f["kind"] for f in by_path["backup.tmp"]["flags"]})
        self.assertIn("empty", {f["kind"] for f in by_path["empty.txt"]["flags"]})
        self.assertIn("os_junk", {f["kind"] for f in by_path["Thumbs.db"]["flags"]})

    def test_package_excludes_sensitive_and_temp_but_keeps_env_example(self):
        self.write("index.html", b"site")
        self.write(".env", b"SECRET=1")
        self.write(".env.example", b"SECRET=")
        self.write("backup.bak", b"old")
        report = scan_folder(self.root)
        plan = package_plan(report)
        included = {item["path"] for item in plan["included"]}
        excluded = {item["path"] for item in plan["excluded"]}
        self.assertEqual(included, {"index.html", ".env.example"})
        self.assertEqual(excluded, {".env", "backup.bak"})

    def test_package_builds_manifest_and_verifies_checksums(self):
        self.write("index.html", b"<h1>Delivery</h1>")
        self.write("assets/logo.svg", b"<svg></svg>")
        self.write(".env", b"DO_NOT_SHIP")
        report = scan_folder(self.root)
        target = self.root.parent / (self.root.name + "-delivery.zip")
        self.addCleanup(lambda: target.unlink(missing_ok=True))
        result = build_package(report, target, "Website handoff", "Please review the included files.")
        self.assertTrue(result["verification"]["valid"])
        self.assertEqual(result["files"], 2)
        with zipfile.ZipFile(target) as archive:
            names = set(archive.namelist())
            self.assertIn("index.html", names)
            self.assertIn("assets/logo.svg", names)
            self.assertNotIn(".env", names)
            self.assertIn(".packproof/manifest.json", names)
            self.assertIn("DELIVERY-README.md", names)
            manifest = json.loads(archive.read(".packproof/manifest.json"))
            self.assertEqual(len(manifest["files"]), 2)

    def test_duplicate_exclusion_keeps_one_copy(self):
        self.write("z-copy.txt", b"same")
        self.write("a.txt", b"same")
        report = scan_folder(self.root)
        plan = package_plan(report, {"exclude_duplicates": True})
        self.assertEqual([x["path"] for x in plan["included"]], ["a.txt"])
        self.assertEqual([x["path"] for x in plan["excluded"]], ["z-copy.txt"])

    def test_package_refuses_files_changed_after_inspection(self):
        target_file = self.write("document.txt", b"first version")
        report = scan_folder(self.root)
        target_file.write_bytes(b"second version")
        archive = self.root.parent / (self.root.name + "-changed.zip")
        self.addCleanup(lambda: archive.unlink(missing_ok=True))
        with self.assertRaisesRegex(OSError, "changed since inspection"):
            build_package(report, archive)

    def test_duplicate_exclusion_keeps_non_sensitive_copy(self):
        self.write(".env", b"same content")
        self.write("public-copy.txt", b"same content")
        report = scan_folder(self.root)
        plan = package_plan(report, {"exclude_duplicates": True})
        self.assertEqual([x["path"] for x in plan["included"]], ["public-copy.txt"])
        self.assertEqual({x["path"] for x in plan["excluded"]}, {".env"})

    def test_reserved_metadata_names_are_not_duplicated_in_zip(self):
        self.write("DELIVERY-README.md", b"user file")
        self.write(".packproof/manifest.json", b"user file")
        report = scan_folder(self.root)
        plan = package_plan(report)
        self.assertEqual(len(plan["included"]), 0)
        self.assertEqual(len(plan["excluded"]), 2)

    def test_symlinks_are_skipped(self):
        self.write("real/file.txt", b"content")
        link = self.root / "linked.txt"
        try:
            link.symlink_to(self.root / "real/file.txt")
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is not available")
        report = scan_folder(self.root)
        self.assertEqual(report["counts"]["files"], 1)
        self.assertEqual(report["counts"]["skipped_links"], 1)

    def test_cancelled_scan_is_marked(self):
        import threading
        event = threading.Event()
        event.set()
        report = scan_folder(self.root, cancel=event)
        self.assertTrue(report["cancelled"])

    def test_exports(self):
        self.write("file.txt", b"hello")
        report = scan_folder(self.root)
        self.assertIn(b'"files"', export_inventory(report, "json"))
        self.assertIn(b"path,size_bytes", export_inventory(report, "csv"))
        self.assertIn(b"PackProof inspection report", export_inventory(report, "markdown"))
        with self.assertRaises(ValueError):
            export_inventory(report, "xml")

    def test_csv_export_escapes_spreadsheet_formulas_in_paths(self):
        self.write("=1+1.csv", b"not a formula")
        report = scan_folder(self.root)
        exported = export_inventory(report, "csv").decode("utf-8-sig")
        self.assertIn("'=1+1.csv", exported)

    def test_verifier_detects_corrupt_or_non_zip_file(self):
        path = self.root / "bad.zip"
        path.write_bytes(b"not a zip")
        result = verify_package(path)
        self.assertFalse(result["valid"])
        self.assertTrue(result["errors"])


if __name__ == "__main__":
    unittest.main()
