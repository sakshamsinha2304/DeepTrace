import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import provenance


class FirefoxDownloadTests(unittest.TestCase):
    def make_places(self):
        connection = sqlite3.connect(":memory:")
        connection.executescript("""
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
            CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE moz_annos (
                place_id INTEGER, anno_attribute_id INTEGER, content TEXT,
                dateAdded INTEGER, lastModified INTEGER
            );
        """)
        connection.execute("INSERT INTO moz_places VALUES (1, ?)", ("https://downloads.example.test/file.bin",))
        connection.execute("INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI')")
        connection.execute("INSERT INTO moz_anno_attributes VALUES (2, 'downloads/metaData')")
        connection.execute(
            "INSERT INTO moz_annos VALUES (1, 1, ?, ?, ?)",
            ("file:///C:/Users/Student/Downloads/test%20sample.bin", 1_760_000_000_000_000, 1_760_000_000_000_000),
        )
        connection.execute(
            "INSERT INTO moz_annos VALUES (1, 2, ?, ?, ?)",
            (json.dumps({"state": 1, "endTime": 1_760_000_000_000, "fileSize": 123}), 1_760_000_000_000_000, 1_760_000_000_000_000),
        )
        return connection

    def test_exact_path_correlates_source_time_and_size(self):
        connection = self.make_places()
        try:
            matches, readable = provenance._read_firefox_download_rows(
                connection,
                "Mozilla Firefox",
                r"C:\Users\Student\Downloads\test sample.bin",
                123,
            )
        finally:
            connection.close()
        self.assertTrue(readable)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["original_url"], "https://downloads.example.test/file.bin")
        self.assertEqual(matches[0]["browser"], "Mozilla Firefox")
        self.assertIn("exact size", matches[0]["match_basis"])
        self.assertIsNotNone(matches[0]["download_completed_at"])

    def test_different_path_and_incomplete_download_do_not_match(self):
        connection = self.make_places()
        try:
            mismatch, _ = provenance._read_firefox_download_rows(
                connection, "Mozilla Firefox", r"C:\Users\Student\Downloads\other.bin", 123
            )
        finally:
            connection.close()
        connection = self.make_places()
        try:
            connection.execute(
                "UPDATE moz_annos SET content=? WHERE anno_attribute_id=2",
                (json.dumps({"state": 2, "endTime": 1_760_000_000_000, "fileSize": 123}),),
            )
            connection.commit()
            incomplete, _ = provenance._read_firefox_download_rows(
                connection,
                "Mozilla Firefox",
                r"C:\Users\Student\Downloads\test sample.bin",
                123,
            )
        finally:
            connection.close()
        self.assertEqual(mismatch, [])
        self.assertEqual(incomplete, [])

    def test_firefox_profile_path_is_discovered(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "Mozilla" / "Firefox" / "Profiles"
            profile = root / "abcd.default-release"
            profile.mkdir(parents=True)
            (profile / "places.sqlite").touch()
            with patch.dict("os.environ", {"APPDATA": directory, "LOCALAPPDATA": ""}):
                profiles = provenance._browser_profiles()
        self.assertIn(("Mozilla Firefox", profile / "places.sqlite"), profiles)

    def test_firefox_profiles_ini_custom_location_is_discovered(self):
        with tempfile.TemporaryDirectory() as directory:
            firefox_home = Path(directory) / "Mozilla" / "Firefox"
            firefox_home.mkdir(parents=True)
            custom_profile = Path(directory) / "custom-firefox-profile"
            custom_profile.mkdir()
            (custom_profile / "places.sqlite").touch()
            (firefox_home / "profiles.ini").write_text(
                f"[Profile0]\nName=CollegeTest\nIsRelative=0\nPath={custom_profile}\n",
                encoding="utf-8",
            )
            with patch.dict("os.environ", {"APPDATA": directory, "LOCALAPPDATA": ""}):
                profiles = provenance._browser_profiles()
        self.assertIn(("Mozilla Firefox", custom_profile / "places.sqlite"), profiles)

    def test_locked_database_uses_sidecar_copy_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "places.sqlite"
            connection = sqlite3.connect(source)
            try:
                connection.execute("CREATE TABLE sample(value TEXT)")
                connection.execute("INSERT INTO sample VALUES ('ok')")
                connection.commit()
            finally:
                connection.close()
            with patch("provenance.sqlite3.connect", side_effect=sqlite3.OperationalError("database is locked")):
                with provenance._history_snapshot(source) as snapshot:
                    self.assertTrue(snapshot.is_file())
                    self.assertEqual(snapshot.read_bytes()[:16], b"SQLite format 3\x00")


if __name__ == "__main__":
    unittest.main()
