"""Read local Windows and browser download evidence for an analyzed file.

Browser records are matched by exact file path, SHA-256, or exact filename and
byte size. The module does not contact URLs or inspect unrelated browser visits.
"""

import datetime
import configparser
import json
import ntpath
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import unquote, urlsplit


UTC = datetime.timezone.utc
WINDOWS_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=UTC)


def choose_local_file() -> Optional[str]:
    """Open a native file picker. The selected path remains on this computer."""
    if os.name != "nt":
        raise RuntimeError("The Windows evidence picker is available on Windows only.")
    try:
        import tkinter as tk
        from tkinter import filedialog
    except ImportError as exc:
        raise RuntimeError("This Python installation does not include the Windows file picker.") from exc

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
        return filedialog.askopenfilename(
            parent=root,
            title="Choose a file to inspect",
            filetypes=[("All files", "*.*")],
        ) or None
    finally:
        root.destroy()


def read_zone_identifier(file_path: str) -> Optional[str]:
    """Read the NTFS Zone.Identifier alternate stream when it is present."""
    if os.name != "nt":
        return None
    try:
        with open(f"{file_path}:Zone.Identifier", "r", encoding="utf-8-sig", errors="replace") as stream:
            return stream.read(8192)
    except (OSError, ValueError):
        return None


def _as_iso(timestamp: float) -> str:
    return datetime.datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _webkit_time(value: Any) -> Optional[str]:
    try:
        number = int(value)
        if number <= 0:
            return None
        # Older Chromium databases stored Unix seconds before migrations
        # converted them to microseconds since the Windows epoch.
        if number < 100_000_000_000:
            return datetime.datetime.fromtimestamp(number, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        return (WINDOWS_EPOCH + datetime.timedelta(microseconds=number)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError):
        return None


def _browser_profiles() -> list[tuple[str, Path]]:
    local_app_data = os.environ.get("LOCALAPPDATA")
    profiles: list[tuple[str, Path]] = []
    if local_app_data:
        root = Path(local_app_data)
        products = [
            ("Google Chrome", root / "Google" / "Chrome" / "User Data"),
            ("Microsoft Edge", root / "Microsoft" / "Edge" / "User Data"),
            ("Brave", root / "BraveSoftware" / "Brave-Browser" / "User Data"),
        ]
        for product, user_data in products:
            if not user_data.is_dir():
                continue
            try:
                for profile in user_data.iterdir():
                    history = profile / "History"
                    if profile.is_dir() and (profile.name == "Default" or profile.name.startswith("Profile ")) and history.is_file():
                        profiles.append((product, history))
            except OSError:
                continue

    app_data = os.environ.get("APPDATA")
    if app_data:
        firefox_home = Path(app_data) / "Mozilla" / "Firefox"
        firefox_root = firefox_home / "Profiles"
        firefox_profile_dirs: list[Path] = []
        profiles_ini = firefox_home / "profiles.ini"
        if profiles_ini.is_file():
            try:
                ini = configparser.ConfigParser()
                ini.read(profiles_ini, encoding="utf-8")
                for section in ini.sections():
                    if not section.casefold().startswith("profile"):
                        continue
                    profile_path = ini.get(section, "Path", fallback="").strip()
                    if not profile_path:
                        continue
                    is_relative = ini.getboolean(section, "IsRelative", fallback=True)
                    firefox_profile_dirs.append(firefox_home / profile_path if is_relative else Path(profile_path))
            except (OSError, configparser.Error):
                firefox_profile_dirs.clear()
        if firefox_root.is_dir():
            try:
                firefox_profile_dirs.extend(path for path in firefox_root.iterdir() if path.is_dir())
            except OSError:
                pass
        seen_firefox_paths: set[str] = set()
        for profile in firefox_profile_dirs:
            places = profile / "places.sqlite"
            key = str(places).casefold()
            if key not in seen_firefox_paths and profile.is_dir() and places.is_file():
                seen_firefox_paths.add(key)
                profiles.append(("Mozilla Firefox", places))
    return profiles


def _normal_path(value: str) -> str:
    return ntpath.normcase(ntpath.normpath(value.strip().strip('"')))


@contextmanager
def _history_snapshot(history_path: Path) -> Iterator[Path]:
    """Snapshot browser history, with a sidecar-copy fallback if SQLite is locked."""
    with tempfile.TemporaryDirectory(prefix="deeptrace-history-") as temp_dir:
        snapshot_path = Path(temp_dir) / "History"
        source_uri = f"{history_path.as_uri()}?mode=ro"
        try:
            with closing(sqlite3.connect(source_uri, uri=True, timeout=3.0)) as source:
                source.execute("PRAGMA query_only = ON")
                with closing(sqlite3.connect(str(snapshot_path), timeout=3.0)) as target:
                    # Prefer SQLite's coherent backup API while the browser is
                    # open; it includes committed WAL data in the snapshot.
                    source.backup(target, pages=256, sleep=0.1)
        except (OSError, sqlite3.Error):
            # Some Chromium builds hold an exclusive lock that blocks backup.
            # Copy the database and any sidecars for a best-effort read. The
            # caller still validates the copied SQLite database before use.
            for partial in (snapshot_path, Path(f"{snapshot_path}-wal"), Path(f"{snapshot_path}-shm")):
                partial.unlink(missing_ok=True)
            shutil.copy2(history_path, snapshot_path)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{history_path}{suffix}")
                if sidecar.is_file():
                    shutil.copy2(sidecar, Path(f"{snapshot_path}{suffix}"))
        yield snapshot_path


def _file_name(value: str) -> str:
    return ntpath.basename(value.replace("/", "\\")).casefold()


def _read_profile_downloads(
    product: str,
    history_path: Path,
    selected_path: Optional[str],
    file_name: str,
    file_size: int,
    file_sha256: Optional[str],
) -> tuple[list[dict[str, Any]], bool]:
    matches: list[dict[str, Any]] = []
    try:
        with _history_snapshot(history_path) as snapshot_path:
            uri = f"{snapshot_path.as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=1.5)) as connection:
                if product == "Mozilla Firefox":
                    return _read_firefox_download_rows(connection, product, selected_path, file_size, file_name)
                return _read_download_rows(connection, product, selected_path, file_size, file_sha256, file_name)
    except (OSError, sqlite3.Error, ValueError):
        return matches, False


def _read_download_rows(
    connection: sqlite3.Connection,
    product: str,
    selected_path: Optional[str],
    file_size: int,
    file_sha256: Optional[str],
    file_name: Optional[str] = None,
) -> tuple[list[dict[str, Any]], bool]:
    matches: list[dict[str, Any]] = []
    try:
        connection.execute("PRAGMA query_only = ON")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(downloads)")}
        path_column = "target_path" if "target_path" in columns else "full_path" if "full_path" in columns else None
        if path_column is None or "id" not in columns or "start_time" not in columns:
            return matches, False

        optional_columns = [name for name in ("end_time", "total_bytes", "received_bytes", "state", "url", "tab_url", "tab_referrer_url", "referrer", "hash") if name in columns]
        selected_columns = ["id", path_column, "start_time", *optional_columns]
        query = f"SELECT {', '.join(selected_columns)} FROM downloads ORDER BY start_time DESC"
        rows = connection.execute(query).fetchall()
        chain_columns = {row[1] for row in connection.execute("PRAGMA table_info(downloads_url_chains)")} if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='downloads_url_chains'").fetchone() else set()

        for row in rows:
            values = dict(zip(selected_columns, row))
            recorded_path = values.get(path_column)
            exact_path = bool(
                selected_path
                and recorded_path
                and _normal_path(str(recorded_path)) == _normal_path(selected_path)
            )
            if values.get("state") not in (None, 1):  # Chromium records state 1 as complete.
                continue
            recorded_size = values.get("total_bytes")
            size_matches = recorded_size in (None, 0, file_size)
            if not size_matches:
                continue
            recorded_hash = values.get("hash")
            hash_available = isinstance(recorded_hash, (bytes, bytearray, memoryview)) and len(recorded_hash) == 32
            hash_matches = bool(hash_available and file_sha256 and recorded_hash.hex().casefold() == file_sha256.casefold())
            if hash_available and file_sha256 and not hash_matches:
                # A known different content hash rules out a name/size fallback.
                continue
            same_name = bool(
                recorded_path
                and file_name
                and _file_name(str(recorded_path)) == _file_name(file_name)
            )
            exact_size = recorded_size not in (None, 0) and recorded_size == file_size
            if exact_path:
                match_basis = (
                    "exact path, exact size, and SHA-256"
                    if exact_size and hash_matches
                    else "exact path and SHA-256"
                    if hash_matches
                    else "exact path and exact size"
                    if exact_size
                    else "exact file path"
                )
            elif hash_matches:
                match_basis = "SHA-256"
            elif same_name and exact_size and not hash_available:
                match_basis = "filename and exact size"
            else:
                continue

            chain: list[str] = []
            if {"id", "url", "chain_index"}.issubset(chain_columns):
                try:
                    chain = [item[0] for item in connection.execute(
                        "SELECT url FROM downloads_url_chains WHERE id=? ORDER BY chain_index",
                        (values["id"],),
                    ) if item[0]]
                except sqlite3.Error:
                    chain = []
            if not chain and values.get("url"):
                chain = [values["url"]]

            matches.append({
                "matched": True,
                "match_basis": match_basis,
                "browser": product,
                "download_started_at": _webkit_time(values.get("start_time")),
                "download_completed_at": _webkit_time(values.get("end_time")),
                "original_url": chain[0] if chain else None,
                "final_url": chain[-1] if chain else None,
                "page_url": values.get("tab_url"),
                "referrer_url": values.get("tab_referrer_url") or values.get("referrer"),
            })
    except sqlite3.Error:
        return matches, False
    return matches, True


def _firefox_file_uri_path(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme.casefold() != "file" or parsed.netloc.casefold() not in {"", "localhost"}:
            return None
        path = unquote(parsed.path)
        if len(path) >= 3 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return ntpath.normpath(path.replace("/", "\\")) if path else None
    except (TypeError, ValueError):
        return None


def _firefox_time_ms(value: Any) -> Optional[str]:
    try:
        number = int(value)
        if number <= 0:
            return None
        return datetime.datetime.fromtimestamp(number / 1000, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _read_firefox_download_rows(
    connection: sqlite3.Connection,
    product: str,
    selected_path: Optional[str],
    file_size: int,
    file_name: Optional[str] = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Match Firefox annotations by exact path or exact filename and saved size."""
    matches: list[dict[str, Any]] = []
    try:
        connection.execute("PRAGMA query_only = ON")
        table_names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"moz_annos", "moz_anno_attributes", "moz_places"}.issubset(table_names):
            return matches, False

        annos_columns = {row[1] for row in connection.execute("PRAGMA table_info(moz_annos)")}
        required = {"place_id", "anno_attribute_id", "content"}
        if not required.issubset(annos_columns):
            return matches, False
        names = {row[1] for row in connection.execute("PRAGMA table_info(moz_anno_attributes)")}
        if not {"id", "name"}.issubset(names):
            return matches, False

        rows = connection.execute(
            """SELECT p.url, dest.content, meta.content
                FROM moz_annos AS dest
                JOIN moz_anno_attributes AS dest_name ON dest_name.id=dest.anno_attribute_id
                JOIN moz_places AS p ON p.id=dest.place_id
                LEFT JOIN moz_anno_attributes AS meta_name ON meta_name.name='downloads/metaData'
                LEFT JOIN moz_annos AS meta ON meta.place_id=dest.place_id AND meta.anno_attribute_id=meta_name.id
                WHERE dest_name.name IN ('downloads/destinationFileURI', 'downloads/destFileURI')"""
        ).fetchall()

        selected_normal = _normal_path(selected_path) if selected_path else None
        for source_url, file_uri, metadata_raw in rows:
            recorded_path = _firefox_file_uri_path(file_uri)
            if not recorded_path:
                continue
            exact_path = bool(selected_normal and _normal_path(recorded_path) == selected_normal)
            same_name = bool(file_name and _file_name(recorded_path) == _file_name(file_name))
            metadata: dict[str, Any] = {}
            if isinstance(metadata_raw, str):
                try:
                    parsed = json.loads(metadata_raw)
                    if isinstance(parsed, dict):
                        metadata = parsed
                except json.JSONDecodeError:
                    pass
            state = metadata.get("state")
            if state not in (None, 1, "1"):
                continue
            recorded_size = metadata.get("fileSize")
            try:
                recorded_size = int(recorded_size) if recorded_size is not None else None
            except (TypeError, ValueError):
                recorded_size = None
            if recorded_size not in (None, 0, file_size):
                continue
            exact_size = recorded_size not in (None, 0) and recorded_size == file_size
            if not exact_path and not (same_name and exact_size and state in (1, "1")):
                continue
            completed = _firefox_time_ms(metadata.get("endTime"))
            started = _firefox_time_ms(metadata.get("startTime"))
            matches.append({
                "matched": True,
                "match_basis": "exact path and exact size" if exact_path and exact_size else "exact file path" if exact_path else "filename and exact size",
                "browser": product,
                "download_started_at": started,
                "download_completed_at": completed,
                "original_url": source_url,
                "final_url": source_url,
                "page_url": None,
                "referrer_url": None,
            })
    except sqlite3.Error:
        return matches, False
    return matches, True


def inspect_local_file(file_path: str, file_sha256: Optional[str] = None) -> dict[str, Any]:
    """Collect file times, Zone.Identifier text, and a path-correlated browser record."""
    path = Path(file_path)
    stat = path.stat()
    created_time = getattr(stat, "st_birthtime", stat.st_ctime)
    browser_candidates: list[dict[str, Any]] = []
    checked_browsers: list[str] = []
    readable_profiles: list[str] = []
    unavailable_profiles: list[str] = []
    for product, history_path in _browser_profiles():
        if product not in checked_browsers:
            checked_browsers.append(product)
        profile_name = f"{product} · {history_path.parent.name}"
        records, readable = _read_profile_downloads(product, history_path, str(path), path.name, stat.st_size, file_sha256)
        if readable:
            readable_profiles.append(profile_name)
            browser_candidates.extend(records)
        else:
            unavailable_profiles.append(profile_name)
    hash_matches = [item for item in browser_candidates if "SHA-256" in item.get("match_basis", "")]
    record, multiple_matches = _choose_single_record(hash_matches or browser_candidates)
    if record and "SHA-256" in record.get("match_basis", ""):
        lookup_note = "A completed browser download record matched this file path and SHA-256."
    elif record and "size" in record.get("match_basis", ""):
        lookup_note = "A browser record matched this file path and size; its database did not have a file hash."
    elif record:
        lookup_note = "A browser record matched the exact file path; neither a saved hash nor size was available."
    elif multiple_matches:
        lookup_note = "Multiple browser records match this file; no single source was assigned."
    elif readable_profiles and not unavailable_profiles:
        lookup_note = "No matching download record was found in the readable browser profiles. Records may have been cleared or saved by another browser."
    elif readable_profiles:
        lookup_note = "No match was found in the browser profiles that could be read. Some profiles were unavailable; try closing the browser and selecting the file again."
    else:
        lookup_note = "No browser download record could be read. The browser may not be installed, its database may be unavailable, or another browser may have been used."

    return {
        "acquisition_method": "Windows local file picker",
        "file_created_at": _as_iso(created_time),
        "file_modified_at": _as_iso(stat.st_mtime),
        "file_size": stat.st_size,
        "file_times_note": "Windows file times describe this copy on disk. Copying or editing can change them; they are not download time.",
        "zone_identifier_text": read_zone_identifier(str(path)),
        "browser_download": record,
        "browser_profiles_checked": checked_browsers,
        "browser_profiles_read": readable_profiles,
        "browser_profiles_unavailable": unavailable_profiles,
        "browser_lookup_note": lookup_note,
    }


def _record_key(record: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(record.get(key) for key in (
        "browser", "download_started_at", "download_completed_at", "original_url", "final_url", "page_url", "referrer_url"
    ))


def _choose_single_record(records: list[dict[str, Any]]) -> tuple[Optional[dict[str, Any]], bool]:
    """Return a record only when available evidence identifies one history row."""
    unique = {_record_key(record): record for record in records}
    if not unique:
        return None, False
    if len(unique) != 1:
        return None, True
    return next(iter(unique.values())), False


def inspect_browser_history(file_name: str, file_size: int, file_sha256: str) -> dict[str, Any]:
    """Match an upload to browser download history without requiring its disk path."""
    candidates: list[dict[str, Any]] = []
    checked_browsers: list[str] = []
    readable_profiles: list[str] = []
    unavailable_profiles: list[str] = []
    for product, history_path in _browser_profiles():
        if product not in checked_browsers:
            checked_browsers.append(product)
        profile_name = f"{product} · {history_path.parent.name}"
        records, readable = _read_profile_downloads(
            product, history_path, None, file_name, file_size, file_sha256
        )
        if readable:
            readable_profiles.append(profile_name)
            candidates.extend(records)
        else:
            unavailable_profiles.append(profile_name)

    hash_records = [record for record in candidates if "SHA-256" in record.get("match_basis", "")]
    records = hash_records or candidates
    record, multiple_matches = _choose_single_record(records)
    if record and "SHA-256" in record.get("match_basis", ""):
        lookup_note = "A browser download record matched the file SHA-256."
    elif record:
        lookup_note = "A browser download record matched the exact filename and file size."
    elif multiple_matches:
        lookup_note = "Multiple browser records matched; no single source was assigned."
    elif readable_profiles and unavailable_profiles:
        lookup_note = "No match in readable browser profiles; some profiles were unavailable."
    elif readable_profiles:
        lookup_note = "No matching browser download record was found."
    elif checked_browsers:
        lookup_note = "Browser history databases could not be read."
    else:
        lookup_note = "No supported browser profile was found."

    return {
        "acquisition_method": "Browser file upload",
        "browser_download": record,
        "browser_profiles_checked": checked_browsers,
        "browser_profiles_read": readable_profiles,
        "browser_profiles_unavailable": unavailable_profiles,
        "browser_lookup_note": lookup_note,
    }
