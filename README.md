# DeepTrace File Inspector

A local Windows file inspector with a single malware finding and an optional technical breakdown. It does not execute submitted files or treat a static score as a malware verdict.

## Run it on Windows

Start the API in one terminal:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Start the frontend in a second terminal:

```powershell
cd frontend
npm install
npm run dev -- --host 127.0.0.1
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173) on the same Windows computer. Keep both terminal windows open while using DeepTrace. The frontend proxies `/api` to the local service at `127.0.0.1:8000`.

## File checks

- Microsoft Defender on-demand scan of a temporary copy of the selected bytes. DeepTrace runs a custom file scan with `-DisableRemediation`, which ignores file exclusions and does not take action on detections. If the exclusion check is denied for the current user, the check is recorded as skipped and the scan proceeds. Defender's command output confirms clean results and provides detection names; matching Operational Event Log records add available severity and category details. See Microsoft's [custom scan instructions](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) and [Defender event details](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus). A completed scan without a match is shown as “No threat detected,” not “safe.” Defender may quarantine its temporary copy when it detects a threat; the app does not pass the selected original path to Defender. Microsoft documents MpCmdRun scans as requiring an elevated command prompt, so host policy can restrict the scan itself.
- Optional MalwareBazaar lookup. When enabled, the service sends the SHA-256 and, for a PE file, its imphash—not the file contents. An exact SHA-256 record can provide a recorded signature and first-seen time. If there is no exact record, imphash results are shown as related samples only: unrelated files can share imports, so those labels do not name or classify the selected file. This is external historical intelligence, not a fresh scan. No record is not evidence of safety. The API key is read only by the backend from `DEEPTRACE_MALWAREBAZAAR_API_KEY`; its [community API](https://bazaar.abuse.ch/api/) requires an Auth-Key.
- Windows Authenticode status for PE files, including signer details where present. Uploaded bytes can be checked for embedded signatures; the Windows picker can also check catalog signatures against the original path. A valid signature gives publisher context, not a safety verdict. It lowers the static review score by five points only when the unadjusted score is at least 25; it does not suppress Defender, YARA-X, EICAR, or exact-hash results.
- A local YARA-X scan against 21 bundled string/structure rules. Matches are review clues with possible MITRE ATT&CK technique references, not evidence that behavior ran or that a malware family was identified. Rules are included in `backend/yara_rules/deeptrace_rules.yar`; scanning stops after five seconds and requires no external rule download.
- SHA-256, SHA-1, and MD5 hashes of the selected bytes.
- PE signature, selected PE headers, sections, debug timestamps, and a short list of process-access APIs from the import table. API imports indicate capability, not execution.
- Whole-file and per-section Shannon entropy, ASCII and UTF-16LE strings, and simple structural anomalies. Suspicious strings are kept ahead of ordinary strings when the result list is capped.
- A deterministic 0–100 triage score: malformed structure adds 45 points, whole-file entropy at or above 7.2 adds 25, and string patterns add up to 30. Separate 10-point clues cover high-entropy PE sections (when whole-file entropy is below 7.2), unusual section sizes, and two or more process-access API imports. The score is not a measured malware probability.
- PE compile/debug or PE/host timestamp ordering when debug data is absent. A mismatch is a review lead, not proof of timestomping; a reproducible-build marker suppresses wall-clock comparison because deterministic PE timestamps may be content-derived.
- Exact [EICAR antivirus test-pattern](https://www.eicar.org/download-anti-malware-testfile/) matching in the selected file and bounded ZIP contents. A match identifies the harmless test file; it is not a malware verdict.
- MalConv scoring for valid Windows PE files. It runs locally with the published EMBER 2018 weights, reads the first 1 MiB, and reports a score against a 0.50 threshold. The breakdown also shows the three 500-byte windows most often selected by the model's filters. Bytes after the first 1 MiB are not scored.

The MalConv model is optional at runtime: install the listed backend dependencies and keep `backend/models/malconv_ember2018.h5` in place. Its upstream source, checksum, citation, and license are recorded in `backend/models/NOTICE.md`. The primary result reports Defender detections, exact hash records, safe test-pattern matches, and indicators from the local rules and file structure.

## Local benchmark

From the project root, run `backend\.venv\Scripts\python.exe backend\benchmark_local.py --count 25` to check up to 25 Windows system executables with valid signatures. The aggregate report is saved as `backend/benchmark-results.json`; it contains no file names, paths, hashes, URLs, or browser-history records. Ten synthetic Chrome, Edge, Brave, and Firefox database fixtures exercise exact-path provenance matching, and the EICAR check runs on its harmless byte pattern in memory. Signed system files are a benign proxy set, not independent ground truth, and no malware accuracy, recall, precision, or formal false-positive rate is claimed without a labeled corpus.

To enable the optional hash lookup, set the API key in the same PowerShell window before starting the backend:

```powershell
$env:DEEPTRACE_MALWAREBAZAAR_API_KEY = "your-key"
python main.py
```

Leave the scanner's **Check MalwareBazaar by SHA-256** option off to keep all lookups local.

## Download trace

Use **Choose with Windows** to open the native file picker. For only the selected file, the local API reads its Windows `Zone.Identifier` stream and checks Chrome, Edge, Brave, and Firefox download databases for a matching saved path. Chromium can additionally match recorded size and SHA-256 when available. Firefox records can provide the source URL and the browser-recorded download time; the browser database is read locally and is not uploaded.

The browser's ordinary file picker cannot provide the original path, alternate data streams, or browser history. Its `lastModified` value is a file modification time, not download time. If no browser record is found, the trace reports that rather than guessing. Records may be missing after history cleanup, file renaming, or use of another browser. Windows file creation/modified times can change when copied and are shown separately.

## Limits

This project can request a local Defender scan on Windows, but it is not a replacement for antivirus or sandbox analysis. Entropy, strings, and file structure can flag benign files and miss malware; Defender can also miss new or modified threats. A browser download record documents a transfer; it does not prove attacker identity, initial access, or malicious behavior.

Uploads are capped at 100 MB. Browser-only fallback checks are limited to 20 MB and show a warning when used.
