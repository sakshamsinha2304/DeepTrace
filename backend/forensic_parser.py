"""
DEEPTRACE FORENSIC PARSER
Deterministic Binary Dissection, Header Deserialization, Shannon Entropy Profiling, and String Carving
"""

import ipaddress
import math
import hashlib
import re
import datetime
from collections import Counter
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlsplit

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False


def calculate_hashes(data: bytes) -> Dict[str, str]:
    """Computes exact cryptographic hashes."""
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    return {
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256
    }


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculates Shannon Entropy over a byte slice: -sum(p * log2(p)). Range: 0.0 to 8.0"""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    byte_counts = Counter(data)
    for count in byte_counts.values():
        if count > 0:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
    return round(entropy, 4)


def compute_entropy_blocks(data: bytes, num_blocks: int = 40) -> List[Dict[str, Any]]:
    """Divides binary into blocks and computes entropy for timeline/distribution visualization."""
    if not data:
        return []
    total_len = len(data)
    block_size = max(1, total_len // num_blocks)
    blocks = []
    
    for i in range(num_blocks):
        start = i * block_size
        end = min(total_len, (i + 1) * block_size) if i < num_blocks - 1 else total_len
        chunk = data[start:end]
        if not chunk:
            break
        ent = calculate_shannon_entropy(chunk)
        
        status = "NORMAL"
        if ent >= 7.2:
            status = "HIGH_ENTROPY"
        elif ent < 1.5:
            status = "LOW_VARIATION"
        elif ent >= 6.0:
            status = "ELEVATED_ENTROPY"
            
        blocks.append({
            "block_index": i,
            "start_offset": hex(start),
            "end_offset": hex(end),
            "size": len(chunk),
            "entropy": ent,
            "status": status
        })
    return blocks


def extract_strings(data: bytes, min_length: int = 5, max_strings: int = 150) -> List[Dict[str, Any]]:
    """Carves printable ASCII and UTF-16LE strings with offsets and category classification."""
    if max_strings <= 0 or min_length <= 0:
        return []

    suspicious_candidates = []
    general_candidates = []
    # ASCII regex
    ascii_pattern = re.compile(rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}')
    # UTF-16LE regex
    unicode_pattern = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + rb',}')
    
    # Extract network indicators as clean tokens rather than returning the
    # whole printable string (which often contains XML or manifest markup).
    ip_pattern = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
    url_pattern = re.compile(
        r"https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?",
        re.IGNORECASE,
    )
    pdb_pattern = re.compile(r'[a-zA-Z]:\\[^:\r\n]+\.pdb', re.IGNORECASE)
    cmd_pattern = re.compile(r'(powershell|cmd\.exe|wscript|cscript|regsvr32|rundll32|bitsadmin|certutil)', re.IGNORECASE)
    api_pattern = re.compile(
        r'\b(?:virtualalloc(?:ex)?|writeprocessmemory|createremotethread|'
        r'ntwritevirtualmemory|ntcreatethreadex|loadlibrary[aw]?|getprocaddress)\b',
        re.IGNORECASE,
    )

    def make_item(
        value: str,
        offset: int,
        encoding: str,
        category: str,
        matched_apis: Optional[List[str]] = None,
        suspicious: Optional[bool] = None,
    ) -> Dict[str, Any]:
        return {
            "offset": hex(offset),
            "encoding": encoding,
            "value": value,
            "category": category,
            "matched_apis": matched_apis or [],
            "suspicious": category != "GENERAL" if suspicious is None else suspicious,
        }

    def clean_network_values(raw_str: str) -> tuple[list[str], list[str]]:
        ip_values: list[str] = []
        for match in ip_pattern.finditer(raw_str):
            value = match.group()
            prefix = raw_str[max(0, match.start() - 100):match.start()]
            if re.search(r"\b(?:version|fileversion|productversion|assemblyversion|targetframeworkversion)\s*=\s*[\"'][^\"']*$", prefix, re.IGNORECASE):
                continue
            try:
                address = ipaddress.IPv4Address(value)
            except ipaddress.AddressValueError:
                continue
            if address.is_unspecified or address.is_loopback:
                continue
            ip_values.append(str(address))

        url_values: list[str] = []
        for match in url_pattern.finditer(raw_str):
            value = match.group().rstrip(".,;:!?)]}\\\"'")
            try:
                parsed = urlsplit(value)
                host = (parsed.hostname or "").casefold().rstrip(".")
                if not host:
                    continue
                if host in {"schemas.microsoft.com", "www.w3.org", "crl.microsoft.com"}:
                    continue
                if host.endswith(".microsoft.com") and ("/pkiops" in parsed.path.casefold() or "/pki/" in parsed.path.casefold()):
                    continue
                if host in {"microsoft.com", "www.microsoft.com"} and ("/pkiops" in parsed.path.casefold() or "/pki/" in parsed.path.casefold()):
                    continue
            except ValueError:
                continue
            if value not in url_values:
                url_values.append(value)
        return ip_values, url_values

    def classify(raw_str: str, offset: int, encoding: str) -> List[Dict[str, Any]]:
        category = "GENERAL"
        matched_api_set = set()
        for api_match in api_pattern.finditer(raw_str):
            matched_api_set.add(api_match.group())
            if len(matched_api_set) >= 16:
                break
        matched_apis = sorted(matched_api_set, key=str.casefold)
        ip_values, url_values = clean_network_values(raw_str)
        if ip_values or url_values:
            items = [make_item(value, offset, encoding, "NETWORK_IP", suspicious=False) for value in ip_values]
            items.extend(make_item(value, offset, encoding, "NETWORK_URL", suspicious=False) for value in url_values)
            return items
        if pdb_pattern.search(raw_str):
            category = "DEBUG_PDB"
        elif cmd_pattern.search(raw_str):
            category = "COMMAND_EXEC"
        elif matched_apis:
            category = "API_RESOLVER"
        return [make_item(raw_str[:120], offset, encoding, category, matched_apis)]

    def keep_candidate(item: Dict[str, Any]) -> None:
        bucket = suspicious_candidates if item["suspicious"] else general_candidates
        if len(bucket) < max_strings:
            bucket.append(item)

    # Scan both encodings before applying the shared cap. Bounded priority
    # buckets keep memory use small while allowing later indicators to pass
    # earlier ordinary strings.
    for match in ascii_pattern.finditer(data):
        raw_str = match.group().decode('ascii', errors='ignore')
        for item in classify(raw_str, match.start(), "ASCII"):
            keep_candidate(item)

    # Search UTF-16LE
    for match in unicode_pattern.finditer(data):
        try:
            raw_str = match.group().decode('utf-16le', errors='ignore')
        except Exception:
            continue
        for item in classify(raw_str, match.start(), "UTF-16LE"):
            keep_candidate(item)

    # Surface useful indicators first while keeping a stable file-offset order
    # within each priority group.
    candidates = suspicious_candidates + general_candidates
    candidates.sort(key=lambda item: (not item["suspicious"], int(item["offset"], 16)))
    return candidates[:max_strings]


def parse_pe_structure(data: bytes) -> Dict[str, Any]:
    """
    Parses PE header deterministically.
    If headers are damaged/corrupted, extracts as much partial structure as possible
    and catalogues exact structural corruption points.
    """
    is_mz = data.startswith(b'MZ')
    pe_info: Dict[str, Any] = {
        "is_pe": False,
        "has_mz_signature": is_mz,
        "is_corrupted": False,
        "corruption_indicators": [],
        "imphash": None,
        "compile_timestamp": None,
        "compile_datetime": None,
        "debug_timestamp": None,
        "debug_pdb_path": None,
        "reproducible_build_marker": False,
        "machine": "UNKNOWN",
        "subsystem": "UNKNOWN",
        "entry_point": None,
        "image_base": None,
        "sections": [],
        "suspicious_imports": [],
        "rich_header": None
    }

    if not is_mz:
        return pe_info

    # Manual inspection of DOS e_lfanew
    if len(data) < 0x40:
        pe_info["is_corrupted"] = True
        pe_info["corruption_indicators"].append({
            "type": "TRUNCATED_DOS_HEADER",
            "severity": "HIGH",
            "description": "The file starts with an MZ signature but ends before the DOS header is complete.",
            "mitre_technique": None,
        })
        return pe_info

    e_lfanew = int.from_bytes(data[0x3C:0x40], byteorder='little')
    pe_info["e_lfanew"] = hex(e_lfanew)
        
    if e_lfanew > len(data) - 4:
        pe_info["is_corrupted"] = True
        pe_info["corruption_indicators"].append({
            "type": "MALFORMED_E_LFANEW",
            "severity": "HIGH",
            "description": f"PE header offset e_lfanew ({hex(e_lfanew)}) points beyond EOF ({hex(len(data))}).",
            "mitre_technique": None
        })
        return pe_info

    pe_sig = data[e_lfanew:e_lfanew+4]
    if pe_sig != b'PE\x00\x00':
        pe_info["is_corrupted"] = True
        pe_info["corruption_indicators"].append({
            "type": "INVALID_PE_SIGNATURE",
            "severity": "HIGH",
            "description": f"Expected the PE signature at offset {hex(e_lfanew)}, found {repr(pe_sig)}.",
            "mitre_technique": None
        })
        return pe_info

    pe_info["is_pe"] = True

    # Try pefile for complete extraction
    if PEFILE_AVAILABLE:
        try:
            pe = pefile.PE(data=data, fast_load=True)
            # Parse imports for the imphash and a short, explainable set of
            # process-access APIs. Other PE directories add work without
            # findings the interface currently needs to explain.
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            ])

            # These imported APIs can access or modify another process. Their
            # presence describes capability only; normal debuggers and security
            # tools can import them too.
            process_access_apis = {
                "openprocess", "ntopenprocess", "virtualallocex",
                "ntallocatevirtualmemory", "writeprocessmemory",
                "ntwritevirtualmemory", "createremotethread", "ntcreatethreadex",
            }
            imported_capabilities = set()
            for descriptor in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imported in descriptor.imports:
                    if not imported.name:
                        continue
                    api_name = imported.name.decode("ascii", errors="ignore")
                    if api_name.casefold() in process_access_apis:
                        imported_capabilities.add(api_name)
            pe_info["suspicious_imports"] = sorted(imported_capabilities, key=str.casefold)
            
            # File header
            pe_info["machine"] = hex(pe.FILE_HEADER.Machine)
            pe_info["machine_desc"] = "x86 (32-bit)" if pe.FILE_HEADER.Machine == 0x14c else "x64 (AMD64)" if pe.FILE_HEADER.Machine == 0x8664 else "ARM/Other"
            pe_info["compile_timestamp"] = pe.FILE_HEADER.TimeDateStamp
            
            if pe.FILE_HEADER.TimeDateStamp in (0, 0xFFFFFFFF):
                pe_info["compile_datetime"] = "No meaningful timestamp in PE header"
            else:
                try:
                    dt = datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, tz=datetime.timezone.utc)
                    pe_info["compile_datetime"] = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                except Exception:
                    pe_info["compile_datetime"] = "INVALID_TIMESTAMP"

            # Optional header
            if hasattr(pe, 'OPTIONAL_HEADER'):
                pe_info["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
                pe_info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
                pe_info["subsystem"] = pe.OPTIONAL_HEADER.Subsystem
                
            # Sections
            sections_list = []
            for sec in pe.sections:
                name = sec.Name.decode('ascii', errors='ignore').strip('\x00')
                vsize = sec.Misc_VirtualSize
                rsize = sec.SizeOfRawData
                rptr = sec.PointerToRawData
                sec_entropy = calculate_shannon_entropy(sec.get_data())
                
                # Anomaly check: Virtual size vs Raw size
                anomaly = None
                if rsize == 0 and vsize > 0:
                    anomaly = "UNINITIALIZED_MEMORY_SECTION"
                elif sec_entropy > 7.5:
                    anomaly = "HIGH_ENTROPY_SECTION"
                elif vsize > rsize * 5:
                    anomaly = "VIRTUAL_SIZE_LARGER_THAN_RAW"

                sections_list.append({
                    "name": name,
                    "virtual_address": hex(sec.VirtualAddress),
                    "virtual_size": hex(vsize),
                    "raw_size": hex(rsize),
                    "entropy": sec_entropy,
                    "anomaly": anomaly
                })
            pe_info["sections"] = sections_list
            
            # Imphash
            try:
                pe_info["imphash"] = pe.get_imphash()
            except Exception:
                pass
                
            # Debug directory
            if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
                for debug_entry in pe.DIRECTORY_ENTRY_DEBUG:
                    debug_type = getattr(debug_entry.struct, "Type", None)
                    if debug_type == 16:
                        pe_info["reproducible_build_marker"] = True
                    if debug_type == 2:
                        pe_info["debug_timestamp"] = debug_entry.struct.TimeDateStamp
                        if hasattr(debug_entry, 'entry') and hasattr(debug_entry.entry, 'PdbFileName'):
                            pe_info["debug_pdb_path"] = debug_entry.entry.PdbFileName.decode('utf-8', errors='ignore').strip('\x00')

                if pe_info["reproducible_build_marker"]:
                    pe_info["compile_datetime"] = "Not a wall-clock time (deterministic build marker)"

            # Rich Header (Visual Studio compiler toolchain fingerprint)
            if hasattr(pe, 'RICH_HEADER') and pe.RICH_HEADER:
                pe_info["rich_header"] = {
                    "key": hex(pe.RICH_HEADER.checksum),
                    "records_count": len(pe.RICH_HEADER.values) // 2 if hasattr(pe.RICH_HEADER, 'values') else 0
                }

        except Exception as ex:
            pe_info["is_corrupted"] = True
            pe_info["corruption_indicators"].append({
                "type": "PE_PARSER_EXCEPTION",
                "severity": "CRITICAL",
                "description": f"The PE parser stopped while reading this structure: {str(ex)}.",
                "mitre_technique": None
            })

    return pe_info
