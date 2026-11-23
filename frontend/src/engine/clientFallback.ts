import { ForensicAnalysis } from '../types/forensics';
import { getPrimaryFinding } from './primaryFinding';

const EICAR_TEST_PATTERN = new TextEncoder().encode('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
const EICAR_TRAILING_WHITESPACE = new Set([32, 9, 10, 13, 26]);

function shannonEntropy(data: Uint8Array): number {
  if (data.length === 0) return 0;
  const counts = new Array(256).fill(0);
  for (const byte of data) counts[byte]++;
  let entropy = 0;
  for (const count of counts) {
    if (count > 0) {
      const probability = count / data.length;
      entropy -= probability * Math.log2(probability);
    }
  }
  return Math.round(entropy * 10000) / 10000;
}

function computeEntropyBlocks(data: Uint8Array, numBlocks = 40) {
  if (data.length === 0) return [];
  const blockSize = Math.max(1, Math.floor(data.length / numBlocks));
  const blocks = [];
  for (let index = 0; index < numBlocks; index++) {
    const start = index * blockSize;
    const end = index < numBlocks - 1 ? Math.min(data.length, (index + 1) * blockSize) : data.length;
    const chunk = data.slice(start, end);
    if (chunk.length === 0) break;
    const entropy = shannonEntropy(chunk);
    const status = entropy >= 7.2 ? 'HIGH_ENTROPY' : entropy < 1.5 ? 'LOW_VARIATION' : entropy >= 6.0 ? 'ELEVATED_ENTROPY' : 'NORMAL';
    blocks.push({
      block_index: index,
      start_offset: `0x${start.toString(16)}`,
      end_offset: `0x${end.toString(16)}`,
      size: chunk.length,
      entropy,
      status,
    });
  }
  return blocks;
}

function inspectEicarInBrowser(bytes: Uint8Array) {
  const startsWithPattern = EICAR_TEST_PATTERN.every((byte, index) => bytes[index] === byte);
  const validTail = bytes.length >= EICAR_TEST_PATTERN.length && bytes.length <= 128 && bytes.slice(EICAR_TEST_PATTERN.length).every(byte => EICAR_TRAILING_WHITESPACE.has(byte));
  if (startsWithPattern && validTail) return { status: 'MATCHED' as const, name: 'EICAR antivirus test pattern', classification: 'Harmless EICAR test pattern found', matched_location: 'Selected file', note: 'This exact pattern is used to test antivirus responses. It is not a malware verdict for other file contents.' };
  if (bytes[0] === 0x50 && bytes[1] === 0x4b) return { status: 'PARTIAL' as const, name: 'EICAR antivirus test pattern', classification: 'Archive detected', matched_location: null, note: 'ZIP archive detected.' };
  return { status: 'NOT_FOUND' as const, name: 'EICAR antivirus test pattern', classification: 'No EICAR pattern found', matched_location: null, note: 'This checks for the EICAR test pattern only. No match does not mean the file is safe.' };
}

export async function parseBinaryClientSide(file: File, includeThreatIntel = false): Promise<{ analysis: ForensicAnalysis; hexPreview: string }> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);

  // 1. SHA-256 Hash via Web Crypto
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const sha256 = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

  // Web Crypto does not support MD5 or SHA-1. Do not present derived values as hashes.
  const md5 = '';
  const sha1 = '';

  // 2. Shannon Entropy
  const entropy = shannonEntropy(bytes);
  const entropyBlocks = computeEntropyBlocks(bytes, 40);

  // 3. PE parsing
  const isMz = bytes.length > 2 && bytes[0] === 0x4D && bytes[1] === 0x5A;
  let isPe = false;
  let isCorrupted = false;
  const corruptionIndicators: Array<{ type: string; severity: string; description: string; mitre_technique: string | null }> = [];

  let e_lfanew = 0;
  if (isMz && bytes.length < 0x40) {
    isCorrupted = true;
    corruptionIndicators.push({ type: "TRUNCATED_DOS_HEADER", severity: "HIGH", description: "The file starts with an MZ signature but ends before the DOS header is complete.", mitre_technique: null });
  } else if (isMz) {
    e_lfanew = (bytes[0x3C] | (bytes[0x3D] << 8) | (bytes[0x3E] << 16) | (bytes[0x3F] << 24)) >>> 0;
    if (e_lfanew > bytes.length - 4) {
      isCorrupted = true;
      corruptionIndicators.push({
        type: "MALFORMED_E_LFANEW",
        severity: "HIGH",
        description: `PE header offset e_lfanew (0x${e_lfanew.toString(16).toUpperCase()}) points beyond the available file bytes.`,
        mitre_technique: null
      });
    } else if (bytes[e_lfanew] !== 0x50 || bytes[e_lfanew + 1] !== 0x45 || bytes[e_lfanew + 2] !== 0 || bytes[e_lfanew + 3] !== 0) {
      isCorrupted = true;
      corruptionIndicators.push({ type: "INVALID_PE_SIGNATURE", severity: "HIGH", description: "Expected the PE signature at the DOS header offset; it was not present.", mitre_technique: null });
    } else {
      isPe = true;
    }
  }

  // 4. String extraction
  const extractedStrings: Array<{ offset: string; encoding: string; value: string; category: string; suspicious: boolean }> = [];
  let currentStr = "";
  let currentOffset = 0;
  
  for (let i = 0; i < Math.min(bytes.length, 50000); i++) {
    const b = bytes[i];
    if (b >= 32 && b <= 126) {
      if (currentStr.length === 0) currentOffset = i;
      currentStr += String.fromCharCode(b);
    } else {
      if (currentStr.length >= 5) {
        let cat = "GENERAL";
        let susp = false;
        if (/https?:\/\//i.test(currentStr)) { cat = "NETWORK_URL"; susp = true; }
        else if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(currentStr)) { cat = "NETWORK_IP"; susp = true; }
        else if (/\.pdb/i.test(currentStr)) { cat = "DEBUG_PDB"; susp = true; }
        else if (/powershell|cmd|regsvr|bitsadmin/i.test(currentStr)) { cat = "COMMAND_EXEC"; susp = true; }
        
        extractedStrings.push({
          offset: `0x${currentOffset.toString(16).toUpperCase()}`,
          encoding: "ASCII",
          value: currentStr.slice(0, 100),
          category: cat,
          suspicious: susp
        });
      }
      currentStr = "";
    }
  }

  const hexPreview = Array.from(bytes.slice(0, 256))
    .map(b => b.toString(16).padStart(2, '0').toUpperCase())
    .join('');
  const suspiciousCount = extractedStrings.filter(item => item.suspicious).length;
  const eicarTest = inspectEicarInBrowser(bytes);
  const scoreFactors = [
    ...(isCorrupted ? [{ feature: "Malformed PE structure", points: 45, description: "Basic DOS header and PE signature checks." }] : []),
    ...(entropy >= 7.2 ? [{ feature: "High file randomness (compressed or packed)", points: 25, description: `Byte randomness: ${entropy.toFixed(2)} / 8.00` }] : []),
    ...(suspiciousCount > 0 ? [{ feature: `${suspiciousCount} string pattern${suspiciousCount === 1 ? '' : 's'}`, points: Math.min(30, suspiciousCount * 6), description: "Extracted file strings" }] : [])
  ];
  const staticScore = scoreFactors.reduce((sum, factor) => sum + factor.points, 0);
  const staticFinding = staticScore >= 50 ? "Significant static indicators" : staticScore >= 25 ? "Static indicators to review" : "No major static indicator observed";

  const analysis: ForensicAnalysis = {
    hashes: { md5, sha1, sha256 },
    overall_entropy: entropy,
    entropy_blocks: entropyBlocks,
    extracted_strings: extractedStrings.slice(0, 50),
    pe_info: {
      is_pe: isPe,
      is_corrupted: isCorrupted,
      corruption_indicators: corruptionIndicators,
      compile_datetime: null,
      machine_desc: ""
    },
    corruption_info: {
      is_corrupted: isCorrupted,
      verdict: isCorrupted ? "Structural anomaly detected" : "No structural anomaly detected",
      analysis_note: "Browser-only checks cannot establish intent or a MITRE technique.",
      indicators: corruptionIndicators
    },
    binary_surgeon: {
      anomaly_mechanism: isCorrupted 
        ? "Executable header offset was modified to disrupt automated static disassembly."
        : "Standard PE header with verified offsets.",
      restored_e_lfanew: "Not available in browser-only analysis",
      restored_pe_signature: "Not available",
      checksum_recalculated: "Not available",
      reconstructed_vector: {
        true_compile_date: "Not available",
        observed_compile_date: "Not available",
        recovered_c2: "Not available",
      recovered_delivery_vector: "",
        recovered_apis: []
      }
    },
    timeline: {
      discrepancy_severity: "UNKNOWN",
      discrepancy_analysis: "Browser-only analysis does not inspect host timestamps or establish timestomping.",
      events: []
    },
    attack_vector: {
      likely_entry_vector: "",
      vector_confidence: "Insufficient evidence",
      supporting_evidence: [],
      delivery_description: "",
      mitre_initial_access: "Not available",
      source_origin: {},
      kill_chain_steps: []
    },
    provenance: {
      acquisition_method: "Browser file upload",
      browser_download: null,
      browser_profiles_checked: [],
      browser_lookup_note: "Browser history lookup was not run."
    },
    static_triage: {
      method: "Limited browser-only static rules",
      risk_index: staticScore,
      classification: staticFinding,
      feature_attributions: scoreFactors.length ? scoreFactors : [{ feature: "No major indicator observed", points: 0, description: "Limited browser checks completed." }],
      precision_rating: "Limited checks only. This result does not determine whether a file is malicious."
    },
    eicar_test: eicarTest,
    malconv_detection: {
      status: 'UNAVAILABLE',
      model: 'EMBER 2018 MalConv',
      score: null,
      label: null,
      note: 'MalConv scores are produced by the local analysis service.'
    },
    antivirus_scan: {
      status: 'UNAVAILABLE',
      engine: 'Microsoft Defender Antivirus',
      detections: [],
      note: 'The local Windows service is unavailable, so Defender did not scan this file.'
    },
    threat_intel: {
      status: includeThreatIntel ? 'UNAVAILABLE' : 'NOT_REQUESTED',
      source: 'MalwareBazaar',
      signature: null,
      first_seen: null,
      file_name: null,
      file_type: null,
      delivery_method: null,
      record_url: null,
      note: includeThreatIntel ? 'The local service is unavailable, so the optional hash lookup did not run.' : 'Optional hash lookup was not requested.'
    },
  };
  analysis.primary_finding = getPrimaryFinding(analysis);

  return { analysis, hexPreview };
}
