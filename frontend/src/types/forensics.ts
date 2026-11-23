export interface Hashes {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface PESection {
  name: string;
  virtual_address: string;
  virtual_size: string;
  raw_size: string;
  entropy: number;
  anomaly?: string | null;
}

export interface PEInfo {
  is_pe: boolean;
  is_corrupted: boolean;
  corruption_indicators: Array<{
    type: string;
    severity: string;
    description: string;
    mitre_technique: string | null;
  }>;
  imphash?: string | null;
  compile_timestamp?: number | null;
  compile_datetime?: string | null;
  debug_timestamp?: number | null;
  debug_pdb_path?: string | null;
  reproducible_build_marker?: boolean;
  machine?: string;
  machine_desc?: string;
  sections?: PESection[];
  suspicious_imports?: string[];
  rich_header?: {
    key: string;
    records_count: number;
  } | null;
}

export interface CorruptionInfo {
  is_corrupted: boolean;
  verdict: string;
  analysis_note?: string;
  indicators: Array<{
    type: string;
    severity: string;
    description: string;
    mitre_technique: string | null;
  }>;
}

export interface HeaderAnalysisData {
  anomaly_mechanism: string;
  restored_e_lfanew: string;
  restored_pe_signature: string;
  checksum_recalculated: string;
  reconstructed_vector: {
    true_compile_date: string;
    observed_compile_date: string;
    recovered_c2: string;
    recovered_delivery_vector: string;
    recovered_apis: string[];
  };
}

export interface TimelineEvent {
  event: string;
  timestamp_raw: number;
  timestamp_iso: string;
  source: string;
  status: string;
}

export interface ForensicTimeline {
  timestamp_discrepancy?: boolean;
  comparison_available?: boolean;
  timestamp_comparison_basis?: 'PE_AND_DEBUG' | 'PE_AND_HOST' | 'DETERMINISTIC_BUILD' | null;
  discrepancy_severity: string;
  discrepancy_analysis: string;
  events: TimelineEvent[];
}

export interface KillChainStep {
  step_number: number;
  phase: string;
  name: string;
  mitre_id: string;
  description: string;
  source_provenance: string;
  evidence: string;
}

export interface SourceOrigin {
  zone_id?: number | null;
  zone_desc?: string | null;
  host_url?: string | null;
  host_url_source?: string | null;
  referrer_url?: string | null;
  staging_ip?: string | null;
  staging_port?: number | null;
  user_agent?: string | null;
  browser?: string | null;
  download_started_at?: string | null;
  download_completed_at?: string | null;
  download_original_url?: string | null;
  download_page_url?: string | null;
  download_match_basis?: string | null;
}

export interface BrowserDownloadRecord {
  matched: boolean;
  match_basis: string;
  browser: string;
  download_started_at?: string | null;
  download_completed_at?: string | null;
  original_url?: string | null;
  final_url?: string | null;
  page_url?: string | null;
  referrer_url?: string | null;
}

export interface FileProvenance {
  acquisition_method: string;
  file_created_at?: string | null;
  file_modified_at?: string | null;
  file_times_note?: string;
  browser_download?: BrowserDownloadRecord | null;
  browser_profiles_checked?: string[];
  browser_profiles_read?: string[];
  browser_profiles_unavailable?: string[];
  browser_lookup_note?: string;
  zone_identifier?: {
    zone_id: number | null;
    host_url: string | null;
    referrer_url: string | null;
  };
}

export interface AttackVector {
  likely_entry_vector?: string;
  vector_confidence: 'High' | 'Medium' | 'Low' | 'Insufficient evidence';
  supporting_evidence: string[];
  delivery_description: string;
  mitre_initial_access: string;
  source_origin: SourceOrigin;
  kill_chain_steps: KillChainStep[];
  extracted_pdbs?: string[];
  extracted_ips?: string[];
  extracted_urls?: string[];
}

export interface FeatureAttribution {
  feature: string;
  points: number;
  description: string;
}

export interface StaticTriage {
  method: string;
  risk_index: number;
  unadjusted_risk_index?: number;
  signature_adjustment?: number;
  classification: string;
  feature_attributions: FeatureAttribution[];
  precision_rating: string;
}

export interface AuthenticodeResult {
  status: 'VALID' | 'NOT_SIGNED' | 'INVALID' | 'UNAVAILABLE' | 'NOT_APPLICABLE';
  publisher?: string | null;
  subject?: string | null;
  issuer?: string | null;
  thumbprint?: string | null;
  valid_from?: string | null;
  valid_until?: string | null;
  windows_status?: string | null;
  status_message?: string | null;
  verification_scope?: string | null;
  note: string;
}

export interface YaraMatch {
  rule_id: string;
  title: string;
  description: string;
  technique_id?: string | null;
  technique_name?: string | null;
  technique_url?: string | null;
}

export interface YaraDetection {
  status: 'MATCHES' | 'NO_MATCH' | 'UNAVAILABLE' | 'TIMEOUT';
  engine: string;
  rule_count: number;
  matches: YaraMatch[];
  note: string;
}

export interface EicarTestResult {
  status: 'MATCHED' | 'NOT_FOUND' | 'PARTIAL';
  name: string;
  classification: string;
  matched_location?: string | null;
  note: string;
}

export interface MalconvDetection {
  status: 'SCORED' | 'NOT_APPLICABLE' | 'UNAVAILABLE';
  model: string;
  score?: number | null;
  label?: 'MODEL_FLAG' | 'NO_MODEL_FLAG' | null;
  threshold?: number;
  bytes_scored?: number;
  max_bytes?: number;
  top_regions?: Array<{
    start_offset: string;
    end_offset: string;
    filter_count: number;
  }>;
  note: string;
}

export interface AntivirusDetection {
  threat_name: string;
  severity?: string | null;
  category?: string | null;
  detection_type?: string | null;
  detection_source?: string | null;
  signature_version?: string | null;
  engine_version?: string | null;
  detected_at?: string | null;
}

export interface AntivirusScan {
  status: 'DETECTED' | 'NO_DETECTION' | 'UNAVAILABLE';
  engine: string;
  detections: AntivirusDetection[];
  note: string;
  exclusion_check?: string;
}

export interface ThreatIntelResult {
  status: 'NOT_REQUESTED' | 'NOT_CONFIGURED' | 'AUTH_FAILED' | 'FOUND' | 'RELATED_MATCHES' | 'NO_MATCH' | 'UNAVAILABLE';
  source: string;
  signature?: string | null;
  first_seen?: string | null;
  file_name?: string | null;
  file_type?: string | null;
  delivery_method?: string | null;
  record_url?: string | null;
  tags?: string[];
  imphash?: string | null;
  related_sample_count?: number;
  related_signatures?: string[];
  related_samples?: Array<{
    signature?: string | null;
    file_name?: string | null;
    first_seen?: string | null;
    sha256?: string | null;
    record_url?: string | null;
  }>;
  note: string;
}

export interface PrimaryFinding {
  status: 'DETECTED' | 'THREAT_INTEL_MATCH' | 'TEST_PATTERN' | 'NEEDS_REVIEW' | 'NO_DETECTION' | 'UNVERIFIED';
  title: string;
  message: string;
  source: string;
}

export interface ExtractedString {
  offset: string;
  encoding: string;
  value: string;
  category: string;
  matched_apis?: string[];
  suspicious: boolean;
}

export interface EntropyBlock {
  block_index: number;
  start_offset: string;
  end_offset: string;
  size: number;
  entropy: number;
  status: string;
}

export interface ForensicAnalysis {
  analysis_time_ms?: number;
  hashes: Hashes;
  overall_entropy: number;
  entropy_blocks?: EntropyBlock[];
  extracted_strings?: ExtractedString[];
  pe_info: PEInfo;
  corruption_info: CorruptionInfo;
  binary_surgeon?: HeaderAnalysisData;
  timeline: ForensicTimeline;
  attack_vector: AttackVector;
  provenance: FileProvenance;
  static_triage: StaticTriage;
  authenticode?: AuthenticodeResult;
  yara_detection?: YaraDetection;
  eicar_test?: EicarTestResult;
  malconv_detection?: MalconvDetection;
  antivirus_scan?: AntivirusScan;
  threat_intel?: ThreatIntelResult;
  primary_finding?: PrimaryFinding;
}

export interface ForensicSample {
  id: string;
  name: string;
  file_size: number;
  mime_type: string;
  target_category: string;
  description: string;
}
