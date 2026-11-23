import React, { useState } from 'react';
import { AlertCircle, Check, Copy, FileUp, LoaderCircle, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ForensicAnalysis } from '../types/forensics';
import { getPrimaryFinding } from '../engine/primaryFinding';
import { CorruptionDiagnostics } from './CorruptionDiagnostics';
import { HexEntropyInspector } from './HexEntropyInspector';
import { TimelineCorrelator } from './TimelineCorrelator';
import { DownloadTrace } from './DownloadTrace';

interface Props {
  analysis: ForensicAnalysis | null;
  filename: string;
  fileSize: number;
  fileModifiedTime: number | null;
  syntheticBytes: string;
  isAnalyzing: boolean;
  error: string;
  onFileUpload: (file: File) => void;
  onLocalFileChoose: () => void;
}

type Tab = 'summary' | 'trace' | 'technical';
const formatSize = (bytes: number) => bytes < 1024 * 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1024 / 1024).toFixed(2)} MB`;
const formatAnalysisTime = (milliseconds?: number) => milliseconds === undefined ? '' : milliseconds < 1000 ? `${milliseconds} ms` : `${(milliseconds / 1000).toFixed(1)} s`;
const parseDisplayDate = (value: string) => new Date(value.replace(/ UTC$/, 'Z').replace(' ', 'T').replace(/(\.\d{3})\d+(?=Z$)/, '$1'));
const formatSimpleDate = (value?: string | null) => {
  if (!value) return '';
  const date = parseDisplayDate(value);
  if (Number.isNaN(date.valueOf())) return value;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${String(date.getUTCDate()).padStart(2, '0')} ${months[date.getUTCMonth()]} ${date.getUTCFullYear()}`;
};
const formatEventTime = (value: string) => {
  const date = parseDisplayDate(value);
  if (Number.isNaN(date.valueOf())) return value;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${String(date.getUTCDate()).padStart(2, '0')} ${months[date.getUTCMonth()]} ${date.getUTCFullYear()} · ${String(date.getUTCHours()).padStart(2, '0')}:${String(date.getUTCMinutes()).padStart(2, '0')} UTC`;
};

export const ScannerWorkspace: React.FC<Props> = ({ analysis, filename, fileSize, fileModifiedTime, syntheticBytes, isAnalyzing, error, onFileUpload, onLocalFileChoose }) => {
  const [tab, setTab] = useState<Tab>('summary');
  const [copied, setCopied] = useState(false);
  const upload = (file?: File) => { if (file && !isAnalyzing) { onFileUpload(file); setTab('summary'); } };
  const copy = async () => {
    if (!analysis) return;
    try { await navigator.clipboard.writeText(analysis.hashes.sha256); setCopied(true); setTimeout(() => setCopied(false), 1600); }
    catch { /* Clipboard access can be disabled by the browser. */ }
  };
  return <section className="analysis-workspace" id="scan">
    <div className="section-heading">
      <div><h2>Select a file</h2></div>
    </div>

    <div className={`upload-panel ${isAnalyzing ? 'is-loading' : ''}`} onDragOver={event => event.preventDefault()} onDrop={event => { event.preventDefault(); upload(event.dataTransfer.files[0]); }}>
      <div className="drop-prompt" aria-live="polite">
        {isAnalyzing ? <LoaderCircle className="spin" size={27}/> : <FileUp size={27}/>}<span><strong>{isAnalyzing ? 'Reading and checking the file…' : 'Drop a file here'}</strong><small>{isAnalyzing ? 'Analysis in progress.' : 'Drag and drop a file into this box.'}</small></span>
      </div>
      <button className="button primary" type="button" disabled={isAnalyzing} onClick={onLocalFileChoose}><FileUp size={16}/>Select File</button>
    </div>

    {error && <div className="notice warning" role="alert"><AlertCircle size={18}/><span>{error}</span></div>}
    {!analysis && !isAnalyzing && <>
      <div className="empty-analysis"><Search size={22}/><div><strong>No file selected</strong><p>Choose a file to view its results.</p></div></div>
      <section className="home-overview" aria-labelledby="home-overview-title">
        <div className="home-overview-heading"><h3 id="home-overview-title">What the report checks</h3><span>Three views of one file</span></div>
        <div className="home-overview-grid">
          <article className="home-overview-card"><span className="home-card-number">01</span><div><h4>Threat checks</h4><p>Defender scan, local YARA rules, and known sample hashes.</p></div></article>
          <article className="home-overview-card"><span className="home-card-number">02</span><div><h4>Download details</h4><p>Browser history, Windows download marks, and file times.</p></div></article>
          <article className="home-overview-card"><span className="home-card-number">03</span><div><h4>File structure</h4><p>Format, hashes, sections, embedded strings, and entropy.</p></div></article>
        </div>
      </section>
    </>}

    {analysis && <div id="analysis" className="result-area">
      {(() => {
        const finding = getPrimaryFinding(analysis);
        const FindingIcon = finding.status === 'NO_DETECTION' || finding.status === 'TEST_PATTERN' ? ShieldCheck : ShieldAlert;
        return <>
      <div className={`result-banner ${finding.status.toLowerCase()}`}>
        <div className="finding-content" role="status">
          <span className="finding-mark"><FindingIcon size={21}/></span>
          <div className="finding-copy"><strong>{finding.title}</strong><p>{finding.message}</p></div>
        </div>
        <div className="file-identity">
          <div className="file-identity-name"><span>Analyzed file</span><strong title={filename}>{filename}</strong><small>{formatSize(fileSize)} <i>·</i> {analysis.pe_info.is_pe ? 'Windows executable (.exe)' : 'Other file type'}{formatAnalysisTime(analysis.analysis_time_ms) && <> <i>·</i> Analysis time {formatAnalysisTime(analysis.analysis_time_ms)}</>}</small></div>
          <div className="hash-line"><b>SHA-256</b><code title={analysis.hashes.sha256}>{analysis.hashes.sha256}</code><button className="icon-button" onClick={copy} title="Copy SHA-256" aria-label="Copy SHA-256">{copied ? <Check size={15}/> : <Copy size={15}/>}</button></div>
        </div>
      </div>
      <div className="tabs" role="tablist" aria-label="Analysis report sections">
        {([['summary','Checks'], ['trace','Download details'], ['technical','File details']] as [Tab, string][]).map(([id, label]) => <button type="button" key={id} role="tab" aria-selected={tab === id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>{label}</button>)}
      </div>
      <div className="panel-content" role="tabpanel">
        {tab === 'summary' && <Summary analysis={analysis}/>}
        {tab === 'trace' && <DownloadTrace analysis={analysis}/>}
        {tab === 'technical' && <TechnicalDetails analysis={analysis} syntheticBytes={syntheticBytes} fileModifiedTime={fileModifiedTime}/>}
      </div>
        </>;
      })()}
    </div>}
  </section>;
};

const techniqueLabels: Record<string, string> = {
  'T1027': 'Packed or hidden code', 'T1059.001': 'PowerShell commands', 'T1059.003': 'Command shell',
  'T1059.005': 'Visual Basic script', 'T1105': 'File transfer', 'T1547.001': 'Startup folder',
  'T1053.005': 'Scheduled task', 'T1543.003': 'Windows service', 'T1055': 'Process injection',
  'T1055.012': 'Process hollowing', 'T1003.001': 'LSASS credential access', 'T1056.001': 'Keylogging',
  'T1082': 'System information', 'T1087.001': 'Account discovery', 'T1071.001': 'Web traffic',
  'T1071.004': 'DNS traffic', 'T1560.001': 'File archiving', 'T1622': 'Debugger checks'
};

const Summary: React.FC<{ analysis: ForensicAnalysis }> = ({ analysis }) => {
  const antivirus = analysis.antivirus_scan;
  const threatIntel = analysis.threat_intel;
  const detections = antivirus?.detections || [];
  const detectionLabels = detections.map(item => item.threat_name).filter(Boolean).join(', ');
  const defenderStatus = antivirus?.status === 'DETECTED' ? 'Threat detected' : antivirus?.status === 'NO_DETECTION' ? 'No matching signature' : 'Unavailable';
  const signature = analysis.authenticode;
  const signatureStatus = signature?.status === 'VALID' ? 'Valid' : signature?.status === 'NOT_SIGNED' ? 'Not signed' : signature?.status === 'INVALID' ? 'Invalid' : null;
  const yara = analysis.yara_detection;
  const yaraStatus = yara?.status === 'MATCHES' ? `${yara.matches.length} match${yara.matches.length === 1 ? '' : 'es'}` : yara?.status === 'NO_MATCH' ? 'No matches' : null;
  const model = analysis.malconv_detection;
  const modelScore = model?.status === 'SCORED' && model.score != null ? model.score : null;
  const defenderDetail = antivirus?.status === 'DETECTED'
    ? detectionLabels || 'Threat detected.'
    : antivirus?.status === 'NO_DETECTION'
      ? 'Scan completed.'
      : 'Scan did not run.';
  const defenderDetailWithExclusion = antivirus?.exclusion_check === 'skipped (requires admin)'
    ? `${defenderDetail} · Exclusion check skipped (requires admin).`
    : defenderDetail;

  return <div className="summary-grid">
    <section className="check-list-card">
      <div className="summary-heading"><h3>Checks</h3></div>
      <CheckRow title="Microsoft Defender" value={defenderStatus} detail={defenderDetailWithExclusion} tone={antivirus?.status === 'DETECTED' ? 'alert' : 'neutral'} />
      {(threatIntel?.status === 'FOUND' || threatIntel?.status === 'RELATED_MATCHES') && <CheckRow title="MalwareBazaar" value={threatIntel.status === 'FOUND' ? 'Exact hash record' : 'Related import-hash records'} detail={threatIntel.status === 'FOUND' ? `${threatIntel.signature || 'Known sample'}${threatIntel.first_seen ? ` · first seen ${formatSimpleDate(threatIntel.first_seen)}` : ''}` : `${threatIntel.related_sample_count || 0} sample records share this import hash.`} tone={threatIntel.status === 'FOUND' ? 'alert' : 'neutral'} />}
      {yaraStatus && <CheckRow title="YARA rules" value={yaraStatus} detail={yara?.status === 'MATCHES' ? yara.matches.map(match => match.title).join(', ') : `${yara?.rule_count || 0} rules checked.`} tone={yara?.status === 'MATCHES' ? 'review' : 'neutral'} />}
      {signatureStatus && <CheckRow title="Digital signature" value={signatureStatus} detail={signature?.publisher ? `Signed by ${signature.publisher}` : 'Windows signature status'} tone={signature?.status === 'INVALID' ? 'review' : 'neutral'} />}
      {analysis.eicar_test?.status === 'MATCHED' && <CheckRow title="EICAR test pattern" value="Pattern found" detail={`Exact test pattern found${analysis.eicar_test.matched_location ? ` in ${analysis.eicar_test.matched_location}` : ''}.`} tone="test" />}
      {modelScore !== null && <CheckRow title="MalConv model" value={`${modelScore.toFixed(4)} · ${model?.label === 'MODEL_FLAG' ? 'Above threshold' : 'Below threshold'}`} detail={`Threshold ${model?.threshold?.toFixed(2) ?? '0.50'} · first 1 MiB`} tone={model?.label === 'MODEL_FLAG' ? 'review' : 'neutral'} />}
    </section>

    <section className="triage-card">
      <div className="summary-heading"><h3>Rule-based score</h3></div>
      <div className="triage-score"><strong>{analysis.static_triage.risk_index}</strong><span>/ 100</span></div>
      {analysis.static_triage.feature_attributions.some(factor => factor.points > 0) && <ul className="score-reasons">{analysis.static_triage.feature_attributions.filter(factor => factor.points > 0).slice(0, 4).map((factor, index) => <li key={index}><span>{factor.feature}<small>{factor.description}</small></span><b>+{factor.points}</b></li>)}</ul>}
      {!!analysis.static_triage.signature_adjustment && <p className="model-note">Verified publisher ({analysis.static_triage.signature_adjustment} pts)</p>}
    </section>

    {detections.length > 0 && <details className="summary-more"><summary>Detection details</summary>{detections.map((detection, index) => <div className="detail-pair" key={`${detection.threat_name}-${index}`}><strong>{detection.threat_name}</strong><span>{[detection.severity, detection.category, detection.detection_type, detection.detection_source, detection.detected_at && formatEventTime(detection.detected_at), detection.signature_version && `Signature ${detection.signature_version}`, detection.engine_version && `Engine ${detection.engine_version}`].filter(Boolean).join(' · ')}</span></div>)}</details>}
    {threatIntel?.status === 'FOUND' && <details className="summary-more"><summary>Hash record details</summary><div className="detail-pair"><strong>{threatIntel.file_name || threatIntel.signature || 'Known sample'}</strong><span>{[threatIntel.file_type, threatIntel.delivery_method?.replace(/_/g, ' ')].filter(Boolean).join(' · ')}</span></div>{threatIntel.record_url && <a className="threat-intel-link" href={threatIntel.record_url} target="_blank" rel="noreferrer">Open source record</a>}</details>}
    {threatIntel?.status === 'RELATED_MATCHES' && <details className="summary-more"><summary>Related import-hash samples</summary>{threatIntel.related_samples?.filter(sample => sample.signature || sample.file_name).map((sample, index) => <div className="detail-pair" key={`${sample.sha256 || sample.file_name || 'sample'}-${index}`}><strong>{sample.signature || sample.file_name}</strong><span>{[sample.file_name, sample.first_seen ? `First seen ${formatSimpleDate(sample.first_seen)}` : null].filter(Boolean).join(' · ')}</span>{sample.record_url && <a className="threat-intel-link" href={sample.record_url} target="_blank" rel="noreferrer">Open sample record</a>}</div>)}</details>}
    {yara?.matches?.length ? <details className="summary-more"><summary>Pattern matches (YARA)</summary>{yara.matches.map(match => <div className="detail-pair" key={match.rule_id}><strong>{match.title}</strong><span>{match.description}{match.technique_id && <> · MITRE ATT&amp;CK {match.technique_id}: {techniqueLabels[match.technique_id] || match.technique_name || 'Mapped technique'}</>}</span>{match.technique_url && <a className="threat-intel-link" href={match.technique_url} target="_blank" rel="noreferrer">Open MITRE reference</a>}</div>)}</details> : null}
  </div>;
};

const CheckRow: React.FC<{ title: string; value: string; detail: string; tone: 'alert' | 'test' | 'review' | 'neutral' }> = ({ title, value, detail, tone }) => <div className="check-row"><div><strong>{title}</strong><span className={`check-value ${tone}`}>{value}</span></div><p>{detail}</p></div>;

const TechnicalDetails: React.FC<{ analysis: ForensicAnalysis; syntheticBytes: string; fileModifiedTime: number | null }> = ({ analysis, syntheticBytes, fileModifiedTime }) => {
  const modifiedTime = analysis.provenance.file_modified_at || (fileModifiedTime ? `${new Date(fileModifiedTime).toISOString().replace('T', ' ').slice(0, 19)} UTC` : null);
  const modifiedSource = analysis.provenance.acquisition_method === 'Windows local file picker' ? 'Windows file metadata' : 'Browser file metadata';
  const compileTime = analysis.pe_info.compile_datetime;
  const showCompileTime = Boolean(compileTime && !/no meaningful timestamp|invalid_timestamp/i.test(compileTime));
  const urls = analysis.attack_vector.extracted_urls || [];
  const ips = analysis.attack_vector.extracted_ips || [];
  const otherStrings = (analysis.extracted_strings || []).filter(item => item.category !== 'NETWORK_IP' && item.category !== 'NETWORK_URL');
  return <div className="technical-stack">
    <article className="data-card file-details-card"><h3>File properties</h3><dl>
      <dt>Format</dt><dd>{analysis.pe_info.is_pe ? 'Windows executable (.exe)' : 'Other file type'}</dd>
      {analysis.pe_info.machine_desc && <><dt>Architecture</dt><dd>{analysis.pe_info.machine_desc}</dd></>}
      <dt>Byte randomness</dt><dd>{analysis.overall_entropy.toFixed(2)} / 8</dd>
      {showCompileTime && <><dt>PE build time</dt><dd>{compileTime!.includes('deterministic build marker') ? 'Deterministic build marker' : formatEventTime(compileTime!)}</dd></>}
      {analysis.provenance.file_created_at && <><dt>Created on disk</dt><dd>{analysis.provenance.file_created_at}</dd></>}
      {modifiedTime && <><dt>File modified time</dt><dd>{`${modifiedTime} · ${modifiedSource}`}</dd></>}
      {analysis.hashes.sha1 && <><dt>SHA-1</dt><dd className="monospace">{analysis.hashes.sha1}</dd></>}
      {analysis.hashes.md5 && <><dt>MD5</dt><dd className="monospace">{analysis.hashes.md5}</dd></>}
    </dl></article>
    {(urls.length > 0 || ips.length > 0) && <article className="data-card embedded-url-card"><h3>Network strings found in file</h3>{urls.length > 0 && <div className="network-string-list"><strong>URLs</strong>{urls.map((url, index) => <code key={`url-${index}`}>{url}</code>)}</div>}{ips.length > 0 && <div className="network-string-list"><strong>IPv4 addresses</strong>{ips.map((ip, index) => <code key={`ip-${index}`}>{ip}</code>)}</div>}</article>}
    <CorruptionDiagnostics corruptionInfo={analysis.corruption_info} peInfo={analysis.pe_info}/>
    <HexEntropyInspector syntheticBytes={syntheticBytes} overallEntropy={analysis.overall_entropy} entropyBlocks={analysis.entropy_blocks} extractedStrings={otherStrings}/>
    <TimelineCorrelator timeline={analysis.timeline}/>
  </div>;
};
