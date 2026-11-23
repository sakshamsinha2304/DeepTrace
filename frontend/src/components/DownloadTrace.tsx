import React from 'react';
import { Download, Globe2, MonitorDown } from 'lucide-react';
import { ForensicAnalysis } from '../types/forensics';

const TraceValue: React.FC<{ label: string; value: string }> = ({ label, value }) => (
  <div className="trace-value">
    <span>{label}</span>
    <strong>{value}</strong>
  </div>
);

const formatTraceTime = (value?: string | null) => {
  if (!value) return '';
  const normalized = value.replace(/ UTC$/, 'Z').replace(' ', 'T').replace(/(\.\d{3})\d+(?=Z$)/, '$1');
  const date = new Date(normalized);
  if (Number.isNaN(date.valueOf())) return value;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${String(date.getUTCDate()).padStart(2, '0')} ${months[date.getUTCMonth()]} ${date.getUTCFullYear()} · ${String(date.getUTCHours()).padStart(2, '0')}:${String(date.getUTCMinutes()).padStart(2, '0')} UTC`;
};

export const DownloadTrace: React.FC<{ analysis: ForensicAnalysis }> = ({ analysis }) => {
  const provenance = analysis.provenance;
  const record = provenance.browser_download;
  const zone = provenance.zone_identifier;
  const matched = Boolean(record?.matched);
  const hasZone = zone?.zone_id !== undefined && zone?.zone_id !== null;
  const downloadValues = [
    record?.browser && { label: 'Browser', value: record.browser },
    record?.match_basis && { label: 'Matched by', value: record.match_basis },
    record?.download_started_at && { label: 'Download started', value: formatTraceTime(record.download_started_at) },
    record?.download_completed_at && { label: 'Download completed', value: formatTraceTime(record.download_completed_at) },
    record?.original_url && { label: 'Source URL', value: record.original_url },
    record?.final_url && record.final_url !== record.original_url && { label: 'Final URL', value: record.final_url },
    record?.page_url && { label: 'Page URL', value: record.page_url },
    record?.referrer_url && { label: 'Referrer URL', value: record.referrer_url },
  ].filter((item): item is { label: string; value: string } => Boolean(item));
  const zoneValues = [
    hasZone && { label: 'Zone ID', value: `${zone!.zone_id}${zone!.zone_id === 3 ? ' · Internet' : ''}` },
    zone?.host_url && { label: 'Host URL', value: zone.host_url },
    zone?.referrer_url && { label: 'Referrer URL', value: zone.referrer_url },
  ].filter((item): item is { label: string; value: string } => Boolean(item));

  if (!matched && !hasZone) {
    const readable = provenance.browser_profiles_read?.length || 0;
    const checked = provenance.browser_profiles_checked?.length || 0;
    const unavailable = provenance.browser_profiles_unavailable?.length || 0;
    const note = provenance.browser_lookup_note?.toLowerCase() || '';
    const message = note.includes('multiple')
      ? 'Multiple browser records matched; no single source was assigned.'
      : note.includes('was not run')
        ? 'Browser history was not checked.'
      : readable > 0 && unavailable > 0
        ? 'No match in readable profiles; some profiles were unavailable.'
      : readable > 0
        ? 'No browser download record found.'
        : checked > 0
          ? 'Browser history was unavailable.'
          : 'No supported browser profile was found.';
    return <div className="trace-empty">{message}</div>;
  }

  return <section className="trace-panel">
    {(matched || hasZone) && <div className={`trace-status ${matched ? 'matched' : 'zone'}`}>
      {matched ? <MonitorDown size={19}/> : <Globe2 size={19}/>}
      <div>
        <strong>{matched ? 'Browser download record' : 'Windows download marker'}</strong>
        <p>{matched ? `${record?.browser || 'Browser'} · ${record?.match_basis || 'download record'}` : `ZoneId ${zone?.zone_id}${zone?.zone_id === 3 ? ' · Internet' : ''}`}</p>
      </div>
    </div>}

    <div className="trace-grid">
      {downloadValues.length > 0 && <article className="data-card">
        <h3><Download size={16}/>Download record</h3>
        {downloadValues.map(item => <TraceValue key={item.label} {...item}/>) }
      </article>}

      {zoneValues.length > 0 && <article className="data-card">
        <h3><Globe2 size={16}/>Zone.Identifier</h3>
        {zoneValues.map(item => <TraceValue key={item.label} {...item}/>) }
      </article>}
    </div>
  </section>;
};
