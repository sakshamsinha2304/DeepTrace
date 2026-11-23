import React from 'react';
import { Layers } from 'lucide-react';
import { CorruptionInfo, PEInfo } from '../types/forensics';

interface CorruptionDiagnosticsProps {
  corruptionInfo: CorruptionInfo;
  peInfo: PEInfo;
}

export const CorruptionDiagnostics: React.FC<CorruptionDiagnosticsProps> = ({
  corruptionInfo,
  peInfo
}) => {
  const isCorrupted = corruptionInfo.is_corrupted;
  const hasStructureIssue = isCorrupted || corruptionInfo.indicators.length > 0;
  const indicatorNames: Record<string, string> = {
    TRUNCATED_DOS_HEADER: 'Incomplete file header',
    MALFORMED_E_LFANEW: 'File header points outside the file',
    INVALID_PE_SIGNATURE: 'Invalid PE signature',
    PE_PARSER_EXCEPTION: 'File structure read error'
  };
  const sectionNotes: Record<string, string> = {
    UNINITIALIZED_MEMORY_SECTION: 'Empty on disk',
    HIGH_ENTROPY_SECTION: 'High randomness',
    VIRTUAL_SIZE_LARGER_THAN_RAW: 'Size mismatch'
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {hasStructureIssue && <div className="clean-card">
        <div className="clean-card-header">
          <div className="clean-card-title">
            <Layers size={16} />
            <span>File structure</span>
          </div>
          <span
            style={{
              fontSize: '12px',
              fontWeight: 600,
              padding: '2px 8px',
              borderRadius: '4px',
              background: 'var(--accent-red-bg)',
              color: 'var(--accent-red)'
            }}
          >
            {'Issue detected'}
          </span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {corruptionInfo.indicators.length > 0 ? (
            corruptionInfo.indicators.map((ind, idx) => (
              <div
                key={idx}
                style={{
                  background: 'var(--bg-card-subtle)',
                  border: '1px solid var(--border-muted)',
                  borderLeft: '3px solid var(--accent-red)',
                  borderRadius: '6px',
                  padding: '0.85rem 1rem',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '4px'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-main)' }}>
                    {indicatorNames[ind.type] || ind.type.replace(/_/g, ' ').toLowerCase()}
                  </span>
                  {ind.mitre_technique && <span className="mitre-chip">MITRE {ind.mitre_technique}</span>}
                </div>
                <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
                  {ind.description}
                </p>
              </div>
            ))
            ) : <p className="timeline-note">The file structure check flagged a problem.</p>}
        </div>
      </div>}

      {peInfo.is_pe && (
        <div className="clean-card">
          <div className="clean-card-header">
            <div className="clean-card-title">
            <span>Imported process functions</span>
            </div>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
              File import list
            </span>
          </div>
          {peInfo.suspicious_imports && peInfo.suspicious_imports.length > 0 ? (
            <>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                {peInfo.suspicious_imports.map((name) => (
                  <code key={name} className="monospace">{name}</code>
                ))}
              </div>
              <p className="timeline-note">These functions are listed in the executable's imports.</p>
            </>
          ) : (
            <p className="timeline-note">No process-access imports found.</p>
          )}
        </div>
      )}

      {/* PE Section Table Alignment */}
      {peInfo.sections && peInfo.sections.length > 0 && (
        <div className="clean-card">
          <div className="clean-card-header">
            <div className="clean-card-title">
              <span>Section layout</span>
            </div>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
              Sizes in memory and on disk
            </span>
          </div>

          <table className="timeline-table">
            <thead>
              <tr>
                <th>Section</th>
                <th>Load address</th>
                <th>Memory size</th>
                <th>File size</th>
                <th>Randomness</th>
                <th>Finding</th>
              </tr>
            </thead>
            <tbody>
              {peInfo.sections.map((sec, idx) => (
                <tr key={idx}>
                  <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--accent-blue)' }}>
                    {sec.name}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                    {sec.virtual_address}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>
                    {sec.virtual_size}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>
                    {sec.raw_size}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: sec.entropy > 7.2 ? 'var(--accent-red)' : 'var(--text-main)' }}>
                    {sec.entropy.toFixed(2)}
                  </td>
                  <td>
                    {sec.anomaly ? (
                      <span style={{ fontSize: '11px', color: 'var(--accent-amber)', background: 'var(--accent-amber-bg)', padding: '2px 6px', borderRadius: '4px' }}>
                        {/^UPX[01]$/i.test(sec.name) ? `Packed marker (${sec.name.toUpperCase()})` : sectionNotes[sec.anomaly] || sec.anomaly.replace(/_/g, ' ').toLowerCase()}
                      </span>
                    ) : (
                      <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        {/^UPX[01]$/i.test(sec.name) ? `Packed marker (${sec.name.toUpperCase()})` : '—'}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
