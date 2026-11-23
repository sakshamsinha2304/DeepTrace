import React, { useState } from 'react';
import { Binary, Search } from 'lucide-react';
import { EntropyBlock, ExtractedString } from '../types/forensics';

interface HexEntropyInspectorProps {
  syntheticBytes: string;
  overallEntropy: number;
  entropyBlocks?: EntropyBlock[];
  extractedStrings?: ExtractedString[];
}

export const HexEntropyInspector: React.FC<HexEntropyInspectorProps> = ({
  syntheticBytes,
  overallEntropy,
  entropyBlocks = [],
  extractedStrings = []
}) => {
  const [stringFilter, setStringFilter] = useState<'ALL' | 'SUSPICIOUS'>('ALL');
  const stringCount = extractedStrings.length;
  const stringCountLabel = `${stringCount} string${stringCount === 1 ? '' : 's'} found`;

  const cleanHex = syntheticBytes.replace(/\s+/g, '');
  const rows = [];
  for (let i = 0; i < Math.min(cleanHex.length, 512); i += 32) {
    const chunk = cleanHex.substring(i, i + 32);
    const offsetHex = (i / 2).toString(16).padStart(8, '0').toUpperCase();
    
    const bytesArr = [];
    let asciiStr = '';
    for (let j = 0; j < chunk.length; j += 2) {
      const bHex = chunk.substring(j, j + 2);
      bytesArr.push(bHex);
      const bVal = parseInt(bHex, 16);
      if (bVal >= 32 && bVal <= 126) {
        asciiStr += String.fromCharCode(bVal);
      } else {
        asciiStr += '.';
      }
    }
    rows.push({ offset: offsetHex, bytes: bytesArr, ascii: asciiStr });
  }

  const filteredStrings = extractedStrings.filter(s => {
    if (stringFilter === 'SUSPICIOUS') return s.suspicious;
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div className="clean-card">
        <div className="clean-card-header">
          <div className="clean-card-title">
            <span>Byte randomness ({overallEntropy.toFixed(2)} / 8.00)</span>
          </div>
          <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
            Compressed and encrypted data often score high.
          </span>
        </div>

        {entropyBlocks.length > 0 ? (
          <div>
            <div className="entropy-graph-container">
              {entropyBlocks.map((block, idx) => {
                const heightPct = Math.min(100, Math.max(10, (block.entropy / 8.0) * 100));
                const isPacked = block.entropy >= 7.2;

                return (
                  <div
                    key={idx}
                    className={`entropy-bar-col ${isPacked ? 'packed' : ''}`}
                    style={{ height: `${heightPct}%` }}
                    title={`Block ${block.block_index}: Entropy ${block.entropy.toFixed(2)} (${block.status})`}
                  />
                );
              })}
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '8px', fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
              <span>Offset 0x00000000</span>
              <span style={{ color: 'var(--accent-amber)' }}>Threshold: 7.20</span>
              <span>Offset EOF</span>
            </div>
          </div>
        ) : (
          <div style={{ padding: '1rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
            Byte randomness: {overallEntropy.toFixed(2)} / 8.00
          </div>
        )}
      </div>

      {/* Disassembly & Carved Strings 2-Column */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '1.25rem' }}>
        {/* Hex Viewer */}
        <div className="clean-card">
          <div className="clean-card-header">
            <div className="clean-card-title">
              <Binary size={16} />
              <span>Hex preview</span>
            </div>
            <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
              First 256 bytes
            </span>
          </div>

          <div className="clean-hex-box">
            {rows.map((row, idx) => (
              <div key={idx} className="hex-line">
                <span className="hex-offset-col">0x{row.offset}</span>
                <div className="hex-bytes-col">
                  {row.bytes.map((b, bIdx) => {
                    let color = 'inherit';
                    if (b === 'FF' || b === '90') color = 'var(--accent-red)';
                    else if (b === '4D' || b === '5A' || b === '50' || b === '45') color = 'var(--accent-green)';
                    return (
                      <span key={bIdx} style={{ marginRight: '6px', color }}>
                        {b}
                      </span>
                    );
                  })}
                </div>
                <span className="hex-ascii-col">{row.ascii}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Carved Strings */}
        <div className="clean-card">
          <div className="clean-card-header">
            <div className="clean-card-title">
              <Search size={16} />
              <span>Other extracted strings · {stringCountLabel}</span>
            </div>
            <div style={{ display: 'flex', gap: '4px' }}>
              <button
                className={`btn-clean-secondary ${stringFilter === 'ALL' ? 'active' : ''}`}
                style={{ fontSize: '11px', padding: '2px 8px' }}
                onClick={() => setStringFilter('ALL')}
              >
                All
              </button>
              <button
                className={`btn-clean-secondary ${stringFilter === 'SUSPICIOUS' ? 'active' : ''}`}
                style={{ fontSize: '11px', padding: '2px 8px' }}
                onClick={() => setStringFilter('SUSPICIOUS')}
              >
                Suspicious
              </button>
            </div>
          </div>

          <div style={{ maxHeight: '320px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {filteredStrings.length > 0 ? (
              filteredStrings.map((str, idx) => (
                <div
                  key={idx}
                  style={{
                    background: 'var(--bg-card-subtle)',
                    border: '1px solid var(--border-muted)',
                    borderRadius: '4px',
                    padding: '6px 10px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '2px',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '12px'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>{str.offset}</span>
                    <span style={{ color: str.suspicious ? 'var(--accent-amber)' : 'var(--text-muted)', fontSize: '11px' }}>
                      {str.category}
                    </span>
                  </div>
                  <div style={{ color: str.suspicious ? 'var(--accent-blue)' : 'var(--text-main)', wordBreak: 'break-all' }}>
                    {str.value}
                  </div>
                </div>
              ))
            ) : (
              <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                No strings in this filter.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
