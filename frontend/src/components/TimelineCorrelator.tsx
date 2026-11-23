import React from 'react';
import { AlertTriangle, History } from 'lucide-react';
import { ForensicTimeline } from '../types/forensics';

interface TimelineCorrelatorProps {
  timeline: ForensicTimeline;
}

export const TimelineCorrelator: React.FC<TimelineCorrelatorProps> = ({ timeline }) => {
  if (!timeline.events.length && !timeline.timestamp_discrepancy) return null;

  return <div className="clean-card">
    <div className="clean-card-header">
      <div className="clean-card-title"><History size={16}/><span>Download and file timestamp records</span></div>
      <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>Browser history, Windows file times, and PE metadata</span>
    </div>

    {timeline.timestamp_discrepancy && <div className="clean-alert danger">
      <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: '2px' }}/>
      <div>
        <div style={{ fontWeight: 600, marginBottom: '2px' }}>Timestamp difference found</div>
        <div style={{ color: 'var(--text-secondary)' }}>A timestamp difference was detected.</div>
      </div>
    </div>}

    {timeline.events.length > 0 && <table className="timeline-table">
      <thead><tr><th>Timestamp (UTC)</th><th>Recorded event</th><th>Source</th></tr></thead>
      <tbody>{timeline.events.map((event, idx) => {
        const isHostReported = event.status === 'HOST_REPORTED';
        return <tr key={idx}>
          <td style={{ fontFamily: 'var(--font-mono)', color: isHostReported ? 'var(--accent-blue)' : 'var(--text-main)' }}>{event.timestamp_iso}</td>
          <td style={{ fontWeight: 500 }}>{event.event.replace(/_/g, ' ')}</td>
          <td style={{ color: 'var(--text-secondary)', fontSize: '12px' }}>{event.source}</td>
        </tr>;
      })}</tbody>
    </table>}
  </div>;
};
