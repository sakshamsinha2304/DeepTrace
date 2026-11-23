import React, { useMemo, useState } from 'react';
import { Clock3, Search } from 'lucide-react';
import type { PrimaryFinding } from '../types/forensics';

export interface HistoryItem { id: string; filename: string; sha256: string; status: PrimaryFinding['status']; classification: string; message: string; vector: string; timestamp: Date; }
export const AnalysisHistory: React.FC<{ items: HistoryItem[] }> = ({ items }) => {
  const [query, setQuery] = useState(''); const shown = useMemo(() => items.filter(item => `${item.filename} ${item.classification} ${item.message} ${item.vector}`.toLowerCase().includes(query.toLowerCase())), [items, query]);
  return <section className="history-section" id="history"><div className="section-heading"><div><p className="eyebrow">THIS SESSION</p><h2>Analysis history</h2></div><label className="search-field"><Search size={16}/><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search files and findings"/></label></div>{shown.length === 0 ? <div className="history-empty"><Clock3 size={20}/><span>{items.length ? 'No matching analyses.' : 'Completed analyses appear here until this browser session ends.'}</span></div> : <div className="history-table"><div className="history-row head"><span>File</span><span>Primary result</span><span>Acquisition evidence</span><span>Analyzed</span></div>{shown.map(item => <div className="history-row" key={item.id}><span><strong>{item.filename}</strong><small>{item.sha256.slice(0, 16)}…</small></span><span><b className={`history-result ${item.status.toLowerCase()}`}>{item.classification}</b><small>{item.message}</small></span><span>{item.vector}</span><span>{item.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span></div>)}</div>}</section>;
};
