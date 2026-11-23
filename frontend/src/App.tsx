import React, { useEffect, useState } from 'react';
import { HeaderHUD } from './components/HeaderHUD';
import { ScannerWorkspace } from './components/ScannerWorkspace';
import { AnalysisHistory, HistoryItem } from './components/AnalysisHistory';
import { DownloadTrace } from './components/DownloadTrace';
import { ForensicAnalysis } from './types/forensics';
import { parseBinaryClientSide } from './engine/clientFallback';
import { getPrimaryFinding } from './engine/primaryFinding';
import './styles/cyber-forensics.css';

interface AnalysisResponse {
  filename: string;
  file_size: number;
  file_modified_time?: number | null;
  analysis: ForensicAnalysis;
  synthetic_bytes?: string;
}

export const App: React.FC = () => {
  type Page = 'analyze' | 'history';
  const pageFromHash = (): Page => location.hash.slice(1) === 'history' ? 'history' : 'analyze';
  const [page, setPage] = useState<Page>(pageFromHash);
  const [analysis, setAnalysis] = useState<ForensicAnalysis | null>(null);
  const [filename, setFilename] = useState('No file selected');
  const [fileSize, setFileSize] = useState(0);
  const [fileModifiedTime, setFileModifiedTime] = useState<number | null>(null);
  const [hexPreview, setHexPreview] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [history, setHistory] = useState<HistoryItem[]>([]);

  const addHistory = (name: string, result: ForensicAnalysis) => {
    const finding = getPrimaryFinding(result);
    const vector = result.attack_vector.likely_entry_vector;
    setHistory(items => [{ id: crypto.randomUUID(), filename: name, sha256: result.hashes.sha256, status: finding.status, classification: finding.title, message: finding.message, vector: vector || '', timestamp: new Date() }, ...items].slice(0, 12));
  };
  const acceptResult = (data: AnalysisResponse, fallbackModifiedTime: number | null = null) => {
    setAnalysis(data.analysis); setHexPreview(data.synthetic_bytes || ''); setFilename(data.filename); setFileSize(data.file_size);
    setFileModifiedTime(data.file_modified_time || fallbackModifiedTime); addHistory(data.filename, data.analysis);
  };
  const handleFileUpload = async (file: File) => {
    if (file.size === 0) { setError('The selected file is empty. Choose a non-empty file.'); return; }
    if (file.size > 100 * 1024 * 1024) { setError('Files must be 100 MB or smaller.'); return; }
    setIsAnalyzing(true); setError(''); setAnalysis(null); setFilename(file.name); setFileSize(file.size); setFileModifiedTime(file.lastModified || null);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 180_000);
    try {
      const formData = new FormData(); formData.append('file', file); formData.append('file_modified_time_ms', String(file.lastModified));
      const response = await fetch('/api/analyze-upload', { method: 'POST', body: formData, signal: controller.signal });
      if (!response.ok) {
        let detail = `Analysis service returned ${response.status}.`;
        try { const body = await response.json(); if (body.detail) detail = body.detail; } catch { /* keep status message */ }
        throw new Error(detail);
      }
      const data: AnalysisResponse = await response.json(); acceptResult(data, file.lastModified || null);
    } catch (reason) {
      if (reason instanceof TypeError) {
        if (file.size > 20 * 1024 * 1024) { setError('The local analysis service is unavailable. Browser-only checks are limited to files up to 20 MB. Start the local service, then try again.'); return; }
        try {
          const fallback = await parseBinaryClientSide(file);
          setHexPreview(fallback.hexPreview); setAnalysis(fallback.analysis); setFilename(file.name); setFileSize(file.size); setFileModifiedTime(file.lastModified || null); addHistory(file.name, fallback.analysis); setError('Showing browser-side checks for file bytes and basic file details.');
        }
        catch { setError('The file could not be read by this browser.'); }
      } else {
        setError(reason instanceof Error && reason.name === 'AbortError' ? 'The local analysis did not finish within 3 minutes. Check that the API service is responsive, then retry; the selected file is never executed.' : reason instanceof Error ? reason.message : 'Analysis failed.');
      }
    } finally { window.clearTimeout(timeout); setIsAnalyzing(false); }
  };
  const handleLocalFileChoose = async () => {
    setIsAnalyzing(true); setError('');
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10 * 60_000);
    try {
      const response = await fetch('/api/analyze-local-file', { method: 'POST', headers: { 'X-DeepTrace-Local-Picker': 'open' }, signal: controller.signal });
      if (response.status === 204) return;
      if (!response.ok) {
        let detail = `Analysis service returned ${response.status}.`;
        try { const body = await response.json(); if (body.detail) detail = body.detail; } catch { /* keep status message */ }
        throw new Error(detail);
      }
      const data: AnalysisResponse = await response.json(); acceptResult(data);
    } catch (reason) {
      setError(reason instanceof Error && reason.name === 'AbortError' ? 'The local analysis did not finish within 10 minutes. Check the API service, then retry.' : reason instanceof TypeError ? 'The local analysis service is unavailable. Start the API service and try again.' : reason instanceof Error ? reason.message : 'Could not open the Windows file picker.');
    } finally { window.clearTimeout(timeout); setIsAnalyzing(false); }
  };
  const navigate = (next: Page) => { setPage(next); if (location.hash !== `#${next}`) window.history.pushState(null, '', `#${next}`); window.scrollTo({ top: 0, behavior: 'smooth' }); };
  useEffect(() => { const sync = () => setPage(pageFromHash()); window.addEventListener('hashchange', sync); window.addEventListener('popstate', sync); return () => { window.removeEventListener('hashchange', sync); window.removeEventListener('popstate', sync); }; }, []);
  return <div className="app-shell" id="top"><HeaderHUD page={page} onNavigate={navigate}/><main>
    {page === 'analyze' && <ScannerWorkspace analysis={analysis} filename={filename} fileSize={fileSize} fileModifiedTime={fileModifiedTime} syntheticBytes={hexPreview} isAnalyzing={isAnalyzing} error={error} onFileUpload={handleFileUpload} onLocalFileChoose={handleLocalFileChoose}/>}
    {page === 'history' && <><PageTitle title="Analysis history" desc="Files reviewed during this browser session."/><AnalysisHistory items={history}/></>}
    </main></div>;
};
const PageTitle: React.FC<{title:string;desc:string}> = ({title,desc}) => <section className="workspace-intro"><div><p className="eyebrow">DEEPTRACE</p><h1>{title}</h1><p>{desc}</p></div></section>;
export default App;
