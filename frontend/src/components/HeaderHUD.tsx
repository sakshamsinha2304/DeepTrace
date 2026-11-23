import React from 'react';
import { Shield } from 'lucide-react';

type Page = 'analyze' | 'history';
interface Props { page: Page; onNavigate: (page: Page) => void; }

const links: [Page, string][] = [['analyze', 'Analyze'], ['history', 'History']];

export const HeaderHUD: React.FC<Props> = ({ page, onNavigate }) => (
  <header className="app-header">
    <div className="header-inner">
      <button className="brand" onClick={() => onNavigate('analyze')} aria-label="DeepTrace">
        <span className="brand-mark"><Shield size={18}/></span>
        <span>DeepTrace</span>
      </button>
      <nav aria-label="Main navigation">
        {links.map(([key, label]) => <button key={key} className={page === key ? 'selected' : ''} aria-current={page === key ? 'page' : undefined} onClick={() => onNavigate(key)}>{label}</button>)}
      </nav>
    </div>
  </header>
);
