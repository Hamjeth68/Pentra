'use client';

import { usePathname } from 'next/navigation';
import { useEffect, useState } from 'react';
import { Show, SignInButton, SignUpButton, UserButton } from '@clerk/nextjs';
import styles from './Topbar.module.css';

const LABELS: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/targets': 'Targets',
  '/runs': 'Runs',
  '/findings': 'Findings',
  '/settings': 'Settings',
  '/apidocs': 'API Docs',
};

interface Props { onNewScan: () => void }

export default function Topbar({ onNewScan }: Props) {
  const pathname = usePathname();
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');

  useEffect(() => {
    const stored = localStorage.getItem('pentra-theme');
    setTheme((stored === 'light' ? 'light' : 'dark') as 'dark' | 'light');
  }, []);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    localStorage.setItem('pentra-theme', next);
    document.documentElement.setAttribute('data-theme', next);
  };

  return (
    <header className={styles.topbar}>
      <div className={styles.breadcrumb}>
        <span className={styles.bc1}>Pentra</span>
        <span className={styles.bcSep}>/</span>
        <span className={styles.bc2}>{LABELS[pathname] ?? 'Page'}</span>
      </div>

      <div className={styles.actions}>
        <button className={styles.themeBtn} onClick={toggleTheme} title="Toggle theme">
          {theme === 'dark' ? '☀' : '☽'}
        </button>
        <button className={`btn-sm btn-brand ${styles.newScan}`} onClick={onNewScan}>
          + New Scan
        </button>
        <Show when="signed-in">
          <UserButton />
        </Show>
        <Show when="signed-out">
          <SignInButton mode="modal">
            <button className="btn-sm btn-ghost" style={{ fontSize: 12 }}>Sign In</button>
          </SignInButton>
          <SignUpButton mode="modal">
            <button className="btn-sm btn-brand" style={{ fontSize: 12 }}>Sign Up</button>
          </SignUpButton>
        </Show>
      </div>
    </header>
  );
}
