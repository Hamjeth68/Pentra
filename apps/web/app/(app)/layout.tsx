'use client';

import { useState } from 'react';
import Sidebar from '@/components/layout/Sidebar';
import Topbar from '@/components/layout/Topbar';
import BottomNav from '@/components/layout/BottomNav';
import NewScanModal from '@/components/layout/NewScanModal';
import styles from './app.module.css';

export default function AppLayout({ children }: { children: React.ReactNode }) {
  const [scanOpen, setScanOpen] = useState(false);

  return (
    <div className={styles.shell}>
      <Sidebar onNewScan={() => setScanOpen(true)} />
      <div className={styles.main}>
        <Topbar onNewScan={() => setScanOpen(true)} />
        <div className={styles.content}>{children}</div>
      </div>
      <BottomNav onNewScan={() => setScanOpen(true)} />
      {scanOpen && <NewScanModal onClose={() => setScanOpen(false)} />}
    </div>
  );
}
