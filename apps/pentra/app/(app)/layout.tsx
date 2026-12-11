'use client';

import { useState, useSyncExternalStore } from 'react';
import Sidebar from '@/components/layout/Sidebar';
import Topbar from '@/components/layout/Topbar';
import BottomNav from '@/components/layout/BottomNav';
import NewScanModal from '@/components/layout/NewScanModal';
import { isSampleDataShown, subscribeSampleData } from '@/lib/api';
import styles from './app.module.css';

export default function AppLayout({ children }: { children: React.ReactNode }) {
  const [scanOpen, setScanOpen] = useState(false);
  // The banner shows only once a page has actually been given sample data.
  const sampleData = useSyncExternalStore(subscribeSampleData, isSampleDataShown, () => false);

  return (
    <div className={styles.shell}>
      <Sidebar onNewScan={() => setScanOpen(true)} />
      <div className={styles.main}>
        <Topbar onNewScan={() => setScanOpen(true)} />
        {sampleData && (
          <div className={styles.demoBanner} role="note">
            Sample data. These are not results from a real scan.
          </div>
        )}
        <div className={styles.content}>{children}</div>
      </div>
      <BottomNav onNewScan={() => setScanOpen(true)} />
      {scanOpen && <NewScanModal onClose={() => setScanOpen(false)} />}
    </div>
  );
}
