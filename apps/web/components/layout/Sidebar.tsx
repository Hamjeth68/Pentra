'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import styles from './Sidebar.module.css';

const NAV = [
  { href: '/dashboard', label: 'Dashboard', icon: '◼' },
  { href: '/targets', label: 'Targets', icon: '◎' },
  { href: '/runs', label: 'Runs', icon: '▶' },
  { href: '/findings', label: 'Findings', icon: '⚠' },
  { href: '/settings', label: 'Settings', icon: '⚙' },
  { href: '/apidocs', label: 'API Docs', icon: '{ }' },
];

interface Props {
  onNewScan: () => void;
}

export default function Sidebar({ onNewScan }: Props) {
  const pathname = usePathname();

  return (
    <aside className={styles.sidebar}>
      <div className={styles.logo}>
        <div className={styles.logoMark}>P</div>
        <span className={styles.logoName}>Pentra</span>
      </div>

      <nav className={styles.nav}>
        {NAV.map((item) => (
          <Link
            key={item.href}
            href={item.href}
            className={`${styles.navItem} ${pathname === item.href ? styles.active : ''}`}
          >
            <span className={styles.navIcon}>{item.icon}</span>
            {item.label}
          </Link>
        ))}
      </nav>

      <div className={styles.spacer} />

      <button className={styles.newScanBtn} onClick={onNewScan}>
        + New Scan
      </button>

      <div className={styles.orgBlock}>
        <div className={styles.orgAvatar}>AC</div>
        <div className={styles.orgInfo}>
          <div className={styles.orgName}>Acme Corp</div>
          <div className={styles.orgPlan}>Enterprise</div>
        </div>
      </div>

      <div className={styles.userBlock}>
        <div className={styles.userAvatar}>HM</div>
        <div className={styles.userInfo}>
          <div className={styles.userName}>Hamjeth Misree</div>
          <div className={styles.userRole}>Admin</div>
        </div>
      </div>
    </aside>
  );
}
