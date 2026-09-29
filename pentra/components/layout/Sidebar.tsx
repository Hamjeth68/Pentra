'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import { useUser } from '@clerk/nextjs';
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
  const { user } = useUser();
  const name = user?.fullName ?? user?.primaryEmailAddress?.emailAddress ?? 'Pentra user';
  const initials = name.split(/\s+/).slice(0, 2).map((part) => part[0]).join('').toUpperCase();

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
        <div className={styles.orgAvatar}>P</div>
        <div className={styles.orgInfo}>
          <div className={styles.orgName}>Pentra Workspace</div>
          <div className={styles.orgPlan}>Private beta</div>
        </div>
      </div>

      <div className={styles.userBlock}>
        <div className={styles.userAvatar}>{initials || 'P'}</div>
        <div className={styles.userInfo}>
          <div className={styles.userName}>{name}</div>
          <div className={styles.userRole}>Authenticated</div>
        </div>
      </div>
    </aside>
  );
}
