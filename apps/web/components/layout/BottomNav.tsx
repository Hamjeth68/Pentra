'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import styles from './BottomNav.module.css';

const NAV = [
  { href: '/dashboard', label: 'Home', icon: '◼' },
  { href: '/targets', label: 'Targets', icon: '◎' },
  { href: '/runs', label: 'Runs', icon: '▶' },
  { href: '/findings', label: 'Findings', icon: '⚠' },
  { href: '/settings', label: 'Settings', icon: '⚙' },
];

interface Props { onNewScan: () => void }

export default function BottomNav({ onNewScan }: Props) {
  const pathname = usePathname();

  return (
    <nav className={styles.nav}>
      {NAV.slice(0, 2).map((item) => (
        <Link key={item.href} href={item.href}
          className={`${styles.item} ${pathname === item.href ? styles.active : ''}`}>
          <span className={styles.icon}>{item.icon}</span>
          <span className={styles.label}>{item.label}</span>
        </Link>
      ))}
      <button className={styles.addBtn} onClick={onNewScan}>+</button>
      {NAV.slice(2).map((item) => (
        <Link key={item.href} href={item.href}
          className={`${styles.item} ${pathname === item.href ? styles.active : ''}`}>
          <span className={styles.icon}>{item.icon}</span>
          <span className={styles.label}>{item.label}</span>
        </Link>
      ))}
    </nav>
  );
}
