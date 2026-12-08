'use client';

import { useState } from 'react';
import styles from './apidocs.module.css';

const ENDPOINTS = [
  {
    method: 'GET',
    path: '/v1/scans',
    desc: 'List all scans for the current workspace',
    auth: true,
  },
  {
    method: 'POST',
    path: '/v1/scans',
    desc: 'Start a new scan against a target',
    auth: true,
  },
  {
    method: 'GET',
    path: '/v1/scans/{id}',
    desc: 'Get status and results of a specific scan',
    auth: true,
  },
  {
    method: 'DELETE',
    path: '/v1/scans/{id}',
    desc: 'Cancel a running scan',
    auth: true,
  },
  {
    method: 'GET',
    path: '/v1/findings',
    desc: 'List all findings across all scans',
    auth: true,
  },
  {
    method: 'GET',
    path: '/v1/findings/{id}',
    desc: 'Get a specific finding with full evidence',
    auth: true,
  },
  {
    method: 'PATCH',
    path: '/v1/findings/{id}',
    desc: 'Update finding status (mark as fixed, accepted, etc.)',
    auth: true,
  },
  {
    method: 'GET',
    path: '/v1/targets',
    desc: 'List all registered targets',
    auth: true,
  },
  {
    method: 'POST',
    path: '/v1/targets',
    desc: 'Register a new scan target',
    auth: true,
  },
  {
    method: 'GET',
    path: '/v1/reports/{id}',
    desc: 'Download full PDF or JSON report for a scan',
    auth: true,
  },
];

const METHOD_COLORS: Record<string, string> = {
  GET: '#3dc87a',
  POST: '#5b8af0',
  PATCH: '#e6a040',
  DELETE: '#e05f5f',
};

const EXAMPLES: Record<string, string> = {
  'List Scans': `curl -X GET https://api.pentra.io/v1/scans \\
  -H "Authorization: Bearer ptk_live_••••" \\
  -H "Content-Type: application/json"`,
  'Start Scan': `curl -X POST https://api.pentra.io/v1/scans \\
  -H "Authorization: Bearer ptk_live_••••" \\
  -H "Content-Type: application/json" \\
  -d '{
    "target": "https://api.acme-corp.com",
    "mode": "deep",
    "max_budget": 25.00,
    "notify_on_critical": true
  }'`,
  'Get Findings': `curl -X GET https://api.pentra.io/v1/findings?severity=critical \\
  -H "Authorization: Bearer ptk_live_••••"`,
  'Mark Fixed': `curl -X PATCH https://api.pentra.io/v1/findings/F-901 \\
  -H "Authorization: Bearer ptk_live_••••" \\
  -H "Content-Type: application/json" \\
  -d '{"status": "fixed", "note": "Parameterized queries applied"}'`,
};

export default function ApiDocsPage() {
  const [activeExample, setActiveExample] = useState('List Scans');

  return (
    <div>
      <div className="screen-header">
        <div className="screen-title">API Reference</div>
        <div style={{ display: 'flex', gap: 8 }}>
          <a
            href="https://docs.strix.ai/llms.txt"
            target="_blank"
            rel="noreferrer"
            className="btn-sm btn-ghost"
            style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center' }}
          >
            Full Docs ↗
          </a>
        </div>
      </div>

      <div className={styles.grid}>
        {/* Left: endpoint table */}
        <div>
          <div className="section-card">
            <div className="section-head">
              <h2>Endpoints</h2>
              <span style={{ fontSize: 11, color: 'var(--tm)' }}>Base URL: api.pentra.io</span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Path</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {ENDPOINTS.map((ep, i) => (
                  <tr key={i}>
                    <td>
                      <span
                        className="mono"
                        style={{
                          fontSize: 10,
                          fontWeight: 800,
                          color: METHOD_COLORS[ep.method],
                          background: `${METHOD_COLORS[ep.method]}18`,
                          padding: '2px 6px',
                          borderRadius: 4,
                        }}
                      >
                        {ep.method}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 11 }}>{ep.path}</td>
                    <td style={{ fontSize: 12, color: 'var(--t2)' }}>{ep.desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="section-card">
            <div className="section-head"><h2>Authentication</h2></div>
            <p style={{ fontSize: 13, color: 'var(--t2)', lineHeight: 1.6, marginBottom: 12 }}>
              All API requests require an API key passed as a Bearer token in the
              Authorization header. Keys are created in{' '}
              <strong style={{ color: 'var(--t1)' }}>Settings → API Keys</strong>.
            </p>
            <pre className={styles.codeBlock}>{`Authorization: Bearer ptk_live_<your-key>`}</pre>
          </div>
        </div>

        {/* Right: live examples */}
        <div>
          <div className="section-card" style={{ position: 'sticky', top: 20 }}>
            <div className="section-head"><h2>Examples</h2></div>
            <div className={styles.exampleTabs}>
              {Object.keys(EXAMPLES).map((key) => (
                <button
                  key={key}
                  className={`${styles.exTab} ${activeExample === key ? styles.exTabActive : ''}`}
                  onClick={() => setActiveExample(key)}
                >
                  {key}
                </button>
              ))}
            </div>
            <pre className={styles.codeBlock}>{EXAMPLES[activeExample]}</pre>

            <div style={{ marginTop: 16 }}>
              <div className="section-head" style={{ marginBottom: 8 }}>
                <span style={{ fontSize: 12, color: 'var(--tm)', fontWeight: 600 }}>Sample Response</span>
              </div>
              <pre className={styles.codeBlock} style={{ fontSize: 10 }}>
{`{
  "id": "scan_9kX2mP",
  "status": "running",
  "target": "https://api.acme-corp.com",
  "mode": "deep",
  "progress": 42,
  "findings": {
    "critical": 2,
    "high": 1,
    "medium": 0,
    "low": 0
  },
  "started_at": "2024-09-26T09:11:00Z",
  "budget_used": 4.23
}`}
              </pre>
            </div>

            <div style={{ marginTop: 12 }}>
              <div className={styles.sdkRow}>
                <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--t1)' }}>SDK</span>
                <code className="mono" style={{ fontSize: 11, background: 'var(--bg-card)', padding: '2px 8px', borderRadius: 6 }}>
                  npm install @pentra/sdk
                </code>
              </div>
              <pre className={styles.codeBlock} style={{ marginTop: 8 }}>{`import { PentraClient } from '@pentra/sdk';

const client = new PentraClient({
  apiKey: process.env.PENTRA_API_KEY,
});

const scan = await client.scans.create({
  target: 'https://api.example.com',
  mode: 'deep',
});`}</pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
