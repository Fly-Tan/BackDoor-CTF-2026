'use client';

import { useState } from 'react';

export default function SubmitForm({ token }) {
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState(null);
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {}
  }

  async function send(e) {
    e.preventDefault();
    setBusy(true);
    setStatus(null);
    try {
      const res = await fetch('/api/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: `http://cache:8080/studio?team=${token}` }),
      });
      let data = {};
      try { data = await res.json(); } catch {}
      if (res.status === 202 || data.ok) {
        const ahead = typeof data.ahead === 'number' ? data.ahead : null;
        const eta = typeof data.etaSeconds === 'number' ? data.etaSeconds : null;
        const queue = ahead === null
          ? ''
          : ahead === 0
            ? ' You are next in line'
            : ` ${ahead} submission${ahead === 1 ? '' : 's'} ahead of you`;
        const wait = eta ? ` — about ${Math.max(1, Math.ceil(eta / 60))} min.` : '.';
        setStatus({ ok: true, msg: `Sent — queued for the reviewer.${queue}${wait} Sending again won't make it faster.` });
      } else {
        setStatus({ ok: false, msg: data.error || `Rejected (HTTP ${res.status})` });
      }
    } catch (err) {
      setStatus({ ok: false, msg: 'Network error: ' + err.message });
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={send} className="wrap-form">
      <label className="wrap-eyebrow" htmlFor="team">Your workspace code</label>
      <input
        id="team"
        className="wrap-input"
        value={token}
        readOnly
        onFocus={(e) => e.target.select()}
        spellCheck={false}
      />
      <div style={{ display: 'flex', gap: '0.5rem' }}>
        <button type="button" className="wrap-pill" onClick={copy}>
          {copied ? 'Copied ✓' : 'Copy'}
        </button>
        <button type="submit" className="wrap-pill" disabled={busy}>
          {busy ? 'Sending…' : 'Send to reviewer ▶'}
        </button>
      </div>
      {status && (
        <p className={status.ok ? 'wrap-ok' : 'wrap-err'} style={{ margin: 0, fontWeight: 700 }}>
          {status.msg}
        </p>
      )}
    </form>
  );
}
