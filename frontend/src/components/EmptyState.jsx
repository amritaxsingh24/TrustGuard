import React from 'react';

export default function EmptyState({ title = 'No items', message = 'Nothing to display.' }) {
  return (
    <div style={{ padding: '32px 24px', textAlign: 'center', color: 'var(--text-muted)' }}>
      <div
        style={{
          width: '36px',
          height: '36px',
          margin: '0 auto 10px',
          borderRadius: '10px',
          background: 'rgba(36, 69, 47, 0.08)',
          border: '1px solid rgba(146, 112, 47, 0.25)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: 'var(--antique-gold)',
        }}
        aria-hidden="true"
      >
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round">
          <circle cx="12" cy="12" r="9" />
          <path d="M9 12h6" />
        </svg>
      </div>
      <div style={{ fontWeight: 600, fontSize: '14px', color: 'var(--text-primary)', marginBottom: '4px' }}>
        {title}
      </div>
      <div style={{ fontSize: '13px' }}>{message}</div>
    </div>
  );
}
