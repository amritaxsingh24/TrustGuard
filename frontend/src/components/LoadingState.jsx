import React from 'react';

export default function LoadingState({ label = 'Loading live backend telemetry...' }) {
  return (
    <div className="card skeleton-card" role="status" aria-live="polite">
      <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '14px' }}>
        {label}
      </div>
      <div className="skeleton-line" style={{ width: '62%', marginBottom: '10px' }} />
      <div className="skeleton-line" style={{ width: '88%', marginBottom: '10px' }} />
      <div className="skeleton-line" style={{ width: '44%' }} />
    </div>
  );
}
