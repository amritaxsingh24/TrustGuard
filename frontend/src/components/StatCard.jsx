import React from 'react';

export default function StatCard({ label, value, meta, delta, deltaTone = 'up' }) {
  const deltaClass =
    deltaTone === 'down' ? 'kpi-delta-down' : deltaTone === 'neutral' ? 'kpi-delta-neutral' : 'kpi-delta-up';

  return (
    <div className="kpi-card">
      <div className="kpi-top">
        <span className="kpi-title">{label}</span>
        <span
          aria-hidden="true"
          style={{
            width: '8px',
            height: '8px',
            borderRadius: '50%',
            background: deltaTone === 'down' ? '#9e2a2b' : deltaTone === 'neutral' ? '#92702f' : '#24452f',
            opacity: 0.75,
          }}
        />
      </div>
      <div className="kpi-value-row">
        <span className="kpi-value">{value}</span>
        {delta && <span className={deltaClass}>{delta}</span>}
      </div>
      {meta && <div className="kpi-sub">{meta}</div>}
    </div>
  );
}
