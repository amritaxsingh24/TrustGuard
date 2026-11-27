import React from 'react';
import StatusBadge from './StatusBadge';
import { formatUtcIso } from '../dateUtils';

export default function Timeline({ items }) {
  if (!items || items.length === 0) {
    return <p style={{ color: 'var(--text-muted)', fontSize: '13px' }}>No timeline entries yet.</p>;
  }
  return (
    <div className="timeline">
      {items.map((item, idx) => (
        <div className="timeline-item" key={idx}>
          <div className="timeline-dot" />
          <div className="timeline-content">
            <div className="timeline-header">
              <div className="timeline-title-group">
                <strong className="timeline-title">{item.title}</strong>
                {item.status && <StatusBadge status={item.status} />}
              </div>
              <span className="mono timeline-time">
                {item.timestamp ? formatUtcIso(item.timestamp) : ''}
              </span>
            </div>
            {item.detail && (
              <div className="timeline-detail">
                {item.detail}
              </div>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
