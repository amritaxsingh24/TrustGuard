import React, { useEffect, useRef, useState } from 'react';

const CAPABILITIES = [
  {
    index: '01',
    title: 'Device Enrollment & Revocation',
    summary:
      'Enrol hardware identities with public key fingerprints, track device replacements, and propagate revocations across cluster nodes with measured latency.',
  },
  {
    index: '02',
    title: 'Cluster Key Lifecycle',
    summary:
      'Prepare and distribute new key versions, collect per-node quorum acknowledgements, commit rotations, and enforce explicit grace-window cutoffs.',
  },
  {
    index: '03',
    title: 'Policy-Based Access Monitor',
    summary:
      'Evaluate service-to-service and device access requests in real time against active key versions, revocation state, and node enforcement rules.',
  },
  {
    index: '04',
    title: 'Tamper-Evident Audit Chain',
    summary:
      'Record security events in a sequential hash chain and run on-demand verification to detect any broken links or unauthorized modifications.',
  },
  {
    index: '05',
    title: 'Threat Detection & Evaluation',
    summary:
      'Inspect open alerts by severity and review detection evaluation metrics including precision, recall, F1 score, and median alert latency.',
  },
  {
    index: '06',
    title: 'Encrypted Messaging',
    summary:
      'Establish device-backed encrypted sessions and verify message integrity with built-in recipient and ciphertext tamper detection.',
  },
  {
    index: '07',
    title: 'Backup & Crash-Safe Recovery',
    summary:
      'Create verified cryptographic backups, validate backup integrity before mutation, and execute atomic restore workflows.',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    label: 'Enrol',
    title: 'Establish Device Identity',
    detail:
      'Register owner devices with unique identifiers and public key fingerprints. Revoked or replaced devices are blocked across enforcing nodes.',
  },
  {
    step: '02',
    label: 'Rotate',
    title: 'Synchronize Cluster Keys',
    detail:
      'Prepare a new key version, distribute it to cluster nodes, verify full quorum acknowledgement, and commit with an explicit retirement cutoff.',
  },
  {
    step: '03',
    label: 'Enforce',
    title: 'Evaluate Access & Sessions',
    detail:
      'Inspect access requests against current device trust and key versions while protecting messages through verified encrypted sessions.',
  },
  {
    step: '04',
    label: 'Verify',
    title: 'Audit & Recover State',
    detail:
      'Verify the cryptographic audit chain, triage detection alerts, and restore verified keystore and database snapshots when needed.',
  },
];

const PARTICLES = [
  { left: '14%', top: '26%', size: 3, delay: '0s', duration: '18s' },
  { left: '28%', top: '68%', size: 2, delay: '-4s', duration: '22s' },
  { left: '46%', top: '18%', size: 2.5, delay: '-9s', duration: '20s' },
  { left: '63%', top: '74%', size: 3, delay: '-2s', duration: '17s' },
  { left: '78%', top: '22%', size: 2, delay: '-7s', duration: '23s' },
  { left: '88%', top: '58%', size: 2.5, delay: '-11s', duration: '19s' },
  { left: '54%', top: '48%', size: 2, delay: '-5s', duration: '21s' },
];

export default function LandingPage({ onSignIn }) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const shieldStageRef = useRef(null);

  useEffect(() => {
    const nodes = document.querySelectorAll('[data-reveal]');
    if (!nodes.length) return undefined;

    if (typeof IntersectionObserver === 'undefined') {
      nodes.forEach((el) => el.classList.add('is-visible'));
      return undefined;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: '0px 0px -32px 0px' }
    );

    nodes.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  const handleNavClick = () => {
    setMobileMenuOpen(false);
  };

  const handleShieldPointerMove = (e) => {
    const el = shieldStageRef.current;
    if (!el) return;
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      return;
    }
    const rect = el.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    el.style.setProperty('--px', `${(nx * 10).toFixed(2)}px`);
    el.style.setProperty('--py', `${(ny * 8).toFixed(2)}px`);
    el.style.setProperty('--rx', `${(-ny * 5.5).toFixed(2)}deg`);
    el.style.setProperty('--ry', `${(nx * 7).toFixed(2)}deg`);
  };

  const handleShieldPointerLeave = () => {
    const el = shieldStageRef.current;
    if (!el) return;
    el.style.setProperty('--px', '0px');
    el.style.setProperty('--py', '0px');
    el.style.setProperty('--rx', '0deg');
    el.style.setProperty('--ry', '0deg');
  };

  return (
    <div className="lp-root">
      {/* ── Navigation ── */}
      <header className="lp-nav-wrap">
        <div className="lp-container lp-nav">
          <a href="#top" className="lp-brand" aria-label="TrustGuard home">
            <span className="lp-brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                <path
                  d="M12 2L4 5.5V11.5C4 16.8 7.4 21.5 12 23C16.6 21.5 20 16.8 20 11.5V5.5L12 2Z"
                  fill="rgba(146, 112, 47, 0.25)"
                  stroke="#d6b166"
                  strokeWidth="1.7"
                />
                <path
                  d="M9 12.2L11 14.2L15.5 9.7"
                  stroke="#F0EFE8"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>
            <span className="lp-brand-name">TRUSTGUARD</span>
          </a>

          <nav className={`lp-nav-links${mobileMenuOpen ? ' open' : ''}`} aria-label="Primary">
            <a href="#features" onClick={handleNavClick}>Features</a>
            <a href="#security" onClick={handleNavClick}>Security</a>
            <a href="#about" onClick={handleNavClick}>About</a>
            <button
              type="button"
              className="lp-nav-signin"
              onClick={() => {
                setMobileMenuOpen(false);
                onSignIn();
              }}
            >
              Sign In
            </button>
          </nav>

          <button
            type="button"
            className="lp-mobile-toggle"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            onClick={() => setMobileMenuOpen((v) => !v)}
          >
            <span />
            <span />
          </button>
        </div>
      </header>

      <main id="top">
        {/* ── Hero Section ── */}
        <section className="lp-hero">
          <div className="lp-hero-atmosphere" aria-hidden="true" />
          <div className="lp-particles" aria-hidden="true">
            {PARTICLES.map((p, idx) => (
              <span
                key={idx}
                className="lp-particle"
                style={{
                  left: p.left,
                  top: p.top,
                  width: `${p.size}px`,
                  height: `${p.size}px`,
                  animationDelay: p.delay,
                  animationDuration: p.duration,
                }}
              />
            ))}
          </div>
          <div className="lp-container lp-hero-grid">
            <div className="lp-hero-copy">
              <div className="lp-eyebrow">
                <span className="lp-eyebrow-rule" aria-hidden="true" />
                Identity, Key Lifecycle &amp; Audit Console
              </div>

              <h1 className="lp-hero-title">
                <span className="lp-line-mask">
                  <span className="lp-line lp-line-1">Measured cryptographic</span>
                </span>
                <span className="lp-line-mask">
                  <span className="lp-line lp-line-2">control for cluster</span>
                </span>
                <span className="lp-line-mask">
                  <span className="lp-line lp-line-3">trust.</span>
                </span>
              </h1>

              <p className="lp-hero-lead">
                TrustGuard unifies device enrollment, multi-node key rotation,
                policy-enforced access monitoring, encrypted messaging, and
                tamper-evident audit verification in one operational console.
              </p>

              <div className="lp-hero-actions">
                <a href="#features" className="lp-btn lp-btn-gold">
                  Explore Features
                </a>
                <button type="button" className="lp-btn lp-btn-outline" onClick={onSignIn}>
                  Sign In to Console
                </button>
              </div>

              <div className="lp-hero-meta" aria-label="Console modules">
                <span>Device Trust</span>
                <span className="lp-meta-sep" aria-hidden="true">/</span>
                <span>Quorum Key Rotation</span>
                <span className="lp-meta-sep" aria-hidden="true">/</span>
                <span>Hash-Chained Audit</span>
              </div>
            </div>

            {/* ── 3D Security Shield Focal Composition ── */}
            <div
              ref={shieldStageRef}
              className="lp-shield-stage"
              aria-hidden="true"
              onMouseMove={handleShieldPointerMove}
              onMouseLeave={handleShieldPointerLeave}
            >
              <div className="lp-shield-ambient" />
              <div className="lp-shield-orbit" />
              <div className="lp-shield-orbit lp-shield-orbit-secondary" />

              <div className="lp-shield-rig">
                <div className="lp-shield-parallax">
                  <div className="lp-shield-3d">

                    {/* ── Layer 0: Deep cast shadow / diffused backplate ── */}
                    <div className="lp-shield-layer lp-shield-shadow-plate">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <path
                          d="M140 14L28 57V148C28 224 76 282 140 302C204 282 252 224 252 148V57L140 14Z"
                          fill="#07110d"
                        />
                      </svg>
                    </div>

                    {/* ── Layer 1: Outer gold frame with beveled highlight ── */}
                    <div className="lp-shield-layer lp-shield-frame">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <defs>
                          <linearGradient id="tgFrameGold" x1="20" y1="10" x2="260" y2="310" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="#f0d98a" />
                            <stop offset="18%" stopColor="#c8973c" />
                            <stop offset="50%" stopColor="#7a5a1e" />
                            <stop offset="78%" stopColor="#b08030" />
                            <stop offset="100%" stopColor="#4e3812" />
                          </linearGradient>
                          <linearGradient id="tgFrameHighlight" x1="28" y1="14" x2="140" y2="160" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(255, 240, 180, 0.72)" />
                            <stop offset="40%" stopColor="rgba(220, 185, 100, 0.28)" />
                            <stop offset="100%" stopColor="rgba(220, 185, 100, 0)" />
                          </linearGradient>
                        </defs>
                        {/* Primary gold frame body */}
                        <path
                          d="M140 14L28 57V148C28 224 76 282 140 302C204 282 252 224 252 148V57L140 14Z"
                          fill="url(#tgFrameGold)"
                        />
                        {/* Beveled left-top highlight edge */}
                        <path
                          d="M140 14L28 57V148C28 224 76 282 140 302"
                          fill="none"
                          stroke="rgba(255, 240, 180, 0.48)"
                          strokeWidth="2.5"
                        />
                        {/* Upper-left specular catch */}
                        <path
                          d="M140 14L28 57V148C28 170 32 192 40 212C82 162 138 120 252 95V57L140 14Z"
                          fill="url(#tgFrameHighlight)"
                        />
                      </svg>
                    </div>

                    {/* ── Layer 2: Recessed deep forest body ── */}
                    <div className="lp-shield-layer lp-shield-body">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <defs>
                          <linearGradient id="tgBodyForest" x1="45" y1="32" x2="235" y2="292" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="#2a5038" />
                            <stop offset="40%" stopColor="#16301f" />
                            <stop offset="100%" stopColor="#091410" />
                          </linearGradient>
                          {/* Rim-light from bottom right */}
                          <radialGradient id="tgBodyRimLight" cx="80%" cy="90%" r="60%" gradientUnits="objectBoundingBox">
                            <stop offset="0%" stopColor="rgba(146, 112, 47, 0.18)" />
                            <stop offset="100%" stopColor="rgba(146, 112, 47, 0)" />
                          </radialGradient>
                        </defs>
                        <path
                          d="M140 26L40 65V147C40 217 83 270 140 290C197 270 240 217 240 147V65L140 26Z"
                          fill="url(#tgBodyForest)"
                          stroke="rgba(226, 195, 124, 0.35)"
                          strokeWidth="1"
                        />
                        {/* Subtle rim light from lower-right */}
                        <path
                          d="M140 26L40 65V147C40 217 83 270 140 290C197 270 240 217 240 147V65L140 26Z"
                          fill="url(#tgBodyRimLight)"
                        />
                      </svg>
                    </div>

                    {/* ── Layer 3: Emerald glass core with refraction ── */}
                    <div className="lp-shield-layer lp-shield-glass">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <defs>
                          <linearGradient id="tgGlassBody" x1="68" y1="55" x2="212" y2="265" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(36, 80, 50, 0.72)" />
                            <stop offset="50%" stopColor="rgba(18, 48, 30, 0.58)" />
                            <stop offset="100%" stopColor="rgba(10, 26, 16, 0.78)" />
                          </linearGradient>
                          <linearGradient id="tgGlassRefract" x1="68" y1="55" x2="140" y2="175" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(80, 180, 110, 0.14)" />
                            <stop offset="45%" stopColor="rgba(50, 130, 80, 0.07)" />
                            <stop offset="100%" stopColor="rgba(30, 80, 50, 0)" />
                          </linearGradient>
                          {/* Glass rim specular catch */}
                          <linearGradient id="tgGlassRimSpec" x1="68" y1="55" x2="130" y2="150" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(200, 240, 215, 0.38)" />
                            <stop offset="30%" stopColor="rgba(160, 220, 185, 0.12)" />
                            <stop offset="100%" stopColor="rgba(100, 180, 140, 0)" />
                          </linearGradient>
                          <clipPath id="tgGlassClip">
                            <path d="M140 56L70 83V147C70 196 100 237 140 253C180 237 210 196 210 147V83L140 56Z" />
                          </clipPath>
                        </defs>
                        {/* Glass body */}
                        <path
                          d="M140 56L70 83V147C70 196 100 237 140 253C180 237 210 196 210 147V83L140 56Z"
                          fill="url(#tgGlassBody)"
                          stroke="rgba(120, 220, 160, 0.22)"
                          strokeWidth="1.2"
                        />
                        {/* Internal green refraction highlight */}
                        <path
                          d="M140 56L70 83V147C70 196 100 237 140 253C180 237 210 196 210 147V83L140 56Z"
                          fill="url(#tgGlassRefract)"
                        />
                        {/* Upper glass rim specular */}
                        <g clipPath="url(#tgGlassClip)">
                          <path
                            d="M140 56L70 83V120C100 100 150 85 210 83V83L140 56Z"
                            fill="url(#tgGlassRimSpec)"
                          />
                        </g>
                        {/* Inner facet structural line */}
                        <path
                          d="M140 62V248M75 130H205"
                          stroke="rgba(164, 220, 185, 0.12)"
                          strokeWidth="0.8"
                        />
                        {/* Inner bevel ring */}
                        <path
                          d="M140 72L82 95V147C82 190 107 225 140 240C173 225 198 190 198 147V95L140 72Z"
                          fill="none"
                          stroke="rgba(146, 112, 47, 0.28)"
                          strokeWidth="1"
                        />
                      </svg>
                    </div>

                    {/* ── Layer 4: Animated specular sheen across glass+frame ── */}
                    <div className="lp-shield-layer lp-shield-sheen-layer">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <defs>
                          <linearGradient id="tgSheen" x1="55" y1="30" x2="200" y2="200" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(255, 245, 210, 0.26)" />
                            <stop offset="38%" stopColor="rgba(240, 230, 190, 0.08)" />
                            <stop offset="100%" stopColor="rgba(240, 230, 190, 0)" />
                          </linearGradient>
                          <clipPath id="tgSheenClip">
                            <path d="M140 14L28 57V148C28 224 76 282 140 302C204 282 252 224 252 148V57L140 14Z" />
                          </clipPath>
                        </defs>
                        {/* Breathing specular sheen */}
                        <g clipPath="url(#tgSheenClip)">
                          <path
                            d="M140 14L28 57V148C28 170 33 192 42 212C88 155 148 112 252 90V57L140 14Z"
                            fill="url(#tgSheen)"
                            className="lp-shield-sheen"
                          />
                          {/* Gold entrance sweep */}
                          <rect
                            x="-160"
                            y="-50"
                            width="180"
                            height="420"
                            fill="url(#tgGoldSweep2)"
                            className="lp-shield-sweep"
                          />
                        </g>
                        <defs>
                          <linearGradient id="tgGoldSweep2" x1="0" y1="0" x2="180" y2="420" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(226, 195, 124, 0)" />
                            <stop offset="42%" stopColor="rgba(240, 220, 150, 0.32)" />
                            <stop offset="58%" stopColor="rgba(255, 245, 210, 0.22)" />
                            <stop offset="100%" stopColor="rgba(226, 195, 124, 0)" />
                          </linearGradient>
                        </defs>
                      </svg>
                    </div>

                    {/* ── Layer 5: Central medallion crest — raised foreground ── */}
                    <div className="lp-shield-layer lp-shield-crest">
                      <svg viewBox="0 0 280 320" fill="none" className="lp-shield-svg">
                        <defs>
                          <radialGradient id="tgCrestBg" cx="50%" cy="42%" r="50%" gradientUnits="objectBoundingBox">
                            <stop offset="0%" stopColor="rgba(28, 55, 36, 0.98)" />
                            <stop offset="100%" stopColor="rgba(10, 24, 15, 0.98)" />
                          </radialGradient>
                          <linearGradient id="tgCrestRing" x1="94" y1="104" x2="186" y2="216" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="#f0d980" />
                            <stop offset="38%" stopColor="#a07830" />
                            <stop offset="72%" stopColor="#c8963c" />
                            <stop offset="100%" stopColor="#6a4c18" />
                          </linearGradient>
                          {/* Thin inner diffused ring */}
                          <linearGradient id="tgCrestInner" x1="104" y1="114" x2="176" y2="202" gradientUnits="userSpaceOnUse">
                            <stop offset="0%" stopColor="rgba(200, 240, 210, 0.22)" />
                            <stop offset="100%" stopColor="rgba(80, 160, 110, 0.06)" />
                          </linearGradient>
                        </defs>
                        {/* Outer medallion ring — gold */}
                        <circle
                          cx="140"
                          cy="158"
                          r="52"
                          fill="url(#tgCrestBg)"
                          stroke="url(#tgCrestRing)"
                          strokeWidth="2.8"
                        />
                        {/* Middle diffused ring */}
                        <circle
                          cx="140"
                          cy="158"
                          r="43"
                          fill="none"
                          stroke="url(#tgCrestInner)"
                          strokeWidth="1.2"
                        />
                        {/* Fine dashed inner ring */}
                        <circle
                          cx="140"
                          cy="158"
                          r="36"
                          fill="none"
                          stroke="rgba(240, 239, 232, 0.14)"
                          strokeWidth="0.8"
                          strokeDasharray="2.5 3.5"
                        />
                        {/* Verifying checkmark — crisp ivory */}
                        <path
                          d="M120 158L133 171L161 143"
                          stroke="#F0EFE8"
                          strokeWidth="4.5"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                        {/* Subtle top-left crest highlight */}
                        <path
                          d="M140 106C120 106 102 115 92 130C110 115 130 108 148 108"
                          stroke="rgba(255, 245, 210, 0.32)"
                          strokeWidth="1.4"
                          strokeLinecap="round"
                          fill="none"
                        />
                      </svg>
                    </div>

                  </div>
                </div>
              </div>

              <div className="lp-shield-shadow" />
            </div>
          </div>
        </section>

        {/* ── What TrustGuard Does (About) ── */}
        <section id="about" className="lp-section lp-section-ivory" data-reveal>
          <div className="lp-container lp-about-grid">
            <div>
              <div className="lp-section-kicker">Purpose &amp; Scope</div>
              <h2 className="lp-section-title">
                Built for verifiable operational trust, not black-box posture scores.
              </h2>
            </div>
            <div className="lp-about-body">
              <p>
                TrustGuard provides operators and device owners with direct visibility
                and control over the cryptographic state of their cluster. Every device
                enrollment, key version transition, access decision, encrypted session,
                and recovery operation is recorded as inspectable state.
              </p>
              <p>
                Administrators can simulate node acknowledgement faults, test policy
                enforcement before rolling out changes, verify hash-chained audit logs,
                and validate encrypted backups prior to restore.
              </p>
            </div>
          </div>
        </section>

        {/* ── Verified Capabilities (Features) ── */}
        <section id="features" className="lp-section lp-section-forest" data-reveal>
          <div className="lp-container">
            <div className="lp-section-head">
              <div className="lp-section-kicker lp-kicker-gold">Verified Capabilities</div>
              <h2 className="lp-section-title lp-title-ivory">
                Seven integrated modules across the security lifecycle.
              </h2>
            </div>

            <div className="lp-capabilities-list">
              {CAPABILITIES.map((item) => (
                <article key={item.index} className="lp-capability-row">
                  <div className="lp-capability-num">{item.index}</div>
                  <h3 className="lp-capability-title">{item.title}</h3>
                  <p className="lp-capability-desc">{item.summary}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* ── How It Works (Security Workflow) ── */}
        <section id="security" className="lp-section lp-section-moss" data-reveal>
          <div className="lp-container">
            <div className="lp-section-head">
              <div className="lp-section-kicker lp-kicker-gold">Security Workflow</div>
              <h2 className="lp-section-title lp-title-ivory">
                From device enrollment to verified recovery.
              </h2>
            </div>

            <div className="lp-workflow-grid">
              {WORKFLOW_STEPS.map((item) => (
                <div key={item.step} className="lp-workflow-step">
                  <div className="lp-workflow-top">
                    <span className="lp-workflow-num">{item.step}</span>
                    <span className="lp-workflow-label">{item.label}</span>
                  </div>
                  <h3 className="lp-workflow-title">{item.title}</h3>
                  <p className="lp-workflow-detail">{item.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── Console Preview ── */}
        <section className="lp-section lp-section-ivory" data-reveal>
          <div className="lp-container">
            <div className="lp-preview-head">
              <div>
                <div className="lp-section-kicker">Application Preview</div>
                <h2 className="lp-section-title">
                  The Security Overview console.
                </h2>
              </div>
              <p className="lp-preview-note">
                Reflects the live Security Overview layout: cluster posture banner,
                four operational summary cards, and activity / policy / metrics tabs.
              </p>
            </div>

            <div className="lp-console-frame" aria-label="TrustGuard dashboard layout preview">
              {/* Mocked browser/app chrome */}
              <div className="lp-console-sidebar">
                <div className="lp-console-brand">
                  <span className="lp-console-dot" />
                  <span>TRUSTGUARD</span>
                </div>
                <div className="lp-console-nav">
                  <div className="lp-console-nav-item active">Dashboard</div>
                  <div className="lp-console-nav-item">Devices</div>
                  <div className="lp-console-nav-item">Key Management</div>
                  <div className="lp-console-nav-item">Access Monitor</div>
                  <div className="lp-console-nav-item">Threat Detection</div>
                  <div className="lp-console-nav-item">Audit Logs</div>
                  <div className="lp-console-nav-item">Messaging</div>
                  <div className="lp-console-nav-item">Recovery</div>
                </div>
              </div>

              <div className="lp-console-main">
                <div className="lp-console-topbar">
                  <span>Security Dashboard</span>
                  <span className="lp-console-role">Operator View</span>
                </div>

                <div className="lp-console-posture">
                  <div>
                    <div className="lp-console-posture-kicker">Cluster Security Posture</div>
                    <div className="lp-console-posture-title">
                      Cryptographic Chain &amp; Quorum Verified
                    </div>
                  </div>
                  <div className="lp-console-pills">
                    <span>Quorum · Nodes</span>
                    <span>Policy Allow · Ratio</span>
                    <span>Audit Entries · Chain</span>
                  </div>
                </div>

                <div className="lp-console-kpis">
                  <div className="lp-console-kpi">
                    <span>Active Devices</span>
                    <strong>Enrolled</strong>
                  </div>
                  <div className="lp-console-kpi">
                    <span>Active Key Version</span>
                    <strong>Committed</strong>
                  </div>
                  <div className="lp-console-kpi">
                    <span>Open Alerts</span>
                    <strong>Severity</strong>
                  </div>
                  <div className="lp-console-kpi">
                    <span>Audit Integrity</span>
                    <strong>Verified</strong>
                  </div>
                </div>

                <div className="lp-console-table">
                  <div className="lp-console-tabs">
                    <span className="active">Recent Activity</span>
                    <span>Allowed vs Denied</span>
                    <span>Security Metrics</span>
                  </div>
                  <div className="lp-console-rows">
                    <div className="lp-console-row">
                      <span>Event ID</span>
                      <span>Actor</span>
                      <span>Target</span>
                      <span className="lp-console-badge">Recorded</span>
                    </div>
                    <div className="lp-console-row">
                      <span>Key Lifecycle</span>
                      <span>Cluster Quorum</span>
                      <span>Node Acks</span>
                      <span className="lp-console-badge">Committed</span>
                    </div>
                    <div className="lp-console-row">
                      <span>Access Check</span>
                      <span>Policy Engine</span>
                      <span>Resource Key</span>
                      <span className="lp-console-badge">Evaluated</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── Final CTA ── */}
        <section className="lp-section lp-cta-band" data-reveal>
          <div className="lp-container lp-cta-inner">
            <div>
              <div className="lp-section-kicker lp-kicker-gold">Console Access</div>
              <h2 className="lp-section-title lp-title-ivory">
                Ready to inspect cluster state and security telemetry.
              </h2>
            </div>
            <div className="lp-cta-actions">
              <button type="button" className="lp-btn lp-btn-gold" onClick={onSignIn}>
                Sign In to TrustGuard
              </button>
            </div>
          </div>
        </section>
      </main>

      <footer className="lp-footer">
        <div className="lp-container lp-footer-inner">
          <span>TRUSTGUARD</span>
          <span>Identity, Key Lifecycle &amp; Audit Verification Console</span>
        </div>
      </footer>
    </div>
  );
}
