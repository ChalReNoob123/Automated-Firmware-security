export type SectionHelpEntry = {
  path: string;
  title: string;
  badge: string;
  purpose: string;
  efficientWorkflow: string[];
  keyInputs: string;
  outputsAndNextStep: string;
};

export const HELP_GUIDES: SectionHelpEntry[] = [
  {
    path: '/',
    title: 'Forge Overview',
    badge: 'OVERVIEW',
    purpose:
      'Command landing surface introducing the SentinelForge multi-engine firmware verification architecture, hardware twin capabilities, and attestation-gated onboarding flow.',
    efficientWorkflow: [
      'Inspect the live platform pipeline overview and hardware interface matrix.',
      'Use the Device Wizard in section 04 or sign in to mint a signed hardware attestation.',
      'Jump directly into Firmware Intake (/intake) or Operations Dashboard (/dashboard).',
    ],
    keyInputs: 'Device transport profile, operator credentials, and organization attestation scope.',
    outputsAndNextStep: 'Verified workspace entry -> Proceed to /devices or /intake.',
  },
  {
    path: '/dashboard',
    title: 'Operations Dashboard',
    badge: 'FLEET',
    purpose:
      'Executive fleet posture view aggregating open firmware findings, multi-engine consensus ratios, EPSS/SSVC priority trends, and connected USB/wireless hardware telemetry.',
    efficientWorkflow: [
      'Upload a firmware image at the top intake card or review fleet KPIs and Zero-Trust posture.',
      'Inspect the Confidence Mix donut and Confirmed Share trend to evaluate consensus health.',
      'Click any Top Priority finding row to inspect its full corroboration chain at /findings/[id].',
    ],
    keyInputs: 'Authenticated workspace session, uploaded firmware artifacts, and device records.',
    outputsAndNextStep: 'Prioritized finding queue -> Open /findings/[id] or /telemetry for LB & Self-Scan.',
  },
  {
    path: '/intake',
    title: 'Firmware Intake & Binary Intelligence',
    badge: 'BINARY',
    purpose:
      'Raw firmware ingestion console that hashes images (SHA-256), guards against gzip bombs, inspects ELF hardening, computes Shannon entropy, extracts SBOMs, and runs zero-day heuristics.',
    efficientWorkflow: [
      'Register and attest your target device at /devices so an active x-attestation-id is stored.',
      'Select a binary image (up to 16 MB), specify firmware version, and optionally bind a device.',
      'Review Binary Intelligence, Symbolic/Crypto/Kernel scores, Zero-Day Heuristics, and Process Trace.',
    ],
    keyInputs: 'Raw firmware binary (octet-stream), version tag, optional deviceId, and x-attestation-id.',
    outputsAndNextStep: 'Persisted findings, SBOM & heuristic report -> Boot the twin in /emulator.',
  },
  {
    path: '/telemetry',
    title: 'SIEM, Watchdog, Load Balancer & 24/7 Self-Scanner',
    badge: 'LIVE OPS',
    purpose:
      'Real-time operational security center combining hash-chained SIEM telemetry, 24/7 event-loop/DB watchdog alerts, application load-balancer routing controls, and continuous self-scanning.',
    efficientWorkflow: [
      'Verify the SIEM cryptographic hash chain and filter live WebSocket security events.',
      'Switch Load Balancer routing strategies (Least Connections, Round Robin, Weighted Latency) and monitor node circuits.',
      'Run or toggle the 24/7 Security Self-Scanner to catch headers, RBAC, CORS, or secret regressions.',
    ],
    keyInputs: 'Authenticated operator session (Analyst+ for LB config and manual self-scan triggers).',
    outputsAndNextStep: 'Audit posture score & SIEM integrity proof -> Included in /reports.',
  },
  {
    path: '/devices',
    title: 'Connected USB & Wireless Devices',
    badge: 'USB+RF',
    purpose:
      'Hardware discovery and attestation registry for USB, UART, JTAG, Wi-Fi, BLE, Zigbee, and Z-Wave targets prior to live probing or emulation.',
    efficientWorkflow: [
      'Scan host USB and wireless interfaces or register a target device manually.',
      'Mint a signed authorization attestation (stored in sf_att) defining allowed test scope.',
      'Launch the attested target directly into Device Lab (/lab) or Firmware Intake (/intake).',
    ],
    keyInputs: 'Device name, transport protocol, bus address/identifier, and attestation scope.',
    outputsAndNextStep: 'Attested device record & sf_att token -> Proceed to /lab or /intake.',
  },
  {
    path: '/lab',
    title: 'Device Lab & Zero-Day Hunter',
    badge: '0-DAY',
    purpose:
      'Interactive bench environment for ADB/hardware interface probing, deep static+taint+symbolic zero-day hunting, and multi-engine exploit candidate triage.',
    efficientWorkflow: [
      'Select an attested target device and confirm the active attestation id.',
      'Run the Zero-Day Deep Hunt with firmware/code snippets or live bench probes.',
      'Inspect kill-chain stages, taint paths, and online CVE verification results.',
    ],
    keyInputs: 'Attested deviceId, probe payload/strings, and x-attestation-id.',
    outputsAndNextStep: 'Zero-day candidates & persisted findings -> Replay in /emulator or export in /reports.',
  },
  {
    path: '/emulator',
    title: 'QEMU Digital Twin Emulator',
    badge: 'TWIN',
    purpose:
      'Isolated virtualized execution twin for booting uploaded firmware images, replaying crash snapshots, and validating memory corruption or logic faults safely.',
    efficientWorkflow: [
      'Choose a firmware image or snapshot_ref linked from a finding.',
      'Boot the digital twin session and stream console/register telemetry.',
      'Capture and replay deterministic snapshots to verify reproducible faults or patches.',
    ],
    keyInputs: 'Firmware ID or finding snapshot_ref, plus attested twin session.',
    outputsAndNextStep: 'Deterministic crash/replay snapshots -> Verify remediations in /radar or /reports.',
  },
  {
    path: '/attacks',
    title: 'Safe Terminal Attack Simulator',
    badge: 'SIM',
    purpose:
      'Self-contained, zero-external-traffic adversary emulation terminal executing 24 firmware/IoT & zero-day exploit scenarios against internal fixtures or attested digital twins.',
    efficientWorkflow: [
      'Select one or multiple attack scenarios (or filter Critical Only) and choose playback speed.',
      'Run in Sandboxed Internal Fixture Mode (no sign-in required) or Attested Digital Twin Mode.',
      'Inspect register/guard telemetry in the terminal and open /reports for structured findings.',
    ],
    keyInputs: 'Selected attack scenarios, playback speed (1x/2x/Instant), and optional twin attestation.',
    outputsAndNextStep: 'Recorded simulation batches & remediations -> Immediately visible in /reports.',
  },
  {
    path: '/audit',
    title: 'Endpoint & Network Security Audit',
    badge: 'AUDIT',
    purpose:
      'Attestation-gated IoT endpoint hardening auditor and network flow telemetry analyzer flagging exposed debug ports, weak TLS, missing Secure Boot, and cleartext/brute-force flows.',
    efficientWorkflow: [
      'Select a registered device and enter observed open ports, TLS version, and Secure Boot state.',
      'Run the Endpoint Security Audit to evaluate physical and protocol exposure checks.',
      'Submit observed network flow telemetry (protocol, port, bytes, failed auth) to detect anomalies.',
    ],
    keyInputs: 'Device ID, open port list, TLS version, Secure Boot flag, and network flow metrics.',
    outputsAndNextStep: 'Hardening posture verdict & anomaly remediation steps -> Export via /reports.',
  },
  {
    path: '/radar',
    title: 'N-Day CVE Radar & Patch Verification',
    badge: 'CVE',
    purpose:
      'Matches live NVD 2.0 advisories against firmware SBOMs, verifies individual CVE/CVSS IDs online with zero-day fallback, diffs binary patches, and validates Ed25519 OTA envelopes.',
    efficientWorkflow: [
      'Verify any CVE ID online via NVD/MITRE/CIRCL (or inspect conceptual exploitation if non-existent).',
      'Poll live NVD 2.0 feeds and match against your installed SBOM component and version.',
      'Diff old vs. new firmware builds to confirm sink removal and verify OTA Ed25519 signatures.',
    ],
    keyInputs: 'CVE ID, SBOM component/version, old/new firmware binaries, and OTA signature metadata.',
    outputsAndNextStep: 'Verified exposure verdicts & patch proofs -> Record in /reports.',
  },
  {
    path: '/reports',
    title: 'Professional Security Reports & VEX',
    badge: 'EXPORT',
    purpose:
      'Executive and practitioner reporting suite uniting simulated attack outcomes, confirmed CVEs, zero-day benchmarks, SIEM integrity, and 24/7 self-scan posture into exportable deliverables.',
    efficientWorkflow: [
      'Review Simulated Attack Findings & Remediations (available immediately, even before sign-in).',
      'Sign in to enrich the dossier with Postgres findings, online CVE checks, and Self-Scanner posture.',
      'Export Markdown (.md), Full JSON, CycloneDX VEX 1.5, Enterprise Audit, or Print/PDF.',
    ],
    keyInputs: 'Local attack simulation runs (simSessionStore) and authenticated API dossier data.',
    outputsAndNextStep: 'Auditable compliance artifacts (Markdown, JSON, VEX 1.5, PDF).',
  },
  {
    path: '/ml',
    title: 'ML Vulnerability Detector & 3D Studio',
    badge: 'ML+3D',
    purpose:
      'Real-time in-process TypeScript Logistic Regression + MLP ensemble detector scoring firmware strings and ELF binaries across 24 features, streaming org-scoped alerts via SSE, and showcasing Blender-authored glTF 2.0 3D UI elements.',
    efficientWorkflow: [
      'Monitor org-scoped live SSE alerts, severity breakdown, and risk trend in Live Alert Monitor.',
      'Paste firmware code/strings or select an uploaded binary in Real-Time Scanner to view signed attributions.',
      'Audit 5-fold CV metrics in Model Card & Metrics and inspect all 9 cached .glb assets in 3D UI & Twins Gallery.',
    ],
    keyInputs: 'Firmware C/Python/config strings, optional firmwareId, and authenticated session for SSE alerts.',
    outputsAndNextStep: 'Calibrated risk score, CWE category probabilities, attributions & live alert records.',
  },
  {
    path: '/defense',
    title: 'Defense Grid: Blockchain, AI Isolation & Anti-RE',
    badge: 'D1–D5',
    purpose:
      'Decentralized 5-validator Ed25519 quorum ledger with smart-contract RBAC, AI-driven automatic node isolation & incident reports, live /v1/* endpoint monitoring, HKDF/AES-256-GCM anti-RE vault, and stateless endless puzzle tarpit.',
    efficientWorkflow: [
      'Inspect quorum health, validator signatures, and smart-contract policy checks in Blockchain & Contracts.',
      'Simulate or monitor AI-driven compromised-node isolations and export INC-* Markdown reports.',
      'Protect proprietary JS/binary artifacts in Anti-RE & Key Vault and test the endless loop in Puzzle Tarpit Lab.',
    ],
    keyInputs: 'Smart-contract policy rules, JS/binary source modules, and tarpit difficulty settings.',
    outputsAndNextStep: 'Merkle-verified ledger blocks, isolated node recovery & tamper-sealed envelopes.',
  },
  {
    path: '/copilot',
    title: 'Autonomous Security Copilot',
    badge: 'AI',
    purpose:
      'Context-aware firmware security copilot providing per-section usage guidance and executing end-to-end automated scans for vulnerabilities, bugs, and zero-day risk factors.',
    efficientWorkflow: [
      'Ask natural-language questions about any module or browse the 13 interactive section cards.',
      'Paste firmware strings/code or select a target and run the Automated Vulnerability, Bug & Zero-Day Scan.',
      'Inspect categorized findings (Vulnerability, Bug, Zero-Day Risk) with CVE checks and remediations.',
    ],
    keyInputs: 'Natural-language prompt, firmware/code probe text, or optional deviceId/firmwareId.',
    outputsAndNextStep: 'Categorized issues, CVE verifications & self-scan summary -> Export or verify in /radar.',
  },
  {
    path: '/account',
    title: 'Account, MFA & Team RBAC Governance',
    badge: 'IAM',
    purpose:
      'Zero-trust identity console for password rotation, TOTP authenticator re-enrollment, single-use recovery codes, active session revocation, and organization teammate RBAC.',
    efficientWorkflow: [
      'Rotate passwords or re-enroll TOTP MFA with automatic revocation of stale refresh sessions.',
      'Generate and safely store single-use recovery codes for emergency access.',
      'Owners/Admins: invite teammates and update RBAC roles (Admin, Analyst, Viewer, Auditor).',
    ],
    keyInputs: 'Current password verification, 6-digit TOTP codes, and invitee email/username/role.',
    outputsAndNextStep: 'Hardened operator session & least-privilege org roster.',
  },
];

export function getHelpGuideForPath(pathname: string): SectionHelpEntry {
  const clean = pathname && pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname || '/';
  const exact = HELP_GUIDES.find((g) => g.path === clean);
  if (exact) return exact;
  if (clean.startsWith('/findings/')) {
    return HELP_GUIDES.find((g) => g.path === '/dashboard') ?? HELP_GUIDES[0];
  }
  const prefix = HELP_GUIDES.find((g) => g.path !== '/' && clean.startsWith(g.path));
  return prefix ?? HELP_GUIDES[0];
}
