export type CommandEntry = {
  id: string;
  label: string;
  channel: 'REST API (cURL)' | 'Host CLI' | 'Hardware / Twin';
  summary: string;
  command: string;
  expectedOutcome: string;
};

export type StageNode = {
  step: string;
  title: string;
  detail: string;
  artifact: string;
};

export type ModuleGuideSpec = {
  slug: string;
  moduleTag: string;
  title: string;
  headline: string;
  description: string;
  primaryHref: string;
  primaryLabel: string;
  guideHref: string;
  stages: StageNode[];
  commands: CommandEntry[];
  verificationChecklist: string[];
};

export const MODULE_GUIDES: Record<string, ModuleGuideSpec> = {
  attacks: {
    slug: 'attacks',
    moduleTag: 'ADVERSARY EMULATION',
    title: 'Safe Terminal Attack Simulator & Playbooks',
    headline: 'Deterministic IoT & Firmware Exploit Playbooks',
    description:
      'Execute 48 non-destructive adversary & zero-day scenarios against internal fixture targets or your attested QEMU digital twin. Every scenario documents its wire/memory trigger, register/guard signature, CWE/CVE precedent, and verified defensive fix.',
    primaryHref: '/attacks',
    primaryLabel: 'Open Attack Terminal',
    guideHref: '/attacks/playbooks',
    stages: [
      { step: '01', title: 'Select Execution Mode', detail: 'Run offline in Sandboxed Internal Fixture Mode or bind an org device + attestation for Attested Digital Twin Mode.', artifact: 'sf_att / fixture profile' },
      { step: '02', title: 'Stage Payload & Trace', detail: 'Inject bounded TLV, MQTT, GATT, ELF stack, UAF, or CGI traversal payloads into isolated twin/harness memory.', artifact: '250-line ring trace' },
      { step: '03', title: 'Correlate Zero-Day & CVE', detail: 'Trigger /v1/ops/zero-day/hunt + online NVD/MITRE/CIRCL lookup to separate known N-days from novel zero-days.', artifact: 'CVE/CWE verdicts' },
      { step: '04', title: 'Record Audit Dossier', detail: 'Persist findings into simSessionStore and Postgres test records for immediate Markdown, JSON, VEX, and PDF export.', artifact: '/reports dossier' },
    ],
    commands: [
      {
        id: 'atk-fuzz',
        label: 'Run Emulator Zero-Day Fault Probes',
        channel: 'REST API (cURL)',
        summary: 'Executes stack-overflow, format-string, heap-UAF, and auth-bypass boundary checks against an attested twin session.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/emulator/sessions/$SESSION_ID/fuzz-zero-day" \\
  -H "Authorization: Bearer $SF_TOKEN" \\
  -H "x-attestation-id: $SF_ATTESTATION" \\
  -H "Content-Type: application/json" \\
  -d '{"vector":"all"}' | jq .`,
        expectedOutcome: '200 OK returning triggered anomalies, saved crash snapshot IDs, and linked CVE/CWE verdicts.',
      },
      {
        id: 'atk-hunt',
        label: 'Execute Attested Zero-Day Deep Hunt',
        channel: 'REST API (cURL)',
        summary: 'Runs multi-stage taint analysis, kill-chain correlation, and firmware probe hunting on a registered device.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/zero-day/hunt" \\
  -H "Authorization: Bearer $SF_TOKEN" \\
  -H "x-attestation-id: $SF_ATTESTATION" \\
  -H "Content-Type: application/json" \\
  -d '{"deviceId":"'"$DEVICE_ID"'","probeText":"strcpy(buf, getenv(\\"QUERY_STRING\\")); system(buf);"}' | jq .`,
        expectedOutcome: '200 OK returning huntId, riskScore, killChainStages, taintPaths, and persisted findings.',
      },
      {
        id: 'atk-record',
        label: 'Record Custom Attack Scenario Outcome',
        channel: 'REST API (cURL)',
        summary: 'Logs manual red-team verification results into the compliance ledger for inclusion in /reports.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/device-tests/record" \\
  -H "Authorization: Bearer $SF_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"deviceId":"'"$DEVICE_ID"'","kind":"attack-sim","name":"Manual TLV Bounds Check","verdict":"VULNERABLE — stack canary fault","severity":"critical","cvss":9.1,"steps":["Sent 0xFFFF length header","Verified LR corruption in twin"],"cvesConfirmed":[{"cveId":"CVE-2021-3156","cwe":"CWE-120","matchKind":"cwe-precedent","confirmedZeroDay":false}]}'`,
        expectedOutcome: '201 Created; scenario immediately appears in Enterprise Dossier and PDF exports.',
      },
    ],
    verificationChecklist: [
      'Confirm x-attestation-id matches the target device org before running live twin mutations.',
      'Re-run failed scenarios after patching using /attacks "Instant" speed or fuzz-zero-day cURL.',
      'Verify non-existent CVE IDs with POST /v1/ops/cve/verify to inspect novel exploitation steps.',
    ],
  },
  intake: {
    slug: 'intake',
    moduleTag: 'BINARY PIPELINE',
    title: 'Firmware Intake & Static/Symbolic Dissection',
    headline: 'Eight-Stage Deterministic Binary Inspection',
    description:
      'Streams raw firmware images (up to 16 MB octet-stream) into AES-256-GCM encrypted storage, scans for gzip bombs, extracts ELF mitigation flags (PIE/NX/RELRO), builds SBOMs, and scores dangerous C sinks alongside Shannon entropy.',
    primaryHref: '/intake',
    primaryLabel: 'Open Firmware Intake',
    guideHref: '/intake/guide',
    stages: [
      { step: '01', title: 'SHA-256 & AES-GCM Seal', detail: 'Computes canonical digest and seals image bytes at rest using SFENC1 AES-256-GCM when FIRMWARE_ENC_KEY is active.', artifact: 'firmware_blobs row' },
      { step: '02', title: 'Unpack & Bomb Guard', detail: 'Carves embedded gzip members under a strict 64 MB cumulative decompression budget to defeat archive bombs.', artifact: 'gzipMembers / bombSuspected' },
      { step: '03', title: 'ELF, Crypto & Kernel Audit', detail: 'Inspects ELF headers, hardcoded keys/weak PRNGs, insecure daemon configs, and Shannon entropy packing regions.', artifact: 'hardening & posture scores' },
      { step: '04', title: 'SBOM, Sinks & Consensus', detail: 'Extracts component versions, ranks unsafe C sinks (strcpy/gets/system), and persists corroborated findings.', artifact: '/findings/[id]' },
    ],
    commands: [
      {
        id: 'int-upload',
        label: 'Upload Raw Firmware Image',
        channel: 'REST API (cURL)',
        summary: 'Streams raw binary bytes (non-JSON octet-stream) with version metadata and attestation header.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/firmware?version=2.4.1&deviceId=$DEVICE_ID" \\
  -H "Authorization: Bearer $SF_TOKEN" \\
  -H "x-attestation-id: $SF_ATTESTATION" \\
  -H "Content-Type: application/octet-stream" \\
  --data-binary "@./firmware.bin" | jq .`,
        expectedOutcome: '201 Created returning firmwareId, sha256, bytes, and encryptedAtRest: true.',
      },
      {
        id: 'int-run',
        label: 'Queue 8-Stage Static & Symbolic Run',
        channel: 'REST API (cURL)',
        summary: 'Launches worker pool analysis over the uploaded firmwareId and returns runId for polling.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/pipeline/runs" \\
  -H "Authorization: Bearer $SF_TOKEN" \\
  -H "x-attestation-id: $SF_ATTESTATION" \\
  -H "Content-Type: application/json" \\
  -d '{"firmwareId":"'"$FIRMWARE_ID"'","version":"2.4.1"}' | jq .`,
        expectedOutcome: '202 Accepted with runId; poll GET /v1/pipeline/runs/$RUN_ID until status === "done".',
      },
      {
        id: 'int-local',
        label: 'Manual Offline Binary Pre-Check',
        channel: 'Host CLI',
        summary: 'Inspects digest, ELF hardening flags, and ASCII strings locally prior to ingestion.',
        command: `sha256sum ./firmware.bin && readelf -h -l -d ./firmware.bin 2>/dev/null | head -n 40 && strings -n 8 ./firmware.bin | grep -E "OpenSSL|BusyBox|dropbear|strcpy|system" | head -n 25`,
        expectedOutcome: 'Reveals ELF architecture, RELRO/NX segments, embedded OpenSSL/BusyBox banners, and unsafe symbol references.',
      },
    ],
    verificationChecklist: [
      'Ensure FIRMWARE_ENC_KEY (64 hex chars) is loaded so encryptedAtRest returns true.',
      'Check GET /v1/pipeline/runs/$RUN_ID artifacts.bombSuspected before decompressing untrusted payloads externally.',
      'Open the uploaded image directly in /emulator once ELF architecture is confirmed.',
    ],
  },
  devices: {
    slug: 'devices',
    moduleTag: 'HARDWARE REGISTRY',
    title: 'USB, Wireless & Debug Probe Attestation',
    headline: 'Zero-Trust Device Onboarding & Scope Signing',
    description:
      'Enumerates host USB PnP peripherals, Wi-Fi/BLE radios, and debug interfaces (UART/JTAG). Every device requires a signed legal attestation scope before any firmware intake, twin fuzzing, or endpoint probe is permitted.',
    primaryHref: '/devices',
    primaryLabel: 'Open Devices Console',
    guideHref: '/devices/guide',
    stages: [
      { step: '01', title: 'Discover Host Interfaces', detail: 'Queries host USB PnP and wireless adapters (or browser WebUSB/WebBluetooth) for live VID/PID/serial metadata.', artifact: '/v1/system/connected-devices' },
      { step: '02', title: 'Register Hardware Target', detail: 'Creates an org-isolated device record bound to transport (usb, wifi, ble, zigbee, zwave, uart, jtag).', artifact: 'deviceId UUID' },
      { step: '03', title: 'Sign Legal Attestation', detail: 'Records operator scope and legal basis into immutable SIEM & attestation tables.', artifact: 'x-attestation-id token' },
      { step: '04', title: 'Hand Off to Workbench', detail: 'Propagates deviceId & sf_att seamlessly into /intake, /lab, /emulator, /audit, and /attacks.', artifact: 'Cross-module session' },
    ],
    commands: [
      {
        id: 'dev-register',
        label: 'Register Device & Mint Attestation',
        channel: 'REST API (cURL)',
        summary: 'Creates a device entry and immediately signs a scoped authorization attestation.',
        command: `DEV_ID=$(curl -sS -X POST "http://127.0.0.1:4001/v1/devices" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"name":"Gateway-Proto-A","transport":"usb","fingerprint":"vid:0x1a86 pid:0x7523"}' | jq -r .id)
curl -sS -X POST "http://127.0.0.1:4001/v1/attestations" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"deviceId":"'"$DEV_ID"'","scope":"bench static+twin verification","legalBasis":"Owned hardware lab ticket LAB-104"}' | jq .`,
        expectedOutcome: '201 Created returning attestation id ready to pass as x-attestation-id.',
      },
      {
        id: 'dev-probe',
        label: 'Enumerate Connected USB & Wireless Buses',
        channel: 'REST API (cURL)',
        summary: 'Reads cached 15s host PnP hardware and wireless adapter inventory.',
        command: `curl -sS "http://127.0.0.1:4001/v1/system/connected-devices" -H "Authorization: Bearer $SF_TOKEN" | jq .counts,.devices`,
        expectedOutcome: 'Lists USB hubs/HID/ADB bridges and Wi-Fi/BLE adapters without mutating drivers.',
      },
      {
        id: 'dev-usb-cli',
        label: 'Inspect USB & Serial Interfaces Manually',
        channel: 'Hardware / Twin',
        summary: 'Lists USB descriptors (Linux/macOS) or PnP USB devices (PowerShell) and checks ADB authorization state.',
        command: `# Windows PowerShell:
Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'USB\\*' } | Select-Object Name, Status, PNPDeviceID
# ADB bridge check:
adb devices -l`,
        expectedOutcome: 'Displays VID/PID strings, driver health, and attached Android/IoT ADB endpoints.',
      },
    ],
    verificationChecklist: [
      'Viewer and Auditor roles are blocked (403) from registering devices, signing attestations, or reusing org attestations on scans.',
      'Include ticket or hardware ownership reference in legalBasis for clean audit attribution.',
    ],
  },
  lab: {
    slug: 'lab',
    moduleTag: 'BENCH LAB',
    title: 'Device Lab & ADB / Zero-Day Probing',
    headline: 'Interactive Hardware Interface & Fault Inspection',
    description:
      'Combines USB/ADB property auditing, OTA verification, listening-socket checks, and source/string zero-day deep hunts with real-time findings persistence.',
    primaryHref: '/lab',
    primaryLabel: 'Open Device Lab',
    guideHref: '/lab/guide',
    stages: [
      { step: '01', title: 'Inspect Target Properties', detail: 'Audits ro.debuggable, ro.secure, verifiedbootstate, SELinux mode, and ADB over TCP status.', artifact: 'Hardening diff' },
      { step: '02', title: 'Socket & Service Sweep', detail: 'Maps listening ports (5555 ADB TCP, 23 Telnet, 1883 MQTT, 80 HTTP) against safe exposure policies.', artifact: 'Port exposure flags' },
      { step: '03', title: 'OTA & Partition Verification', detail: 'Validates bootloader lock status, AVB/dm-verity state, and OTA package signature metadata.', artifact: 'Boot integrity proof' },
      { step: '04', title: 'Deep Zero-Day Hunt', detail: 'Submits captured decompiled/extracted code blocks into /v1/ops/zero-day/hunt.', artifact: 'Ranked CWE candidates' },
    ],
    commands: [
      {
        id: 'lab-adb',
        label: 'Manual ADB Hardening & Port Inspection',
        channel: 'Hardware / Twin',
        summary: 'Read-only ADB shell diagnostics to verify debuggable flags, SELinux state, and listening sockets.',
        command: `adb shell "getprop ro.debuggable; getprop ro.secure; getprop ro.boot.verifiedbootstate; getenforce; ss -tulpen 2>/dev/null || netstat -tuln"`,
        expectedOutcome: 'Production builds should report ro.debuggable=0, ro.secure=1, green verifiedbootstate, Enforcing SELinux, and no 0.0.0.0:5555.',
      },
      {
        id: 'lab-logcat',
        label: 'Capture Bounded Diagnostic Logcat',
        channel: 'Hardware / Twin',
        summary: 'Extracts the most recent 200 error/warning lines for secret-leak or crash-trace inspection.',
        command: `adb logcat -d -v time -t 200 "*:W" | grep -iE "token|secret|password|segfault|avc: denied"`,
        expectedOutcome: 'Surfaces accidental credential logging, native crash backtraces, and SELinux policy denials.',
      },
    ],
    verificationChecklist: [
      'Always verify physical USB authorization popup before capturing device properties.',
      'Check if port 5555 is bound on any interface; disable network ADB (`setprop service.adb.tcp.port -1`) before deployment.',
    ],
  },
  emulator: {
    slug: 'emulator',
    moduleTag: 'QEMU DIGITAL TWIN',
    title: 'Digital Twin Boot, Snapshots & Crash Replay',
    headline: 'Isolated Instruction-Level Fault Reproduction',
    description:
      'Boots uploaded firmware inside an isolated QEMU/sandbox twin architecture (ARM, ARM64, MIPS, x86_64, RISC-V), records input traces, captures deterministic state snapshots, and replays crash inputs safely.',
    primaryHref: '/emulator',
    primaryLabel: 'Open Emulator Twin',
    guideHref: '/emulator/guide',
    stages: [
      { step: '01', title: 'Provision Twin Session', detail: 'Allocates memory/arch profile and mounts firmware image asynchronously (`booting` -> `ready`).', artifact: 'emu_* session ID' },
      { step: '02', title: 'Feed Console & Snapshot', detail: 'Injects stdin/protocol frames and freezes SHA-256 hashed execution state.', artifact: 'snap_* checkpoint' },
      { step: '03', title: 'Replay & Determinism', detail: 'Re-executes input trace from any snapshot to prove patch effectiveness.', artifact: 'Replay trace diff' },
      { step: '04', title: 'Boundary Fault Fuzzing', detail: 'Triggers stack-overflow, format-string, heap-UAF, and auth-bypass assertions.', artifact: 'Crash repro bundle' },
    ],
    commands: [
      {
        id: 'emu-boot',
        label: 'Boot Attested Digital Twin & Snapshot',
        channel: 'REST API (cURL)',
        summary: 'Creates a twin session linked to a firmware image, feeds test input, and captures a reproducible snapshot.',
        command: `SID=$(curl -sS -X POST "http://127.0.0.1:4001/v1/emulator/sessions" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "x-attestation-id: $SF_ATTESTATION" -H "Content-Type: application/json" \\
  -d '{"arch":"arm","memoryMb":256,"firmwareId":"'"$FIRMWARE_ID"'","deviceId":"'"$DEVICE_ID"'"}' | jq -r .id)
curl -sS -X POST "http://127.0.0.1:4001/v1/emulator/sessions/$SID/snapshots" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "x-attestation-id: $SF_ATTESTATION" -H "Content-Type: application/json" \\
  -d '{"note":"clean-boot-baseline"}' | jq .`,
        expectedOutcome: '201 Created returning sessionId and baseline snapshot stateHash.',
      },
      {
        id: 'emu-qemu-cli',
        label: 'Manual Local QEMU User-Mode Binary Test',
        channel: 'Hardware / Twin',
        summary: 'Runs an isolated ARM ELF binary locally with QEMU user emulation and restricted network.',
        command: `qemu-arm-static -strace -E LD_PRELOAD="" ./extracted-usr-bin-httpd --version`,
        expectedOutcome: 'Prints syscall trace without host network exposure or live system mutation.',
      },
    ],
    verificationChecklist: [
      'Confirm session status reaches "ready" before triggering crash replay or boundary fuzzing.',
      'Export crash snapshot IDs from /reports or link them straight from /findings/[id].',
    ],
  },
  audit: {
    slug: 'audit',
    moduleTag: 'ENDPOINT & FLOW AUDIT',
    title: 'IoT Endpoint Hardening & Network Flow Auditor',
    headline: 'Protocol Posture, TLS Hygiene & Traffic Anomaly Checks',
    description:
      'Evaluates exposed TCP/UDP services (Telnet/23, HTTP/80, ADB/5555, MQTT/1883), TLS cipher downgrades, Secure Boot state, and anomalous outbound byte/auth-failure telemetry.',
    primaryHref: '/audit',
    primaryLabel: 'Open Endpoint Audit',
    guideHref: '/audit/guide',
    stages: [
      { step: '01', title: 'Inventory Open Ports & TLS', detail: 'Maps device ports and TLS versions against IoT baseline controls.', artifact: 'check verdict matrix' },
      { step: '02', title: 'Analyze Network Flows', detail: 'Flags unencrypted cleartext MQTT/Modbus/HTTP, brute-force auth counters, and high egress ratios.', artifact: 'anomaly alerts' },
      { step: '03', title: 'Correlate CWE Precedents', detail: 'Maps insecure boot/debug ports to CWE-319, CWE-326, CWE-1258, and CVSS scores.', artifact: 'Audit report rows' },
    ],
    commands: [
      {
        id: 'aud-ep',
        label: 'Run Attested Endpoint Posture Audit',
        channel: 'REST API (cURL)',
        summary: 'Submits observed device ports, TLS version, and Secure Boot status to /v1/ops/pentest/run.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/pentest/run" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "x-attestation-id: $SF_ATTESTATION" -H "Content-Type: application/json" \\
  -d '{"deviceId":"'"$DEVICE_ID"'","openPorts":[443,8883],"tlsVersion":"TLSv1.3","secureBootEnabled":true}' | jq .`,
        expectedOutcome: '200 OK with overallPosture, trafficRiskScore, and check-by-check remediation guidance.',
      },
      {
        id: 'aud-tls',
        label: 'Verify Local Device TLS 1.3 & Cipher Hygiene',
        channel: 'Host CLI',
        summary: 'Tests local/lab IoT endpoint TLS negotiation and verifies weak TLSv1.0/1.1 is rejected.',
        command: `openssl s_client -connect 127.0.0.1:8883 -tls1_3 -brief </dev/null
openssl s_client -connect 127.0.0.1:8883 -tls1 </dev/null 2>&1 | grep -E "alert|Protocol|no protocols"`,
        expectedOutcome: 'TLS 1.3 handshake succeeds; TLS 1.0 handshake is rejected with protocol alert.',
      },
    ],
    verificationChecklist: [
      'Ensure Secure Boot and JTAG/SWD fuse locks are enabled prior to production release.',
      'Replace plaintext MQTT (1883) and HTTP (80) with mTLS (8883) and HTTPS (443).',
    ],
  },
  radar: {
    slug: 'radar',
    moduleTag: 'N-DAY RADAR & PATCHES',
    title: 'NVD 2.0 CVE Radar, Online Verifier & OTA Patch Diffs',
    headline: 'Continuous SBOM Vulnerability Triage & Signed Update Checks',
    description:
      'Polls live NVD 2.0 feeds, verifies individual CVE/CVSS IDs online across NVD, MITRE CVE Services, and CIRCL (providing novel zero-day exploitation mechanics when absent), diffs old vs. patched binaries, and checks Ed25519 anti-rollback OTA manifests.',
    primaryHref: '/radar',
    primaryLabel: 'Open CVE Radar',
    guideHref: '/radar/guide',
    stages: [
      { step: '01', title: 'Poll Live Advisories', detail: 'Fetches recent NVD 2.0 CVEs or matches caller-supplied SBOM inventories against semver bounds.', artifact: 'Advisories & urgency' },
      { step: '02', title: 'Online CVE Verification', detail: 'Cross-checks CVE IDs across NVD -> MITRE -> CIRCL or models zero-day CWE mechanics.', artifact: 'existsOnInternet verdict' },
      { step: '03', title: 'Binary Patch Diff', detail: 'Compares old vs. new firmware images to confirm dangerous sink elimination without backdoors.', artifact: 'similarity & verdict' },
      { step: '04', title: 'Ed25519 OTA Verification', detail: 'Validates SHA-256 digest, Ed25519 signature, and anti-rollback monotonic counter.', artifact: 'authentic: boolean' },
    ],
    commands: [
      {
        id: 'rad-verify',
        label: 'Verify Any CVE / Zero-Day Online',
        channel: 'REST API (cURL)',
        summary: 'Queries NVD 2.0, MITRE CVE v5, and CIRCL with conceptual exploitation fallback if absent.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/cve/verify" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"cveId":"CVE-2024-3094","context":{"cwe":"CWE-506","component":"xz-utils"}}' | jq .`,
        expectedOutcome: '200 OK with publishedScore, cvssVersion, officialSummary, and verificationSource.',
      },
      {
        id: 'rad-check',
        label: 'Match Advisories Against SBOM Component',
        channel: 'REST API (cURL)',
        summary: 'Evaluates exposure urgency (act-now / triage / clear) for an installed package version.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/radar/check" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"firmwareRef":"gw-2.4","sbom":[{"name":"openssl","version":"3.0.1"}],"advisories":[{"id":"CVE-2023-0286","summary":"X.400 type confusion","affected":[{"name":"openssl","versionEnd":"3.0.8","versionEndType":"excluding"}],"epss":0.62}]}' | jq .`,
        expectedOutcome: '200 OK with exposed: true, urgency, and twin re-run descriptor.',
      },
    ],
    verificationChecklist: [
      'Pass oldText/newText alongside oldHex/newHex to /v1/patch/verify to prove vulnerable sink elimination.',
      'Enforce strictly monotonic rollbackCounter values in every signed OTA update manifest.',
    ],
  },
  copilot: {
    slug: 'copilot',
    moduleTag: 'SECURITY COPILOT',
    title: 'Autonomous Playbooks & Vulnerability Scan Engine',
    headline: 'One-Click Playbook Orchestration & Manual Payloads',
    description:
      'Coordinates MCP tools, self-scanner audits, static/taint deep hunts, endpoint checks, and online CVE resolution through 6 structured automation playbooks.',
    primaryHref: '/copilot',
    primaryLabel: 'Open Copilot',
    guideHref: '/copilot/guide',
    stages: [
      { step: '01', title: 'Select Playbook', detail: 'Choose from vulnerability-bug-zeroday-scan, zero-day-deep-hunt, full-device-sweep, boot-and-fuzz-twin, audit-endpoints, or triage-and-verify.', artifact: 'Playbook intent' },
      { step: '02', title: 'Execute Correlated Engines', detail: 'Chains self-scanner, static sinks, taint tracking, and attested endpoint/twin actions.', artifact: 'Multi-step trace' },
      { step: '03', title: 'Classify & Verify CVEs', detail: 'Labels findings as vulnerability, bug, or zero-day-risk with live NVD/MITRE/CIRCL lookups.', artifact: 'discoveredIssues[]' },
    ],
    commands: [
      {
        id: 'cop-scan',
        label: 'Trigger Full Vulnerability, Bug & Zero-Day Scan',
        channel: 'REST API (cURL)',
        summary: 'Runs platform self-scan + code/firmware zero-day heuristic checks in one request.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/copilot/automate" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"playbook":"vulnerability-bug-zeroday-scan","includeSelfScan":true,"probeText":"char buf[32]; gets(buf);"}' | jq .`,
        expectedOutcome: '200 OK returning discoveredIssues, selfScanSummary, cveChecks, and step trace.',
      },
      {
        id: 'cop-triage',
        label: 'Run Triage & SIEM Health Playbook (No Attestation Required)',
        channel: 'REST API (cURL)',
        summary: 'Aggregates org finding priorities, taint paths, and live SIEM/watchdog status.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/copilot/automate" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"playbook":"triage-and-verify"}' | jq .summary,.steps`,
        expectedOutcome: '200 OK summarizing active high-priority findings and SIEM chain status.',
      },
    ],
    verificationChecklist: [
      'Ensure Analyst, Admin, or Owner role when executing playbooks other than triage-and-verify.',
      'Supply x-attestation-id whenever deviceId is passed to target hardware playbooks.',
    ],
  },
  telemetry: {
    slug: 'telemetry',
    moduleTag: 'SIEM · LB · SELF-SCAN',
    title: 'SIEM Hash Chain, Load Balancer & 24/7 Self-Scanner',
    headline: 'Continuous Runtime Integrity & Circuit-Broken Routing',
    description:
      'Monitors key-signed JWS HS256 SIEM audit trails serialized via PostgreSQL advisory locks, balances `/v1/*` requests across isolated execution nodes with automatic cooldown circuit breaking, and runs a 7-point continuous self-scanner.',
    primaryHref: '/telemetry',
    primaryLabel: 'Open Live Telemetry',
    guideHref: '/telemetry/guide',
    stages: [
      { step: '01', title: 'Advisory-Locked SIEM Append', detail: 'Every auth, RBAC denial, or mutation writes an immutable row serialized via pg_advisory_xact_lock.', artifact: 'siem_events row' },
      { step: '02', title: 'Adaptive Load Balancing', detail: 'Routes API traffic via least-connections, round-robin, or weighted-response-time with EWMA p50/p95/p99 tracking.', artifact: 'x-lb-node headers' },
      { step: '03', title: '7-Point Self-Scanner', detail: 'Audits security headers, secret strength, CORS, rate limiters, RBAC coverage, SIEM chain, and heap utilization.', artifact: '0–100 score' },
    ],
    commands: [
      {
        id: 'tel-verify',
        label: 'Verify SIEM Hash Chain & Self-Scan Posture',
        channel: 'REST API (cURL)',
        summary: 'Requires read:audit (Owner/Admin/Auditor) for chain audit; Analyst+ can trigger manual self-scan.',
        command: `curl -sS "http://127.0.0.1:4001/v1/ops/audit/verify" -H "Authorization: Bearer $SF_TOKEN" | jq .
curl -sS -X POST "http://127.0.0.1:4001/v1/ops/self-scan/run" -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" -d '{}' | jq '{status,score,checksPassed,checksRun}'`,
        expectedOutcome: 'intact: true on SIEM chain and score: 100, status: "secure" with 7/7 checks passing.',
      },
      {
        id: 'tel-lb',
        label: 'Switch Load Balancer Scheduling Strategy',
        channel: 'REST API (cURL)',
        summary: 'Configures active LB strategy (least-connections | round-robin | weighted-response-time) or tests node health.',
        command: `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/load-balancer/config" \\
  -H "Authorization: Bearer $SF_TOKEN" -H "Content-Type: application/json" \\
  -d '{"strategy":"weighted-response-time"}' | jq '{strategy,activeNodes,latencyMs}'`,
        expectedOutcome: '200 OK switching live /v1/* scheduling across nodes.',
      },
    ],
    verificationChecklist: [
      'Viewer and Analyst roles receive 403 on /v1/ops/audit/verify and /v1/ops/siem/stream by policy.',
      'Check GET /ready before benchmarking to confirm PostgreSQL persistence is active.',
    ],
  },
  reports: {
    slug: 'reports',
    moduleTag: 'COMPLIANCE & PDF EXPORT',
    title: 'Executive Dossier, VEX 1.5 & Print/PDF Studio',
    headline: 'Audit-Ready Evidence Packaging Across All Modules',
    description:
      'Consolidates Attack Simulator terminal sessions, Postgres findings, online NVD/MITRE/CIRCL CVE verifications, Self-Scanner scorecards, and SIEM integrity proofs into Markdown, JSON, CycloneDX VEX 1.5, and formatted A4 Print/PDF reports.',
    primaryHref: '/reports',
    primaryLabel: 'Open Reports Console',
    guideHref: '/reports/guide',
    stages: [
      { step: '01', title: 'Merge Local & Postgres Evidence', detail: 'Loads browser simSessionStore runs immediately and enriches with Postgres dossier when signed in.', artifact: 'Unified dossier view' },
      { step: '02', title: 'Online CVE Corroboration', detail: 'Attaches NVD/MITRE/CIRCL scores or zero-day exploitation mechanics inline.', artifact: 'Verified CVE cards' },
      { step: '03', title: 'Format A4 PDF / VEX 1.5', detail: 'Applies print-paper A4 masthead, KPI scorecard, crisp tables, and break-safe blocks on Print / PDF.', artifact: 'Print/PDF & VEX 1.5' },
    ],
    commands: [
      {
        id: 'rep-dossier',
        label: 'Fetch Complete Assurance Dossier JSON',
        channel: 'REST API (cURL)',
        summary: 'Pulls aggregated findings, confirmed CVEs, self-scan score, load balancer metrics, and SIEM chain state.',
        command: `curl -sS "http://127.0.0.1:4001/v1/ops/reports/dossier" -H "Authorization: Bearer $SF_TOKEN" | jq '{summary,confirmedCvesCount:(.confirmedCves|length),findingsCount:(.findings|length)}'`,
        expectedOutcome: '200 OK containing the structured compliance JSON payload.',
      },
      {
        id: 'rep-tests',
        label: 'Run Full Automated Workspace Test Suite',
        channel: 'Host CLI',
        summary: 'Executes all 229 workspace tests (Web, Workers, Graph, MCP, API) plus PostgreSQL integration checks.',
        command: `npm run test:workspaces && npm --prefix apps/api run test -- tests/postgres.test.ts`,
        expectedOutcome: 'Zero failures across all packages and PostgreSQL persistence suite.',
      },
    ],
    verificationChecklist: [
      'Click "Print / PDF" on /reports (Ctrl+P -> Save as PDF, Background graphics off/optional) for the clean A4 white-paper executive dossier.',
      'Use "Export Styled HTML Dossier" for a self-contained portable artifact shareable offline.',
    ],
  },
};

export const MODULE_GUIDE_LIST = Object.values(MODULE_GUIDES);
