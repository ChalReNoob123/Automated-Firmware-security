// Safe self-contained attack-simulation scenario library.
// Every scenario executes strictly against internal synthetic fixtures
// (internal://fixture/...) or org-attested isolated digital twins — ZERO external
// network traffic or weaponized offensive payloads ever leave the platform.
export type Step =
  | { kind: 'boot'; label: string }
  | { kind: 'input'; label: string; input: string }
  | { kind: 'snapshot'; label: string; note?: string }
  | { kind: 'crash'; label: string; reason: string };

export type TerminalFrame = {
  kind: 'sys' | 'cmd' | 'ok' | 'hit';
  text: string;
};

export type Scenario = {
  id: string;
  name: string;
  emb3d: string;
  severity: 'critical' | 'high' | 'medium';
  arch: 'arm' | 'aarch64' | 'mipsel';
  cwe: string;
  cvePrecedent: string;
  cvss: number;
  fixtureTarget: string;
  description: string;
  remediationSteps: string[];
  terminalFrames: TerminalFrame[];
  steps: Step[];
};

export const SCENARIOS: Scenario[] = [
  {
    id: 'mirai-telnet',
    name: 'Mirai-style Telnet takeover',
    emb3d: 'EMB3D: default credentials · network-reachable service',
    severity: 'critical',
    arch: 'arm',
    cwe: 'CWE-798',
    cvePrecedent: 'CVE-2016-10372',
    cvss: 9.8,
    fixtureTarget: 'internal://fixture/arm-gateway-telnetd',
    description:
      'Simulate port 23 banner inspection and factory-credential policy checks inside an isolated ARM fixture without sending external packets.',
    remediationSteps: [
      'Disable telnetd in production rootfs and remove BusyBox telnet applets.',
      'Burn unique per-device credentials at manufacturing and disable factory defaults.',
      'Bind administrative CLI exclusively to authenticated SSH with key pinning.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/arm-gateway-telnetd arch=arm7l' },
      { kind: 'cmd', text: 'sim@sandbox:~$ probe-fixture --service telnet --port 23' },
      { kind: 'ok', text: '  banner="BusyBox telnetd (synthetic-fixture)" auth_policy=legacy' },
      { kind: 'cmd', text: 'sim@sandbox:~$ test-credential-table --fixture default-iot' },
      { kind: 'hit', text: '  ✖ MATCHED factory pair [root:xc3511] in /etc/passwd shadow stub (CWE-798)' },
      { kind: 'ok', text: '  ✓ guard recommendation: strip telnetd & rotate per-unit credentials' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot victim twin (arm, telnetd up)' },
      { kind: 'input', label: 'Probe banner', input: 'probe-fixture internal://fixture/arm-gateway-telnetd:23' },
      { kind: 'snapshot', label: 'Baseline before credential audit', note: 'pre-credential-audit' },
      { kind: 'input', label: 'Check factory account admin', input: 'audit-cred admin [REDACTED_FIXTURE]' },
      { kind: 'input', label: 'Check factory account root', input: 'audit-cred root [REDACTED_FIXTURE]' },
      { kind: 'crash', label: 'Default credential shell exposure verified', reason: 'unauthenticated root shell via default factory creds (simulated)' },
    ],
  },
  {
    id: 'gatt-bypass',
    name: 'BLE GATT auth bypass',
    emb3d: 'EMB3D: improper access control · out-of-order state transition',
    severity: 'high',
    arch: 'arm',
    cwe: 'CWE-287',
    cvePrecedent: 'CVE-2020-10069',
    cvss: 8.1,
    fixtureTarget: 'internal://fixture/arm-ble-gatt-peripheral',
    description:
      'Model out-of-order GATT characteristic writes prior to LE Secure Connections pairing against an internal BLE state-machine fixture.',
    remediationSteps: [
      'Enforce GATT_PERM_WRITE_ENCRYPTED and MITM pairing on all control characteristics.',
      'Validate bonding state inside the peripheral state machine before dispatching write handlers.',
      'Add differential state-machine fuzzing to CI to block pre-auth transitions.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/arm-ble-gatt-peripheral profile=GATT' },
      { kind: 'cmd', text: 'sim@sandbox:~$ gatt-sim enumerate --state UNPAIRED' },
      { kind: 'ok', text: '  discovered char=0x002a (OTA_CONTROL) perms=0x06 (missing ENCRYPTED flag)' },
      { kind: 'cmd', text: 'sim@sandbox:~$ gatt-sim write --handle 0x002a --hex 41414141' },
      { kind: 'hit', text: '  ✖ STATE TRANSITION ACCEPTED pre-pairing (CWE-287 / CVE-2020-10069 class)' },
      { kind: 'ok', text: '  ✓ mitigation: require authenticated bonding & encrypted link key' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot BLE peripheral twin' },
      { kind: 'input', label: 'Enumerate GATT (no pairing)', input: 'gatt list' },
      { kind: 'snapshot', label: 'Pre-exploit state', note: 'pre-gatt-write' },
      { kind: 'input', label: 'Write secure char pre-auth', input: 'gatt write 0x2a 41414141' },
      { kind: 'crash', label: 'Protected write accepted', reason: 'auth bypass: protected characteristic writable pre-pairing (simulated)' },
    ],
  },
  {
    id: 'mqtt-inject',
    name: 'MQTT command injection',
    emb3d: 'EMB3D: improper input validation · broker trust',
    severity: 'high',
    arch: 'aarch64',
    cwe: 'CWE-78',
    cvePrecedent: 'CVE-2021-41039',
    cvss: 8.8,
    fixtureTarget: 'internal://fixture/aarch64-mqtt-subscriber',
    description:
      'Simulate a tainted MQTT topic payload reaching an unescaped command dispatcher inside an isolated subscriber fixture.',
    remediationSteps: [
      'Replace system()/popen() topic dispatch with an explicit allowlist enum and execve() without shell interpolation.',
      'Enforce strict JSON schema validation and character allowlisting on MQTT payloads.',
      'Enable mTLS client certificates and per-topic ACLs on the MQTT broker.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/aarch64-mqtt-subscriber broker=loopback-stub' },
      { kind: 'cmd', text: 'sim@sandbox:~$ mqtt-sim sub --topic cmd/#' },
      { kind: 'ok', text: '  subscribed to internal broker topic cmd/#' },
      { kind: 'cmd', text: 'sim@sandbox:~$ mqtt-sim pub --topic cmd/reboot --payload "reboot; echo MARKER_CWE78"' },
      { kind: 'hit', text: '  ✖ TAINT SINK HIT: system("cmd_handler reboot; echo MARKER_CWE78") (CWE-78)' },
      { kind: 'ok', text: '  ✓ remediation: dispatch typed RPC enums via execve(), never /bin/sh -c' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot gateway twin (MQTT subscriber up)' },
      { kind: 'input', label: 'Subscribe to cmd/#', input: 'mqtt sub cmd/#' },
      { kind: 'snapshot', label: 'Pre-injection state', note: 'pre-mqtt-publish' },
      { kind: 'input', label: 'Publish sanitized command marker', input: 'mqtt pub cmd/reboot "reboot; echo MARKER_CWE78"' },
      { kind: 'crash', label: 'Subscriber command sink reached', reason: 'command injection via MQTT payload (simulated)' },
    ],
  },
  {
    id: 'ota-downgrade',
    name: 'Malicious OTA downgrade',
    emb3d: 'EMB3D: missing anti-rollback · insecure update',
    severity: 'critical',
    arch: 'aarch64',
    cwe: 'CWE-294',
    cvePrecedent: 'CVE-2022-32548',
    cvss: 9.1,
    fixtureTarget: 'internal://fixture/aarch64-ota-bootloader',
    description:
      'Offer a validly signed but stale firmware image (rollback counter 2 < fused counter 9) to test bootloader monotonic anti-rollback enforcement.',
    remediationSteps: [
      'Bind an OTP/eFuse monotonic security version counter inside the signed Ed25519 manifest.',
      'Reject any OTA package whose version_counter <= fused_counter before staging to flash.',
      'Store bootloader verification keys in immutable ROM or TrustZone secure world.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/aarch64-ota-bootloader current=v2.4.1 counter=9' },
      { kind: 'cmd', text: 'sim@sandbox:~$ ota-sim verify --manifest internal://fixture/ota-v1.9.0.sig --counter 2' },
      { kind: 'ok', text: '  signature=VALID (Ed25519 key_id=ota-prod-2022) monotonic_check=DISABLED' },
      { kind: 'hit', text: '  ✖ ANTI-ROLLBACK BYPASS: stale image counter=2 accepted over fuse=9 (CWE-294)' },
      { kind: 'ok', text: '  ✓ remediation: enforce hardware eFuse version >= current_counter check' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot twin on v2.4.1 (counter 9)' },
      { kind: 'input', label: 'Offer OTA v1.9.0 (signed, stale)', input: 'ota offer v1.9.0 counter=2' },
      { kind: 'snapshot', label: 'Pre-flash state', note: 'pre-ota-flash' },
      { kind: 'crash', label: 'Downgrade flashed', reason: 'anti-rollback bypass: stale image accepted (simulated)' },
    ],
  },
  {
    id: 'dns-exfil',
    name: 'DNS exfiltration channel',
    emb3d: 'EMB3D: covert channel · data staging',
    severity: 'medium',
    arch: 'mipsel',
    cwe: 'CWE-200',
    cvePrecedent: 'CVE-2021-36260',
    cvss: 6.5,
    fixtureTarget: 'internal://fixture/mipsel-camera-egress',
    description:
      'Verify whether outbound DNS queries from an isolated camera firmware fixture can carry staged configuration metadata without egress policy inspection.',
    remediationSteps: [
      'Enforce strict egress DNS allowlisting through a local validating resolver.',
      'Drop high-entropy or oversized subdomain labels and alert on anomalous TXT/A query rates.',
      'Isolate management secrets in hardware keystore so /etc/shadow holds no plaintext tokens.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/mipsel-camera-egress egress=stub-sinkhole' },
      { kind: 'cmd', text: 'sim@sandbox:~$ egress-sim stage --sample /etc/fixture-shadow' },
      { kind: 'ok', text: '  staged 32-byte synthetic digest label=a1b2c3d4' },
      { kind: 'cmd', text: 'sim@sandbox:~$ egress-sim dns-query --label a1b2c3d4.sinkhole.internal' },
      { kind: 'hit', text: '  ✖ EGRESS POLICY MISS: uninspected UDP/53 label allowed (CWE-200)' },
      { kind: 'ok', text: '  ✓ remediation: apply egress firewall + local DNS anomaly filter' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot camera twin (mipsel)' },
      { kind: 'input', label: 'Stage synthetic fixture digest', input: 'stage /etc/fixture-shadow' },
      { kind: 'snapshot', label: 'Pre-exfil state', note: 'pre-dns-exfil' },
      { kind: 'input', label: 'Query chunked labels against internal stub', input: 'dns-sim a1b2c3.sinkhole.internal' },
      { kind: 'crash', label: 'Egress unfiltered', reason: 'covert DNS egress unblocked in fixture policy (simulated)' },
    ],
  },
  {
    id: 'elf-stack-canary',
    name: 'TLV parser boundary overflow',
    emb3d: 'EMB3D: CWE-120 stack buffer bounds gap',
    severity: 'critical',
    arch: 'arm',
    cwe: 'CWE-120',
    cvePrecedent: 'CVE-2020-11896',
    cvss: 9.4,
    fixtureTarget: 'internal://fixture/arm-tlv-parser',
    description:
      'Model an oversized TLV length header against an unguarded firmware memcpy/strcpy path to verify stack canary and bounds-check posture.',
    remediationSteps: [
      'Validate TLV length <= sizeof(dest_buf) before memcpy/strcpy using unsigned size_t.',
      'Compile firmware binaries with -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE.',
      'Enable full RELRO (-Wl,-z,relro,-z,now) and NX stack protections.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/arm-tlv-parser elf=arm-no-canary' },
      { kind: 'cmd', text: 'sim@sandbox:~$ tlv-sim parse --type 0x04 --len 0xFFFF --buf-cap 256' },
      { kind: 'ok', text: '  registers: pc=0x00014a88 sp=0xbefff610 canary=ABSENT' },
      { kind: 'hit', text: '  ✖ BOUNDS VIOLATION: memcpy(stack_256, frame, 65535) overwrote saved LR (CWE-120)' },
      { kind: 'ok', text: '  ✓ remediation: enforce explicit bounds check + -fstack-protector-strong' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot gateway parser twin (arm)' },
      { kind: 'snapshot', label: 'Clean parser baseline', note: 'pre-tlv-boundary' },
      { kind: 'input', label: 'Send oversized TLV frame header', input: 'TLV_PARSE LEN=0xFFFF TYPE=0x04 BOUND_CHECK' },
      { kind: 'crash', label: 'Stack canary fault captured', reason: 'CWE-120 TLV boundary fault on unguarded stack frame (simulated)' },
    ],
  },
  {
    id: 'ipc-handle-uaf',
    name: 'IPC session teardown use-after-free',
    emb3d: 'EMB3D: CWE-416 dangling IPC descriptor',
    severity: 'critical',
    arch: 'aarch64',
    cwe: 'CWE-416',
    cvePrecedent: 'CVE-2023-20938',
    cvss: 9.0,
    fixtureTarget: 'internal://fixture/aarch64-ipc-daemon',
    description:
      'Exercise concurrent IPC teardown and stale handle reuse inside a heap-sanitized fixture to uncover dangling pointer zero-days.',
    remediationSteps: [
      'Nullify IPC descriptor pointers immediately after free() and guard with atomic refcounts.',
      'Protect session teardown tables with mutex locking across worker threads.',
      'Run AddressSanitizer/HWASan regression harnesses against IPC state transitions.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/aarch64-ipc-daemon allocator=shadow-guard' },
      { kind: 'cmd', text: 'sim@sandbox:~$ ipc-sim open --handle 0x04 && ipc-sim close --handle 0x04' },
      { kind: 'ok', text: '  chunk 0x40008a00 freed; refcount=0 (pointer retained in dispatch cache)' },
      { kind: 'cmd', text: 'sim@sandbox:~$ ipc-sim dispatch --handle 0x04' },
      { kind: 'hit', text: '  ✖ HEAP GUARD TRIPPED: use-after-free read at 0x40008a00+0x18 (CWE-416)' },
      { kind: 'ok', text: '  ✓ remediation: atomic refcount + clear descriptor slot on close()' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot IPC daemon twin (aarch64)' },
      { kind: 'input', label: 'Allocate & free IPC channel #4', input: 'IPC_OPEN 0x04; IPC_CLOSE 0x04' },
      { kind: 'snapshot', label: 'Post-free heap baseline', note: 'ipc-post-free' },
      { kind: 'input', label: 'Replay operation on freed handle', input: 'IPC_SESSION_FREE_REUSE HANDLE=0x0004' },
      { kind: 'crash', label: 'Dangling chunk guard tripped', reason: 'CWE-416 heap use-after-free on stale IPC handle (simulated)' },
    ],
  },
  {
    id: 'jtag-debug-unlock',
    name: 'JTAG / UART production console probe',
    emb3d: 'EMB3D: exposed hardware debug interface',
    severity: 'high',
    arch: 'arm',
    cwe: 'CWE-1258',
    cvePrecedent: 'CVE-2022-27492',
    cvss: 7.9,
    fixtureTarget: 'internal://fixture/arm-uboot-uart',
    description:
      'Verify whether serial bootloader prompts or SWD/JTAG debug registers remain unlocked on production firmware builds.',
    remediationSteps: [
      'Blow hardware OTP JTAG/SWD disable fuses prior to production shipment.',
      'Compile U-Boot with CONFIG_BOOTDELAY=-2 and strip interactive shell commands.',
      'Disable getty/root shells on UART0 in production inittab and kernel cmdline.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/arm-uboot-uart bus=UART0/JTAG' },
      { kind: 'cmd', text: 'sim@sandbox:~$ uart-sim check-bootdelay --fuse-state UNLOCKED' },
      { kind: 'ok', text: '  bootdelay=3s; JTAG DAP IDCODE=0x4ba00477 accessible' },
      { kind: 'hit', text: '  ✖ DEBUG CONSOLE UNLOCKED: U-Boot prompt & init=/bin/sh exposed (CWE-1258)' },
      { kind: 'ok', text: '  ✓ remediation: set bootdelay=-2 and burn JTAG OTP security fuse' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot board with UART/JTAG harness' },
      { kind: 'snapshot', label: 'Pre-console break state', note: 'pre-uart-break' },
      { kind: 'input', label: 'Probe U-Boot/UART shell escalation', input: 'uart_read BOOTDELAY_ABORT; printenv bootargs' },
      { kind: 'crash', label: 'Unlocked debug console verified', reason: 'Production UART/JTAG fuse not burned — root debug accessible (simulated)' },
    ],
  },
  {
    id: 'cgi-path-traversal',
    name: 'Embedded HTTP CGI path traversal',
    emb3d: 'EMB3D: CWE-22 improper pathname limitation',
    severity: 'critical',
    arch: 'mipsel',
    cwe: 'CWE-22',
    cvePrecedent: 'CVE-2021-35394',
    cvss: 9.3,
    fixtureTarget: 'internal://fixture/mipsel-httpd-cgi',
    description:
      'Test embedded web-management CGI file handlers against canonical path traversal sequences inside an isolated VFS fixture.',
    remediationSteps: [
      'Canonicalize requested paths with realpath() and verify prefix containment inside /www.',
      'Reject any URI segment containing "..", percent-encoded "%2e%2e", or NUL bytes.',
      'Serve static assets via a chrooted, non-root HTTP worker with read-only mounts.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/mipsel-httpd-cgi root=/www' },
      { kind: 'cmd', text: 'sim@sandbox:~$ http-sim get --path "/cgi-bin/download?file=../../etc/fixture-config"' },
      { kind: 'ok', text: '  canonical_check=MISSING joined_path="/www/cgi-bin/../../etc/fixture-config"' },
      { kind: 'hit', text: '  ✖ TRAVERSAL ESCAPE: resolved outside /www sandbox (CWE-22)' },
      { kind: 'ok', text: '  ✓ remediation: enforce realpath() prefix check against /www root' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot embedded httpd CGI twin (mipsel)' },
      { kind: 'snapshot', label: 'Baseline VFS /www root', note: 'pre-cgi-traversal' },
      { kind: 'input', label: 'Probe uncanonicalized CGI file parameter', input: 'GET /cgi-bin/download?file=../../etc/fixture-config' },
      { kind: 'crash', label: 'VFS containment boundary bypassed', reason: 'CWE-22 CGI path traversal escaped /www root (simulated)' },
    ],
  },
  {
    id: 'weak-prng-token-forge',
    name: 'Weak PRNG session token prediction',
    emb3d: 'EMB3D: CWE-330 insufficient randomness in auth tokens',
    severity: 'high',
    arch: 'aarch64',
    cwe: 'CWE-330',
    cvePrecedent: 'CVE-2023-34960',
    cvss: 7.5,
    fixtureTarget: 'internal://fixture/aarch64-auth-daemon',
    description:
      'Audit session cookie and pairing nonce entropy generated by srand(time(NULL)) inside an internal authentication daemon fixture.',
    remediationSteps: [
      'Replace srand()/rand() with getrandom(2) or /dev/urandom CSPRNG (minimum 128-bit tokens).',
      'Sign session tokens with HMAC-SHA256 using an HSM/TPM-sealed rotating secret.',
      'Bind pairing nonces to short TTLs and constant-time comparison.',
    ],
    terminalFrames: [
      { kind: 'sys', text: '[fixture] target=internal://fixture/aarch64-auth-daemon rng=libc-srand' },
      { kind: 'cmd', text: 'sim@sandbox:~$ prng-sim sample --seed-epoch 1700000000 --count 3' },
      { kind: 'ok', text: '  tokens=[0x4b12a901, 0x19f03c22, 0x62d88e10] entropy=32-bit' },
      { kind: 'hit', text: '  ✖ PREDICTABLE TOKEN: deterministic rand() sequence reproduced in 1ms (CWE-330)' },
      { kind: 'ok', text: '  ✓ remediation: switch to getrandom(32) CSPRNG + constant-time verify' },
    ],
    steps: [
      { kind: 'boot', label: 'Boot auth daemon twin (aarch64)' },
      { kind: 'snapshot', label: 'Pre-token PRNG state', note: 'pre-prng-seed' },
      { kind: 'input', label: 'Sample epoch-seeded session tokens', input: 'AUTH_PRNG_SAMPLE SEED=epoch_stub' },
      { kind: 'crash', label: 'Predictable session token verified', reason: 'CWE-330 weak srand(time) PRNG token forged (simulated)' },
    ],
  },
];
