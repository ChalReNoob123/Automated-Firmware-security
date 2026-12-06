export type LabProfile = {
  id: string;
  name: string;
  arch: 'arm' | 'aarch64' | 'mipsel';
  soc: string;
  android: string;
  ram: string;
  memoryMb: number;
  defaultPorts: string;
};

export const PROFILES: LabProfile[] = [
  {
    id: 'pixel',
    name: 'Pixel 8 Pro',
    arch: 'aarch64',
    soc: 'Tensor G3',
    android: '14 (API 34)',
    ram: '12 GB',
    memoryMb: 1024,
    defaultPorts: '443, 8883',
  },
  {
    id: 'gateway',
    name: 'IoT Gateway GW-200',
    arch: 'arm',
    soc: 'Cortex-A53',
    android: '13 Go (API 33)',
    ram: '2 GB',
    memoryMb: 512,
    defaultPorts: '443, 8883, 1883',
  },
  {
    id: 'cam',
    name: 'Smart Cam C1',
    arch: 'mipsel',
    soc: 'Ingenic T31',
    android: '11 (API 30)',
    ram: '512 MB',
    memoryMb: 256,
    defaultPorts: '80, 554, 5555',
  },
];

export type DeviceItem = { id: string; name: string; transport: string; attested?: boolean };
export type FirmwareItem = {
  id: string;
  version: string;
  sha256: string;
  bytes: number;
  deviceId?: string | null;
  encryptedAtRest?: boolean;
  createdAt?: string;
};

export type TwinSession = {
  id: string;
  arch: string;
  memoryMb: number;
  backend: string;
  status: string;
  bootDeadline?: string;
  launchError?: string;
  image?: {
    firmwareId: string;
    version: string;
    sha256: string;
    bytes: number;
    elf: { machine: string; bits: number; endian: string; entry: string; exeType: string } | null;
    banner: string[];
  };
  bootLog: string[];
  inputTrace: string[];
  snapshots: { id: string; stateHash: string; inputTrace: string[]; createdAt: string; note?: string }[];
  crashes: { id: string; reason: string; snapshotId: string | null; inputTrace: string[]; at: string }[];
};

export type EndpointAuditReport = {
  deviceId: string;
  transport: string;
  auditedAt: string;
  overallPosture: 'hardened' | 'needs-remediation' | 'critical-exposure';
  trafficRiskScore: number;
  protocolFindingsCount: number;
  checks: { vector: string; status: 'pass' | 'fail' | 'warn'; severity: string; detail: string; remediation: string }[];
};

export type PipelineRunDoc = {
  runId: string;
  status: 'queued' | 'running' | 'done' | 'failed';
  findingsCount?: number;
  error?: string;
  metrics?: Record<string, unknown>;
  stageStatus?: Record<string, string>;
};

export type LabSnap = {
  id: string;
  at: string;
  hash: string;
  state: string;
  twinSnapshotId?: string;
  note?: string;
};

export function djb2Hex(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h.toString(16).padStart(8, '0');
}

export function humanBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

export function parsePortsList(raw: string): number[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
}

export type AdbContext = {
  profile: LabProfile;
  packages: string[];
  device?: DeviceItem | null;
  firmware?: FirmwareItem | null;
  twin?: TwinSession | null;
  secureBoot: boolean;
  tlsVersion: string;
  portsRaw: string;
};

export type AdbExecResult = {
  lines: string[];
  nextPackages?: string[];
  action?: 'reboot' | 'crash';
  crashReason?: string;
};

export function runLocalAdbCommand(raw: string, ctx: AdbContext): AdbExecResult {
  const trimmed = raw.trim();
  const [cmd, ...rest] = trimmed.split(/\s+/);
  const arg = rest.join(' ');
  const lines: string[] = [`shell@${ctx.profile.id} $ ${trimmed}`];
  const ports = parsePortsList(ctx.portsRaw);

  switch (cmd) {
    case 'help':
      lines.push(
        'getprop | uname -a | pm list packages | dumpsys <battery|ota|net> | ls /system | cat /proc/cpuinfo',
        'verify-ota | scan-ports | sepolicy | install <pkg> | uninstall <pkg> | crash <reason> | reboot | whoami'
      );
      return { lines };
    case 'whoami':
    case 'id':
      lines.push('uid=2000(shell) gid=2000(shell) groups=2000(shell),1007(log),adb');
      return { lines };
    case 'uname':
      lines.push(`Linux ${ctx.profile.id} 5.15.148-sentinelforge #1 SMP PREEMPT ${ctx.profile.arch}`);
      return { lines };
    case 'getprop':
      lines.push(
        `[ro.product.model]: [${ctx.profile.name}]`,
        `[ro.product.cpu.abi]: [${ctx.profile.arch}]`,
        `[ro.build.version.release]: [${ctx.profile.android}]`,
        `[ro.hardware]: [${ctx.profile.soc}]`,
        `[ro.boot.verifiedbootstate]: [${ctx.secureBoot ? 'green' : 'orange'}]`,
        `[ro.sf.tls.min]: [${ctx.tlsVersion || 'unspecified'}]`,
        `[ro.sf.device.id]: [${ctx.device?.id ?? 'unlinked'}]`,
        `[ro.sf.firmware.sha256]: [${ctx.firmware?.sha256 ? ctx.firmware.sha256.slice(0, 16) + '…' : 'none'}]`
      );
      return { lines };
    case 'pm':
      if (rest[0] === 'list' && rest[1] === 'packages') {
        ctx.packages.forEach((p) => lines.push(`package:${p}`));
      } else {
        lines.push('usage: pm list packages');
      }
      return { lines };
    case 'dumpsys':
      if (arg === 'battery') {
        lines.push('level: 87', 'status: Discharging', 'health: Good');
      } else if (arg === 'ota') {
        lines.push(
          ctx.firmware
            ? `active_image: ${ctx.firmware.version} (${humanBytes(ctx.firmware.bytes)})\nsha256: ${ctx.firmware.sha256}`
            : 'active_image: stock bench profile (no uploaded firmware attached)'
        );
      } else if (arg === 'net') {
        lines.push(`transport: ${ctx.device?.transport ?? 'bench'}`, `listening_ports: ${ports.join(', ') || 'none'}`);
      } else {
        lines.push(`dumpsys ${arg || 'services'}: 4 services active, twin=${ctx.twin ? ctx.twin.status : 'unlinked'}`);
      }
      return { lines };
    case 'verify-ota':
      if (!ctx.firmware) {
        lines.push('No org firmware selected. Attach an uploaded image in the Firmware Bench panel first.');
      } else {
        lines.push(
          `Image: ${ctx.firmware.version} (${ctx.firmware.id})`,
          `SHA-256: ${ctx.firmware.sha256}`,
          `Storage: ${ctx.firmware.encryptedAtRest ? 'AES-GCM sealed at rest' : 'org-scoped unsealed'}`,
          ctx.secureBoot ? 'Boot policy: avb/dm-verity ENFORCED' : 'Boot policy: WARNING unlocked / orange state'
        );
      }
      return { lines };
    case 'scan-ports':
      lines.push(
        `Probing exposed sockets [${ports.join(', ') || 'none'}]…`,
        ...ports.map((p) => {
          const risky = p === 23 || p === 5555 || p === 80 || p === 1883;
          return `  tcp/${p}  ${risky ? 'WARN (cleartext or remote debug port exposed)' : 'OK (TLS / restricted service)'}`;
        })
      );
      return { lines };
    case 'sepolicy':
      lines.push(
        `enforcing=${ctx.secureBoot ? 1 : 0} adb_over_tcp=${ports.includes(5555) ? 'EXPOSED' : 'disabled'}`,
        ctx.twin ? `twin_backend=${ctx.twin.backend} arch=${ctx.twin.arch}` : 'twin_backend=disconnected'
      );
      return { lines };
    case 'ls':
      lines.push(arg === '/system' || !arg ? 'bin  etc  fonts  lib  priv-app  usr' : `ls: ${arg}: No such file or directory`);
      return { lines };
    case 'cat':
      lines.push(
        arg === '/proc/cpuinfo'
          ? `Processor: ${ctx.profile.soc} (${ctx.profile.arch})\nMemory: ${ctx.profile.ram}`
          : `cat: ${arg || ''}: No such file`
      );
      return { lines };
    case 'install':
      if (!arg) {
        lines.push('usage: install <package>');
        return { lines };
      }
      if (ctx.packages.includes(arg)) {
        lines.push('Failure [INSTALL_FAILED_ALREADY_EXISTS]');
        return { lines };
      }
      lines.push(`Success — ${arg} installed into bench package registry`);
      return { lines, nextPackages: [...ctx.packages, arg] };
    case 'uninstall':
      if (!ctx.packages.includes(arg)) {
        lines.push('Failure [DELETE_FAILED_INTERNAL_ERROR]');
        return { lines };
      }
      lines.push('Success');
      return { lines, nextPackages: ctx.packages.filter((x) => x !== arg) };
    case 'crash':
      lines.push(`Triggering crash marker: ${arg || 'manual fault injection'}…`);
      return { lines, action: 'crash', crashReason: arg || 'manual lab fault injection' };
    case 'reboot':
      lines.push('rebooting bench & resetting transient state…');
      return { lines, action: 'reboot' };
    case '':
      return { lines: [] };
    default:
      lines.push(`${cmd}: command not found (try help)`);
      return { lines };
  }
}

export function buildLabDiagnosticBundle(params: {
  exportedAt: string;
  profile: LabProfile;
  device: DeviceItem | null;
  firmware: FirmwareItem | null;
  run: PipelineRunDoc | null;
  twin: TwinSession | null;
  pentest: EndpointAuditReport | null;
  packages: string[];
  logs: string[];
  shellHist: string[];
}) {
  return {
    schema: 'sentinelforge.device-lab.bundle/v1',
    exportedAt: params.exportedAt,
    profile: params.profile,
    attestedDevice: params.device,
    attachedFirmware: params.firmware,
    pipelineRun: params.run,
    digitalTwin: params.twin,
    endpointPosture: params.pentest,
    packages: params.packages,
    recentLogs: params.logs.slice(-80),
    adbTranscript: params.shellHist.slice(-80),
  };
}
