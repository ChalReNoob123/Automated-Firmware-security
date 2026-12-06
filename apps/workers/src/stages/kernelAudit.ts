// Kernel, bootloader & embedded init-service hardening auditor.

export type KernelFinding = {
  id: string;
  severity: 'critical' | 'high' | 'medium';
  surface: 'kernel' | 'bootloader' | 'daemon' | 'credentials';
  title: string;
  evidence: string;
  remediation: string;
};

export type KernelAuditReport = {
  hardeningScore: number; // 0..100
  insecureDaemons: string[];
  kernelFlags: string[];
  findings: KernelFinding[];
  recommendations: string[];
};

const KERNEL_CHECKS: readonly {
  id: string;
  severity: KernelFinding['severity'];
  surface: KernelFinding['surface'];
  re: RegExp;
  title: string;
  remediation: string;
}[] = [
  {
    id: 'boot-root-shell',
    severity: 'critical',
    surface: 'bootloader',
    re: /\b(?:init=\/bin\/(?:sh|bash|ash)|single\s+console=ttyS0|rw\s+init=\/bin)\b/i,
    title: 'Unauthenticated Kernel Boot Shell Argument Detected',
    remediation: 'Lock U-Boot/bootloader environment and strip init=/bin/sh override flags in production builds.',
  },
  {
    id: 'aslr-disabled',
    severity: 'high',
    surface: 'kernel',
    re: /\b(?:nokaslr|randomize_va_space\s*=\s*0|CONFIG_RANDOMIZE_BASE\s+is\s+not\s+set)\b/i,
    title: 'Kernel / User-Space ASLR Disabled',
    remediation: 'Enable CONFIG_RANDOMIZE_BASE=y and enforce kernel.randomize_va_space=2.',
  },
  {
    id: 'stackprotector-missing',
    severity: 'high',
    surface: 'kernel',
    re: /\bCONFIG_STACKPROTECTOR(?:_STRONG)?\s+is\s+not\s+set\b/i,
    title: 'Kernel Stack Canary Protection Disabled',
    remediation: 'Compile firmware kernel with CONFIG_STACKPROTECTOR_STRONG=y and CONFIG_STRICT_KERNEL_RWX=y.',
  },
  {
    id: 'insecure-telnet-daemon',
    severity: 'critical',
    surface: 'daemon',
    re: /\b(?:telnetd\b|busybox\s+telnetd|utelnetd)\b/i,
    title: 'Cleartext Telnet Daemon Present in Rootfs / Init Scripts',
    remediation: 'Remove telnetd from firmware image and mandate SSHv2 with key-based authentication.',
  },
  {
    id: 'empty-shadow-root',
    severity: 'critical',
    surface: 'credentials',
    re: /^root::\d*:/m,
    title: 'Empty /etc/shadow Password Hash for Root Account',
    remediation: 'Lock the root shadow entry (root:!:...) and provision per-device credentials on manufacturing.',
  },
  {
    id: 'ssh-root-permit',
    severity: 'medium',
    surface: 'daemon',
    re: /\bPermitRootLogin\s+yes\b/i,
    title: 'SSH Direct Root Login Permitted',
    remediation: 'Set PermitRootLogin no and drop privileges to non-root service accounts.',
  },
  {
    id: 'mac-framework-disabled',
    severity: 'high',
    surface: 'kernel',
    re: /\b(?:selinux=0|enforcing=0|apparmor=0)\b/i,
    title: 'Mandatory Access Control (SELinux / AppArmor) Disabled at Boot',
    remediation: 'Enforce SELinux/AppArmor confinement and seccomp-bpf syscall filters on network-facing daemons.',
  },
];

const DAEMON_SIGNATURES = ['telnetd', 'dropbear', 'sshd', 'httpd', 'uhttpd', 'tftpd', 'mosquitto', 'dnsmasq'] as const;

/**
 * Audits extracted bootloader command lines, kernel build flags, and rootfs service configurations.
 */
export function auditKernelAndServices(text: string): KernelAuditReport {
  if (!text.trim()) {
    return { hardeningScore: 100, insecureDaemons: [], kernelFlags: [], findings: [], recommendations: [] };
  }

  const findings: KernelFinding[] = [];
  for (const rule of KERNEL_CHECKS) {
    const m = rule.re.exec(text);
    if (m) {
      findings.push({
        id: rule.id,
        severity: rule.severity,
        surface: rule.surface,
        title: rule.title,
        evidence: m[0].slice(0, 80),
        remediation: rule.remediation,
      });
    }
  }

  const lower = text.toLowerCase();
  const insecureDaemons = DAEMON_SIGNATURES.filter((d) => lower.includes(d));
  const kernelFlags = [...new Set((text.match(/\bCONFIG_[A-Z0-9_]+\b/g) ?? []).slice(0, 16))];

  const penalty = findings.reduce((acc, f) => acc + (f.severity === 'critical' ? 28 : f.severity === 'high' ? 18 : 10), 0);
  const hardeningScore = Math.max(0, 100 - penalty);

  return {
    hardeningScore,
    insecureDaemons: [...insecureDaemons],
    kernelFlags,
    findings,
    recommendations: findings.map((f) => `${f.id}: ${f.remediation}`),
  };
}
