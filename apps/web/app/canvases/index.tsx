'use client';
import PageCanvas from './PageCanvas';

export function LoginCanvas() {
  return <PageCanvas theme="login-vault" opacity={0.62} />;
}

export function SignupCanvas() {
  return <PageCanvas theme="signup-genesis" opacity={0.62} />;
}

export function DashboardCanvas() {
  return <PageCanvas theme="dashboard-telemetry" opacity={0.55} />;
}

export function DevicesCanvas() {
  return <PageCanvas theme="devices-usb" opacity={0.55} />;
}

export function RadarCanvas() {
  return <PageCanvas theme="radar-sweep" opacity={0.55} />;
}

export function ReportsCanvas() {
  // Reports is a dense export workspace: paint the ledger backdrop once and keep
  // the main thread + GPU fully available for tables, filters, and print preview.
  return <PageCanvas theme="reports-ledger" opacity={0.42} mode="static" />;
}

export function AttacksCanvas() {
  return <PageCanvas theme="attacks-matrix" opacity={0.58} />;
}

export function AccountCanvas() {
  return <PageCanvas theme="account-shield" opacity={0.56} />;
}

export function CopilotCanvas() {
  return <PageCanvas theme="copilot-neural" opacity={0.58} />;
}

export function EmulatorCanvas() {
  return <PageCanvas theme="emulator-twin" opacity={0.56} />;
}

export function LabCanvas() {
  return <PageCanvas theme="lab-bench" opacity={0.56} />;
}

export function FindingCanvas() {
  return <PageCanvas theme="finding-evidence" opacity={0.56} />;
}

export function AuditCanvas() {
  return <PageCanvas theme="audit-network" opacity={0.56} />;
}

export function IntakeCanvas() {
  return <PageCanvas theme="intake-binary" opacity={0.56} />;
}

export function TelemetryCanvas() {
  return <PageCanvas theme="telemetry-siem" opacity={0.56} />;
}
