// Shapes returned by the ConfigGuard language server. None of them contain secret values.

export interface Span {
  file: string;
  byte_range: { start: number; end: number };
  line: number;
  column: number;
  end_line: number;
  end_column: number;
}

export interface Evidence {
  description: string;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  message: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: string;
  span: Span;
  subject: string;
  evidence: Evidence[];
  affected_services: string[];
  remediation: "auto_fix" | "assisted" | "manual_review" | "not_applicable";
  recommendation: string;
}

export interface FolderFindings {
  folder: string;
  findings: Finding[];
}

export interface PreviewResult {
  planId: string;
  summary: string[];
  manualSteps: string[];
  diff: string;
}

export interface Claim {
  predicate: string;
  variable?: string;
  holds: boolean;
  status: string;
}

export interface Contract {
  subject: { reference: string; digest?: string };
  credentials: { id: string; role: string }[];
  claims: Claim[];
  evidence_levels: string[];
}

export interface FolderContracts {
  folder: string;
  contracts: { service: string; project: string; source: string; contract: Contract }[];
}

export const SEVERITY_ORDER: Finding["severity"][] = ["critical", "high", "medium", "low", "info"];
