import type { PolicyAction, PolicyDocument, PolicySurface } from './schema.js';

export {
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_SURFACES,
  PolicyError,
  PolicyValidationError,
  parsePolicyDocument,
  validatePolicyDocument,
  type PolicyAction,
  type PolicyContextKeyword,
  type PolicyDocument,
  type PolicyEndpointResponse,
  type PolicyRule,
  type PolicySurface,
} from './schema.js';

export declare const SURFACES: readonly ['prompt', 'tool_input', 'tool_output'];
export declare const ACTIONS: readonly ['off', 'detect', 'redact', 'block'];

export declare const MAX_SCAN_DEPTH: number;
export declare const MAX_SCAN_STRINGS: number;
export declare const MAX_SCAN_CHARS: number;

export type ViolationAction = 'detect' | 'redact' | 'block' | 'redaction_failed';

export interface CompiledRule {
  rule_id: string;
  description: string | null;
  actions: Record<PolicySurface, PolicyAction>;
  test: RegExp;
  replace: RegExp;
}

export interface CompiledPolicy {
  version: number;
  rules: CompiledRule[];
}

export interface PolicyViolation {
  rule_id: string;
  action: ViolationAction;
}

export interface Evaluation {
  outcome: 'pass' | 'rewrite' | 'block';
  content?: unknown;
  reason?: string;
  violations: PolicyViolation[];
}

export interface EvaluateOptions {
  canRewrite?: boolean;
  redactTarget?: unknown;
  derived?: Array<string | undefined>;
  fixed?: unknown;
  structural?: boolean;
  label?: string;
}

export interface ToolOutputInput {
  text?: string;
  result?: unknown;
  context?: readonly string[];
  isError?: boolean;
}

export type ParsedPolicyResponse = { kind: 'none' } | { kind: 'document'; document: PolicyDocument };

export declare class ScanLimitError extends Error {
  constructor(message: string);
}

export declare class RedactionConflict extends Error {
  constructor(message: string);
}

export declare function redactionToken(ruleId: string): string;
export declare function parsePolicyResponse(value: unknown): ParsedPolicyResponse;
export declare function compilePolicy(document: PolicyDocument): CompiledPolicy;
export declare function collectStrings(value: unknown, options?: { structural?: boolean }): string[];
export declare function redactValue(value: unknown, rules: CompiledRule[], options?: { structural?: boolean }): unknown;
export declare function redactText(text: string, rules: CompiledRule[]): string;
export declare function matchRules(
  policy: CompiledPolicy,
  surface: PolicySurface,
  strings: string[],
  include?: (action: PolicyAction) => boolean,
): CompiledRule[];
export declare function evaluate(
  policy: CompiledPolicy,
  surface: PolicySurface,
  content: unknown,
  options?: EvaluateOptions,
): Evaluation;
export declare function evaluateToolOutput(policy: CompiledPolicy, toolResult: ToolOutputInput): Evaluation;
