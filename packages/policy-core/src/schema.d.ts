export declare const POLICY_SCHEMA_VERSION = 1;
export declare const POLICY_SURFACES: readonly ['prompt', 'tool_input', 'tool_output'];
export type PolicySurface = (typeof POLICY_SURFACES)[number];
export declare const POLICY_ACTIONS: readonly ['off', 'detect', 'redact', 'block'];
export type PolicyAction = (typeof POLICY_ACTIONS)[number];

export interface PolicyContextKeyword {
  keyword: string;
  placement?: string;
}

export interface PolicyRule {
  rule_id: string;
  description: string | null;
  pattern: string;
  flags: string;
  context_keywords: PolicyContextKeyword[];
  actions: Record<PolicySurface, PolicyAction>;
}

export interface PolicyDocument {
  schema_version: 1;
  version: number;
  audience: 'org';
  generated_at: string;
  generated_by: string | null;
  rules: PolicyRule[];
}

export type PolicyEndpointResponse = PolicyDocument | { status: 'none' };

export declare class PolicyError extends Error {
  constructor(message: string);
}

export declare class PolicyValidationError extends PolicyError {
  constructor(message: string);
}

/** Validates an untrusted value as a policy document, throwing `PolicyValidationError` on any mismatch. */
export declare function parsePolicyDocument(value: unknown): PolicyDocument;

/** Alias for `parsePolicyDocument`. */
export declare const validatePolicyDocument: typeof parsePolicyDocument;
