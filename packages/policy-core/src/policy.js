// Client-neutral, local regex-only policy compilation, evaluation, and redaction engine.

import {
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_SURFACES,
  PolicyError,
  PolicyValidationError,
  parsePolicyDocument,
  validatePolicyDocument,
} from './schema.js';

export {
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_SURFACES,
  PolicyError,
  PolicyValidationError,
  parsePolicyDocument,
  validatePolicyDocument,
};

export const SURFACES = POLICY_SURFACES;
export const ACTIONS = POLICY_ACTIONS;

const STRENGTH = { off: 0, detect: 1, redact: 2, block: 3 };

export const MAX_SCAN_DEPTH = 64;
export const MAX_SCAN_STRINGS = 50000;
/** Total characters scanned in one piece of content, object keys included. */
export const MAX_SCAN_CHARS = 2_000_000;

export class ScanLimitError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScanLimitError';
  }
}

/** Two object keys would become the same key once redacted, so the object can't be rewritten safely. */
export class RedactionConflict extends Error {
  constructor(message) {
    super(message);
    this.name = 'RedactionConflict';
  }
}

/** The text that replaces every match of a redacted rule. */
export function redactionToken(ruleId) {
  return `[redacted:${ruleId}]`;
}

/**
 * Reads what the endpoint or the policy file served.
 * @param {unknown} value parsed JSON
 * @returns {{ kind: 'none' } | { kind: 'document', document: import('./schema.js').PolicyDocument }}
 */
export function parsePolicyResponse(value) {
  if (isObject(value) && value.status === 'none' && !('rules' in value)) return { kind: 'none' };
  return { kind: 'document', document: parsePolicyDocument(value) };
}

/**
 * Compiles every rule with new RegExp(pattern, flags). One rule that doesn't
 * compile rejects the whole document. Context keywords are carried, not used.
 * @param {import('./schema.js').PolicyDocument} document
 */
export function compilePolicy(document) {
  const rules = document.rules.map((rule) => {
    const base = [...new Set(rule.flags)].filter((flag) => flag !== 'g' && flag !== 'y').join('');
    let test;
    let replace;
    try {
      test = new RegExp(rule.pattern, base);
      replace = new RegExp(rule.pattern, `${base}g`);
    } catch (error) {
      throw new PolicyError(
        `rule ${rule.rule_id} does not compile: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    return { rule_id: rule.rule_id, description: rule.description, actions: { ...rule.actions }, test, replace };
  });
  return { version: document.version, rules };
}

/**
 * Every string inside a value, depth first: object keys as well as values, since
 * a key is read by whatever receives the value. Throws ScanLimitError past the
 * depth, count, or size limit, so content too large to scan blocks instead of
 * passing. `structural` leaves the top-level object's own keys out, for a wrapper
 * whose keys only label its parts.
 * @param {unknown} value
 * @param {{ structural?: boolean }} [options]
 * @returns {string[]}
 */
export function collectStrings(value, options = {}) {
  const out = [];
  let chars = 0;
  walk(value, 0, options.structural === true);
  return out;

  function add(text) {
    if (out.length >= MAX_SCAN_STRINGS) throw new ScanLimitError('too many strings to scan');
    chars += text.length;
    if (chars > MAX_SCAN_CHARS) throw new ScanLimitError('content is too large to scan');
    out.push(text);
  }

  function walk(node, depth, skipKeys) {
    if (typeof node === 'string') {
      add(node);
      return;
    }
    if (node === null || typeof node !== 'object') return;
    if (depth >= MAX_SCAN_DEPTH) throw new ScanLimitError('content is nested too deeply to scan');
    if (Array.isArray(node)) {
      for (const child of node) walk(child, depth + 1, false);
      return;
    }
    for (const [key, child] of Object.entries(node)) {
      if (!skipKeys) add(key);
      walk(child, depth + 1, false);
    }
  }
}

/**
 * Replaces every match of each rule in every string and object key of a value,
 * keeping its shape. Throws RedactionConflict when two keys would collapse into one.
 * @param {unknown} value
 * @param {Array<{ rule_id: string, replace: RegExp }>} rules
 * @param {{ structural?: boolean }} [options]
 * @returns {unknown}
 */
export function redactValue(value, rules, options = {}) {
  return redactNode(value, rules, options.structural === true);
}

function redactNode(value, rules, skipKeys) {
  if (typeof value === 'string') return redactText(value, rules);
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactNode(item, rules, false));
  const names = new Set();
  const entries = Object.entries(value).map(([key, item]) => {
    const name = skipKeys ? key : redactText(key, rules);
    if (names.has(name)) throw new RedactionConflict('two keys would be redacted to the same key');
    names.add(name);
    return [name, redactNode(item, rules, false)];
  });
  return Object.fromEntries(entries);
}

/**
 * Finds every rule's matches in the original text, merges the ones that overlap,
 * and replaces each merged span once, so rules that overlap leave no partial match.
 * A merged span takes the token of the rule that starts it (policy order on a tie).
 * @param {string} text
 * @param {Array<{ rule_id: string, replace: RegExp }>} rules
 */
export function redactText(text, rules) {
  const spans = [];
  rules.forEach((rule, order) => {
    rule.replace.lastIndex = 0;
    for (const match of text.matchAll(rule.replace)) {
      if (match[0].length > 0) spans.push({ start: match.index, end: match.index + match[0].length, order, rule });
    }
  });
  if (!spans.length) return text;
  spans.sort((a, b) => a.start - b.start || a.order - b.order);
  let out = '';
  let cursor = 0;
  let i = 0;
  while (i < spans.length) {
    const first = spans[i];
    let end = first.end;
    let j = i + 1;
    while (j < spans.length && spans[j].start < end) {
      end = Math.max(end, spans[j].end);
      j += 1;
    }
    out += text.slice(cursor, first.start) + redactionToken(first.rule.rule_id);
    cursor = end;
    i = j;
  }
  return out + text.slice(cursor);
}

/** The distinct substrings the rules match in the strings. */
function matchedSubstrings(rules, strings) {
  const found = new Set();
  for (const rule of rules) {
    for (const text of strings) {
      rule.replace.lastIndex = 0;
      for (const match of text.matchAll(rule.replace)) if (match[0]) found.add(match[0]);
    }
  }
  return found;
}

/**
 * The rules on this surface that match any of the strings, in policy order.
 */
export function matchRules(policy, surface, strings, include = (action) => action !== 'off') {
  return policy.rules.filter((rule) => include(rule.actions[surface]) && strings.some((text) => rule.test.test(text)));
}

/**
 * Applies the policy to one surface's content. The strongest matched action
 * wins (block > redact > detect); every matched rule yields its own violation
 * carrying its own action on the surface.
 */
export function evaluate(policy, surface, content, options = {}) {
  const canRewrite = options.canRewrite !== false;
  const label = options.label ?? surfaceLabel(surface);
  const scan = { structural: options.structural === true };
  const matched = matchRules(policy, surface, collectStrings(content, scan));
  if (!matched.length) return { outcome: 'pass', violations: [] };

  const strongest = matched.reduce((best, rule) => Math.max(best, STRENGTH[rule.actions[surface]]), 0);
  const own = (rule) => ({ rule_id: rule.rule_id, action: rule.actions[surface] });

  if (strongest === STRENGTH.block) {
    const blockers = matched.filter((rule) => rule.actions[surface] === 'block');
    return {
      outcome: 'block',
      reason: blockReason(policy.version, label, blockers),
      violations: matched.map(own),
    };
  }

  if (strongest === STRENGTH.redact) {
    const redactors = matched.filter((rule) => rule.actions[surface] === 'redact');
    const target = 'redactTarget' in options ? options.redactTarget : content;
    let redacted;
    let failed = !canRewrite;
    if (!failed) {
      try {
        redacted = redactValue(target, redactors, scan);
        const strong = (action) => action === 'redact' || action === 'block';
        failed = matchRules(policy, surface, collectStrings(redacted, scan), strong).length > 0;
        if (!failed && options.derived) {
          const known = matchedSubstrings(redactors, collectStrings(target, scan));
          const seen = matchedSubstrings(
            redactors,
            options.derived.filter((text) => typeof text === 'string'),
          );
          failed = [...seen].some((text) => !known.has(text));
        }
        if (!failed && options.fixed !== undefined) {
          failed = matchedSubstrings(redactors, collectStrings(options.fixed)).size > 0;
        }
      } catch (error) {
        if (!(error instanceof RedactionConflict)) throw error;
        failed = true;
      }
    }
    if (failed) {
      return {
        outcome: 'block',
        reason: redactionFailedReason(policy.version, label, redactors),
        violations: matched.map((rule) =>
          rule.actions[surface] === 'redact' ? { rule_id: rule.rule_id, action: 'redaction_failed' } : own(rule),
        ),
      };
    }
    return { outcome: 'rewrite', content: redacted, violations: matched.map(own) };
  }

  return { outcome: 'pass', violations: matched.map(own) };
}

/**
 * Applies the policy to a tool's result: `text` (rendered representation), `result`, and `context`.
 * Only `result` can be rewritten. A redact match in `text` alone or in `context` fails closed.
 * An error result is never rewritten.
 */
export function evaluateToolOutput(policy, toolResult) {
  const { text, result, context } = toolResult;
  return evaluate(
    policy,
    'tool_output',
    { text, result, context },
    {
      canRewrite: !toolResult.isError,
      structural: true,
      redactTarget: { result },
      derived: [text],
      fixed: context,
    },
  );
}

function surfaceLabel(surface) {
  if (surface === 'prompt') return 'this prompt';
  if (surface === 'tool_input') return 'this tool call';
  return 'this tool result';
}

function ruleList(rules) {
  return rules.map((rule) => (rule.description ? `${rule.rule_id} (${rule.description})` : rule.rule_id)).join(', ');
}

function blockReason(version, label, rules) {
  return `Cribl policy version ${version} blocked ${label}: it matched ${ruleList(rules)}.`;
}

function redactionFailedReason(version, label, rules) {
  return `Cribl policy version ${version} blocked ${label}: it matched ${ruleList(rules)} and the match could not be redacted.`;
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
