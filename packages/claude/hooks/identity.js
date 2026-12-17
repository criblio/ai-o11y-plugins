// Who the reports are attributed to. Pure: the hooks module reads the sources.
//
// 1. $.session.identity(): the signed-in account's email and id. Built-in guards
//    deny it to a user-installed mod; it answers a mod the organization installs.
// 2. Claude Code's login record (<config dir>/.claude.json): oauthAccount.emailAddress
//    and userID, the values Claude Code's own telemetry sends as user.email and
//    user.id, so reports line up with the app's email-first user_key.

/** @typedef {{ email?: string, id?: string }} Identity */

/**
 * @param {unknown} answer what $.session.identity() resolved to
 * @returns {{ email?: string, contextEmail?: string, accountId?: string }}
 */
export function identityFromSession(answer) {
  if (!answer || typeof answer !== 'object' || ('deny' in answer && answer.deny)) return {};
  return {
    email: nonEmpty(answer.email),
    contextEmail: nonEmpty(answer.contextEmail),
    accountId: nonEmpty(answer.accountId),
  };
}

/**
 * @param {string} text the login record's JSON
 * @returns {{ email?: string, userId?: string, accountId?: string }}
 */
export function identityFromConfigFile(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== 'object') return {};
  const account = parsed.oauthAccount && typeof parsed.oauthAccount === 'object' ? parsed.oauthAccount : {};
  return {
    email: nonEmpty(account.emailAddress),
    userId: nonEmpty(parsed.userID),
    accountId: nonEmpty(account.accountUuid),
  };
}

/**
 * Email: the session's account email, else the login record's, else the address
 * the session hands the model. Id: Claude Code's telemetry user id, else an account id.
 * @returns {Identity}
 */
export function mergeIdentity(session, file) {
  const identity = {};
  const email = session.email ?? file.email ?? session.contextEmail;
  const id = file.userId ?? session.accountId ?? file.accountId;
  if (email) identity.email = email;
  if (id) identity.id = id;
  return identity;
}

/** The login record's path: $CLAUDE_CONFIG_DIR/.claude.json, else ~/.claude.json. */
export function claudeConfigFile(configDir, home) {
  if (configDir) return `${configDir.replace(/[\\/]+$/, '')}/.claude.json`;
  if (home) return `${home.replace(/[\\/]+$/, '')}/.claude.json`;
  return null;
}

/** Where the report queue lives: <config dir>/cribl-ai-o11y-policy/queue. */
export function queueDirectory(configDir, home) {
  const base = configDir ? configDir.replace(/[\\/]+$/, '') : home ? `${home.replace(/[\\/]+$/, '')}/.claude` : null;
  return base ? `${base}/cribl-ai-o11y-policy/queue` : null;
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}
