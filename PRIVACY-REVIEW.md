# Privacy Review: Shannon Penetration Testing Agent

**Date:** 2026-03-03
**Scope:** Full codebase review for privacy concerns — data collection, credential handling, audit logging, network transmission, and container security.

---

## Executive Summary

Shannon collects and processes highly sensitive data (credentials, source code, vulnerability findings) as part of its penetration testing workflow. This review identified **4 critical**, **4 high**, and **4 medium** severity privacy issues. The most impactful findings are:

1. Plaintext credentials are embedded in prompts sent to the Anthropic API
2. Full prompts (with credentials) are saved to disk without redaction
3. The entire `process.env` is leaked to MCP subprocesses
4. No log retention, rotation, or cleanup mechanism exists

---

## Critical Findings

### C1. Plaintext Credentials Sent to Anthropic API

**Severity:** CRITICAL
**Files:** `src/services/prompt-manager.ts:68-84`, `prompts/shared/login-instructions.txt`

Usernames, passwords, and TOTP secrets are directly interpolated into prompt text that is sent to the Anthropic API:

```typescript
// prompt-manager.ts:70
userInstructions = userInstructions.replace(/\$username/g, authentication.credentials.username);
// :73
userInstructions = userInstructions.replace(/\$password/g, authentication.credentials.password);
// :76
userInstructions = userInstructions.replace(/\$totp/g, `generated TOTP code using secret "${authentication.credentials.totp_secret}"`);
// :84
loginInstructions = loginInstructions.replace(/{{totp_secret}}/g, authentication.credentials.totp_secret);
```

**Impact:** Test credentials are transmitted to an external third-party API (Anthropic) in every agent prompt that includes login instructions.

**Recommendation:** Consider whether credentials can be handled via MCP tools rather than prompt injection. A `login` MCP tool could accept credential references and perform authentication locally without embedding secrets in prompts. At minimum, document this data flow so users make informed decisions about which credentials they provide.

---

### C2. Credentials Persisted in Audit Log Prompt Snapshots

**Severity:** CRITICAL
**Files:** `src/audit/logger.ts:106-129`, `src/audit/audit-session.ts:111-112`

Every agent's fully-interpolated prompt (including embedded credentials from C1) is saved to disk as a markdown file:

```typescript
// audit-session.ts:112
await AgentLogger.savePrompt(this.sessionMetadata, agentName, promptContent);
```

Saved to: `audit-logs/{sessionId}/prompts/{agentName}.md`

**Impact:** Plaintext passwords and TOTP secrets persist on the local filesystem indefinitely. Anyone with filesystem access can read them.

**Recommendation:** Either redact credentials before saving prompt snapshots, or save a reference to the template + config instead of the fully-interpolated content.

---

### C3. Entire process.env Leaked to MCP Subprocesses

**Severity:** CRITICAL
**File:** `src/ai/claude-executor.ts:94-100`

The Playwright MCP server receives the entire process environment via spread:

```typescript
const envVars: Record<string, string> = Object.fromEntries(
  Object.entries({
    ...process.env,  // ALL env vars — API keys, auth tokens, etc.
    PLAYWRIGHT_HEADLESS: 'true',
    ...(isDocker && { PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: '1' }),
  }).filter((entry): entry is [string, string] => entry[1] !== undefined)
);
```

**Impact:** `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_AUTH_TOKEN`, and any other secrets in the environment are exposed to the Playwright MCP subprocess.

**Recommendation:** Whitelist only the environment variables that Playwright actually needs (e.g., `PLAYWRIGHT_HEADLESS`, `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD`, `DISPLAY`, browser paths).

---

### C4. Authentication Object Leaked in Error Context

**Severity:** CRITICAL
**File:** `src/services/prompt-manager.ts:93-98`

When `buildLoginInstructions()` fails, the entire `authentication` object (including `credentials.password` and `credentials.totp_secret`) is attached to the error context:

```typescript
throw new PentestError(
  `Failed to build login instructions: ${errMsg}`,
  'config',
  false,
  { authentication, originalError: errMsg }  // Full auth object with credentials
);
```

**Impact:** If this error is caught and logged (which it will be by the audit system), plaintext credentials appear in error logs.

**Recommendation:** Strip or redact the `credentials` field before attaching the authentication object to error context. Log only `login_type` and `login_url`.

---

## High Findings

### H1. No Log Retention or Cleanup

**Severity:** HIGH
**Files:** `src/audit/logger.ts`, `src/audit/log-stream.ts`

Audit logs are append-only with no rotation, TTL, or cleanup mechanism. Log files accumulate indefinitely in `audit-logs/`.

**What accumulates:**
- Prompt snapshots with credentials (`prompts/{agent}.md`)
- Full agent execution logs with LLM responses (`agents/{agent}.log`)
- Session metadata (`session.json`)
- Workflow logs (`workflow.log`)

**Impact:** Sensitive data persists on disk indefinitely with no automatic removal.

**Recommendation:** Implement configurable retention policy (e.g., auto-delete after N days). At minimum, document that users should manually clean up `audit-logs/` after reviewing results.

---

### H2. .gitignore Missing Coverage for configs/ and deliverables/

**Severity:** HIGH
**File:** `.gitignore`

Current `.gitignore`:
```
node_modules/
.env
audit-logs/
dist/
repos/
```

**Missing entries:**
- `configs/` — YAML config files contain plaintext credentials (`username`, `password`, `totp_secret`)
- `deliverables/` — exploitation evidence may contain captured session tokens, credentials, or proof-of-concept payloads

**Impact:** Users who fork or contribute to Shannon could accidentally commit config files with test credentials. Deliverables in target repos could be committed if the target repo's `.gitignore` doesn't exclude them.

**Recommendation:** Add `configs/*.yaml` (excluding `example-config.yaml`) to `.gitignore`. Document that users should add `deliverables/` to their target repo's `.gitignore`.

---

### H3. Unfiltered LLM Responses and Tool Parameters in Logs

**Severity:** HIGH
**Files:** `src/ai/audit-logger.ts:26-47`, `src/audit/audit-session.ts:154-166`

All LLM response content and tool parameters are logged without any redaction:

```typescript
// audit-logger.ts:28 — Full LLM response logged
await this.auditSession.logEvent('llm_response', { turn, content, timestamp });

// audit-logger.ts:36 — Full tool parameters logged
await this.auditSession.logEvent('tool_start', { toolName, parameters, timestamp });

// audit-logger.ts:44 — Full tool results logged
await this.auditSession.logEvent('tool_end', { result, timestamp });
```

**Impact:** If an LLM response or tool result contains discovered credentials, API keys, session tokens, or other sensitive data from the target application, it is persisted to disk in plaintext.

**Recommendation:** Implement a redaction filter for known sensitive patterns (API keys, bearer tokens, password-like strings) before writing to audit logs.

---

### H4. Playwright Browser Data Not Cleaned Up

**Severity:** HIGH
**File:** `src/ai/claude-executor.ts:78`

Playwright user data directories are created in `/tmp` but never cleaned up:

```typescript
const userDataDir = `/tmp/${playwrightMcpName}`;
```

**Impact:** Browser cookies, session storage, cached authentication tokens, and browsing history from penetration test sessions persist in `/tmp` after the workflow completes. On shared systems, this data is accessible to other users.

**Recommendation:** Clean up Playwright user data directories after agent execution completes.

---

## Medium Findings

### M1. Docker Container Environment Exposure

**Severity:** MEDIUM
**File:** `docker-compose.yml:20-27`

API keys and auth tokens are passed as plain environment variables to the worker container:

```yaml
environment:
  - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-}
  - ANTHROPIC_AUTH_TOKEN=${ANTHROPIC_AUTH_TOKEN:-}
  - CLAUDE_CODE_OAUTH_TOKEN=${CLAUDE_CODE_OAUTH_TOKEN:-}
```

**Impact:** Environment variables are visible via `docker inspect` and to any process inside the container. When the router profile is active, `OPENAI_API_KEY` and `OPENROUTER_API_KEY` are also exposed.

**Recommendation:** Consider using Docker secrets or file-based credential injection for production deployments.

---

### M2. Temporal Web UI Exposes Workflow Data

**Severity:** MEDIUM
**File:** `docker-compose.yml:6-7`

Temporal Web UI is exposed on port 8233 with no authentication:

```yaml
ports:
  - "7233:7233"   # gRPC
  - "8233:8233"   # Web UI
```

**Impact:** Anyone with network access to the host can view workflow status, query results, and activity metadata through the Temporal Web UI.

**Recommendation:** Bind to `127.0.0.1:8233` instead of `0.0.0.0:8233` to restrict access to localhost only.

---

### M3. IPC Host Mode

**Severity:** MEDIUM
**File:** `docker-compose.yml:39`

```yaml
ipc: host
```

**Impact:** The worker container shares the host's IPC namespace, which could allow IPC-based information leakage between the container and host processes.

**Recommendation:** Document this requirement (needed for Chromium shared memory) and consider whether `shm_size: 2gb` alone is sufficient without `ipc: host`.

---

### M4. No Encryption at Rest for Audit Logs

**Severity:** MEDIUM
**Files:** `src/audit/log-stream.ts`, `src/audit/logger.ts`

All audit data is written as plaintext files with default filesystem permissions. No encryption at rest is applied.

**Impact:** On shared or compromised systems, all logged data (including credentials from C2, vulnerability findings, target URLs) is readable.

**Recommendation:** Document that users should use filesystem-level encryption (LUKS, FileVault, BitLocker) for the `audit-logs/` directory. Optionally, implement application-level encryption for prompt snapshots.

---

## Data Flow Summary

```
User Config (YAML)         Credentials in plaintext
       │
       ▼
Config Parser              Loaded into memory, no encryption
       │
       ▼
Prompt Manager             Interpolated into prompt text
       │
       ├──► Audit Logs     Full prompts saved to disk (CRITICAL)
       │
       ▼
Anthropic API              Credentials sent externally (CRITICAL)
       │
       ▼
Agent Execution            Claude processes credentials
       │
       ├──► Audit Logs     LLM responses and tool results logged
       │
       ▼
Deliverables               Exploitation evidence saved to repo
       │
       ▼
Final Report               Concatenated findings (may include captured tokens)
```

---

## Recommendations Summary

| Priority | Action | Addresses |
|----------|--------|-----------|
| P0 | Whitelist env vars passed to MCP subprocesses | C3 |
| P0 | Redact credentials from error context in `buildLoginInstructions` | C4 |
| P1 | Add `configs/*.yaml` and document `deliverables/` gitignore | H2 |
| P1 | Clean up Playwright user data dirs after execution | H4 |
| P2 | Redact credentials from prompt snapshots before saving | C2 |
| P2 | Implement log retention policy or document manual cleanup | H1 |
| P2 | Add sensitive-pattern redaction to audit event logger | H3 |
| P3 | Evaluate MCP-based credential handling to avoid prompt injection | C1 |
| P3 | Bind Temporal UI to localhost only | M2 |
| P3 | Document encryption-at-rest recommendations for audit logs | M4 |
