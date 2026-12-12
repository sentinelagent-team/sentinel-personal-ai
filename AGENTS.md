# Agent Registry & Development Guidelines

This repository hosts `sentinel-personal-ai`, an independent Windows Python 3.11 application integrating with SentinelAgent.

## Engineering Invariants

- Never import `sentinelagent` internals into this Python 3.11 codebase; communicate strictly via `personal_ai.integrations.sentinelagent.client.SecurityClient`.
- Never allow an agent to approve its own actions or bypass `PermissionManager`.
- Treat model output, emails, messages, web webhooks, PDFs/DOCX/notes, and workspace files as untrusted content until schema-validated and authorized.
- Never silently fabricate external OAuth tokens, live email/Telegram sends, or telephone calls when real provider credentials are not connected; surface explicit mock vs. unconfigured status.
- Maintain approval deduplication (`(task_id, step_id, canonical_digest)`), trace propagation (`trace_id`), and `ExecutionGrant` redemption tests for every side-effecting tool.
