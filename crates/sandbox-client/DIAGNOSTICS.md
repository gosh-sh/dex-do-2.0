# Sandbox client diagnostics

Report the operation (for example, deploy order or connect), SDK revision,
approximate time, and `Error::diagnostic_code()` to support. The code is safe to
copy on its own; it does not include the underlying error context. Do not copy
raw debug output, signed payloads, access tokens, private URLs, or key material
into public reports. Keep any identifiers needed for private reconciliation in
the original client or share them only via an authorized private support channel.

| Code | What to check next |
| --- | --- |
| `invalid` | Check the inputs and requirements for that operation. |
| `submission_unresolved` | Keep the original order and submission reference. Reconcile against authenticated evidence before deciding anything about the original operation. Do not resubmit, replace, or add funds because of this code alone. |
| `submission_refused` | Review the network-reported refusal or non-consumption for this specific submission. This does not establish the outcome of another attempt or operation. |
| `recipient_failed` | Review the proven recipient status and the operation that produced it. |
| `invalid_state` | Check the applicable order lifecycle or login/subscription state for the requested operation. |
| `unverified` | Stop; validate the configuration and evidence through the normal verification path. Do not bypass verification. |
| `http_status` | Investigate the supervisor response through the verified connection. An HTTP response is not proof of on-chain execution or non-execution. |
| `transport` | Check local connectivity and configuration. Lack of a response is not proof that a remote operation did not happen. |

A code is a classification of an observation, not a transaction receipt or
a retry decision. This reporting API does not perform reconciliation or change
what the client does.

Process operations can also return `Ok(envd::Outcome::Unknown { .. })` when the
client cannot confirm how a process ended. This is separate from an `Error`:
report an unknown process outcome and do not infer success, failure, or that it
is safe to run the command again. Do not copy process output or the process ID
into a public report.

## Example report

Build the report by selecting safe fields, not by formatting `Error` and then
trying to remove sensitive values. Use an operation label fixed by the
application rather than a user-supplied path, command, or URL. For example, an
allowlisted log record for a deploy attempt might be:

```text
operation=deploy_order diagnostic=submission_unresolved
```

Keep the original context private for reconciliation. Do not send an entire
error or its source chain to the same public logger. For metrics, count by
operation and diagnostic category; do not use request IDs as labels.
