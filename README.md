# temporal-untrusted-workers

A gRPC proxy that lets **untrusted workers** connect to a Temporal server safely.

A normal Temporal client can call the entire WorkflowService API — start and terminate workflows,
send signals, read history across a namespace, and so on. That is far too much authority to hand to
a worker fleet you do not fully trust (a customer's workers, workers in a less-trusted network, a
multi-tenant pool). This proxy sits between such workers and the real Temporal server and forwards
**only** the RPCs a worker needs to process tasks, pinning each authenticated worker identity to a
single `namespace` and one or more `task queues`.

```
untrusted workers ──gRPC──▶  temporal-proxy  ──gRPC──▶  Temporal server / Temporal Cloud
     (API key or JWT)        (allowlist + auth +          (real credentials held only
                              scoping + token cache)        by the proxy)
```

The proxy holds the real upstream credentials; workers never see them. Workers authenticate to the
proxy with their own weaker credential (a static API key, or a Google-signed JWT such as a Cloud Run
identity token).

---

## How it works

Everything is enforced by a single gRPC unary interceptor (`internal/proxy/interceptor.go`) that runs
before any request is forwarded. For each incoming call it:

1. **Allowlists the RPC.** Only the methods in `internal/rpcpolicy/allowlist.go` are permitted; every
   other RPC is rejected with `PermissionDenied` before a handler runs. The allowed set is the
   worker task-processing surface:
   - `PollWorkflowTaskQueue`, `PollActivityTaskQueue`, `PollNexusTaskQueue`
   - `RespondWorkflowTaskCompleted`, `RespondWorkflowTaskFailed`
   - `RespondActivityTaskCompleted`, `RespondActivityTaskFailed`, `RespondActivityTaskCanceled`
   - `RespondNexusTaskCompleted`, `RespondNexusTaskFailed`
   - `RecordActivityTaskHeartbeat`, `RespondQueryTaskCompleted`
   - `GetSystemInfo`, `DescribeNamespace` (needed by the SDK at worker startup)
   - `ShutdownWorker`, `RecordWorkerHeartbeat`

2. **Authenticates** the caller from the `authorization: Bearer <credential>` metadata (the same
   convention the Temporal SDK's API-key credential uses) and resolves it to an `Identity`
   (`namespace`, `task_queues`, `subject`). See [Authentication modes](#authentication-modes).

3. **Scopes** the request to that identity (`internal/scope`):
   - Poll RPCs must target the identity's namespace and one of its task queues (sticky queues are authorized by
     their self-declared normal-queue name).
   - Token RPCs (`Respond*`, `RecordActivityTaskHeartbeat`) must present a task token the proxy
     previously handed out for this namespace and an authorized task queue — tracked in an in-memory **token cache**
     (`internal/tokencache`).
   - `PollNexusTaskQueue` also validates embedded worker heartbeat entries against the identity's
     task queues before forwarding.
   - `DescribeNamespace` responses have the namespace `worker_commands` capability masked off before
     returning to the worker.
   - `RecordWorkerHeartbeat` must target the identity's namespace, and every reported heartbeat entry
     must target one of the identity's task queues.
   - `RespondWorkflowTaskCompleted` additionally has its emitted **commands** checked. Child
     workflows and continue-as-new must stay on the task queue that issued the workflow task token
     (and in the identity's namespace); activities on that queue are allowed. Work that leaves the
     queue (Nexus operations, and activities on other task queues) is translated into **tool calls**
     and judged by a tool verifier (`internal/toolpolicy`). By default, cross-queue activities are
     denied and Nexus operations are allowed; the decision can be delegated to your own Temporal Nexus
     service instead. See [Tool-call verification](#tool-call-verification).

4. **Logs billable actions.** On success, the proxy emits a `cloud action consumed` log line per
   billable [Temporal Cloud action](https://docs.temporal.io/cloud/actions) it can observe in worker
   traffic (commands in `RespondWorkflowTaskCompleted`, plus activity heartbeats), attributed to the
   identity. See `internal/actions`. This is a worker-attributable *lower bound* — client-initiated
   actions (workflow starts, signals, queries, schedules, resets) never traverse the proxy.

---

## Authentication

Workers authenticate to the proxy using one of two modes, selected at startup with
`TEMPORAL_PROXY_AUTH_MODE`. Both resolve a credential to the same identity table, loaded once at
startup from a single JSON **auth file**.

### The auth file

One file holds both credential tables; a deployment uses only the section that matches its auth mode.

```json
{
  "keys": {
    "wk_live_abc123...": { "namespace": "default", "task_queues": ["my-queue", "my-other-queue"], "subject": "fleet-a" }
  },
  "emails": {
    "worker@my-project.iam.gserviceaccount.com": { "namespace": "default", "task_queues": ["my-queue"], "subject": "fleet-a" }
  }
}
```

- `namespace` and `task_queues` are required per entry; `task_queues` must be a non-empty array of
  non-empty names. `subject` is an optional label used only in logs.
- Each identity is still limited to one namespace, even when it is authorized for multiple task queues.
- API keys are stored hashed (sha256) in memory; emails are stored as-is.
- A default file is baked into the proxy image at build time (`cmd/temporal-proxy/kodata/static-auth.json`,
  exposed at runtime via `KO_DATA_PATH`), so the container starts out of the box. Mount your own file
  over it, or point `TEMPORAL_PROXY_STATIC_AUTH_FILE` elsewhere, to authorize real workers.

### Modes

| Mode | `TEMPORAL_PROXY_AUTH_MODE` | Credential presented by the worker | Resolved via |
|------|---------------------------|------------------------------------|--------------|
| **static** (default) | `static` | A shared API key string | the `keys` table |
| **jwt** | `jwt` | A Google-signed ID token (e.g. a Cloud Run identity token) | the `email` claim → the `emails` table |

In `jwt` mode the proxy verifies the token's signature against Google's public certs, checks its
audience against `TEMPORAL_PROXY_JWT_AUDIENCE`, requires `email_verified`, and maps the `email` claim
to the `emails` table. `TEMPORAL_PROXY_JWT_AUDIENCE` is required in this mode.

---

## Configuration (proxy)

All configuration is via environment variables (`internal/config/config.go`).

### Worker-facing (downstream)

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_LISTEN_ADDR` | `127.0.0.1:7243` | Address the proxy listens on. Use `0.0.0.0:8080` on Cloud Run. |
| `TEMPORAL_PROXY_AUTH_MODE` | `static` | `static` or `jwt`. |
| `TEMPORAL_PROXY_STATIC_AUTH_FILE` | baked-in default | Path to the unified auth file. |
| `TEMPORAL_PROXY_JWT_AUDIENCE` | — | Required in `jwt` mode; expected `aud` of the worker's ID token. |
| `TEMPORAL_PROXY_DOWNSTREAM_TLS_MODE` | `plaintext` | `plaintext` or `tls`. Leave `plaintext` behind Cloud Run (which terminates TLS). |
| `TEMPORAL_PROXY_DOWNSTREAM_TLS_CERT_FILE` / `..._KEY_FILE` | — | Required when downstream TLS mode is `tls`. |

### Upstream (proxy → Temporal)

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_UPSTREAM_ADDR` | `127.0.0.1:7233` | The real Temporal frontend (e.g. `<ns>.<acct>.tmprl.cloud:7233`). |
| `TEMPORAL_PROXY_UPSTREAM_AUTH_MODE` | `none` | `none` or `api-key`. |
| `TEMPORAL_PROXY_UPSTREAM_API_KEY` | — | Required when upstream auth mode is `api-key`. Keep in a secret. |
| `TEMPORAL_PROXY_UPSTREAM_TLS_MODE` | `plaintext` | `plaintext` or `tls`. Use `tls` for Temporal Cloud. |
| `TEMPORAL_PROXY_UPSTREAM_TLS_CA_FILE` | system roots | Custom CA bundle. Empty = system roots (correct for Temporal Cloud). |
| `TEMPORAL_PROXY_UPSTREAM_TLS_SERVER_NAME` | — | Override SNI / cert hostname. |
| `TEMPORAL_PROXY_UPSTREAM_TLS_SKIP_VERIFY` | `false` | Dev only — disables cert verification. |

### Other

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_TOKEN_CACHE_BACKEND` | `local` | `local` or `valkey`. Use `valkey` for a shared cache across proxy instances. |
| `TEMPORAL_PROXY_TOKEN_CACHE_TTL` | `1h` | How long an issued task token stays valid in the cache. |
| `TEMPORAL_PROXY_TOKEN_CACHE_MAX_SIZE` | `100000` | Max task tokens cached by the local backend (per instance). |
| `TEMPORAL_PROXY_VALKEY_ADDRS` | — | Comma-separated Valkey/Memorystore addresses. Required when `TEMPORAL_PROXY_TOKEN_CACHE_BACKEND=valkey`. |
| `TEMPORAL_PROXY_VALKEY_PASSWORD` | — | Optional Valkey Basic AUTH password/token. |
| `TEMPORAL_PROXY_VALKEY_TLS_MODE` | `tls` | `plaintext` or `tls`. Defaults to TLS for GCP Memorystore deployments with in-transit encryption. |
| `TEMPORAL_PROXY_VALKEY_TLS_CA_FILE` | system roots | Optional CA bundle for Valkey TLS. Empty = system roots. |
| `TEMPORAL_PROXY_VALKEY_DIAL_TIMEOUT` | `5s` | Valkey connection timeout. |
| `TEMPORAL_PROXY_VALKEY_READ_TIMEOUT` | `2s` | Valkey read operation timeout. |
| `TEMPORAL_PROXY_VALKEY_WRITE_TIMEOUT` | `2s` | Valkey write operation timeout. |
| `TEMPORAL_PROXY_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error`. Action logs are at `info`. |

### Tool-call verification

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_TOOL_VERIFIER` | `none` | `none` or `nexus`. See [Tool-call verification](#tool-call-verification). |
| `TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_NAMESPACE` | — | Required in `nexus` mode. Caller namespace the verification operation runs in; the endpoint must allow it. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_ENDPOINT` | — | Required in `nexus` mode. Nexus endpoint name. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_SERVICE` | — | Required in `nexus` mode. Nexus service name. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_VERIFY_OPERATION` | `VerifyToolCalls` | Nexus operation that decides tool calls. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_TIMEOUT` | `5s` | Maximum time to wait for a verdict, or for an input-event recording. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_RECORD_OPERATION` | `RecordInputEvents` | Nexus operation that receives input events. See [Input events](#input-events). |
| `TEMPORAL_PROXY_TOOL_VERIFIER_INPUT_INCLUDE` | `*` | Comma-separated `<kind>:<glob>` patterns of input events to send. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_INPUT_EXCLUDE` | — | Comma-separated `<kind>:<glob>` patterns of input events to drop. |
| `TEMPORAL_PROXY_TOOL_VERIFIER_INPUT_MAX_RUNS` | `10000` | Runs whose recording progress the local backend remembers. |
| `TEMPORAL_PROXY_ESCALATION_ADDR` | — | Address (`host:port` or `unix:<path>`) of the unauthenticated control-plane API: the [audit log](#audit-log) and, in `nexus` mode, the decisions that hold escalated calls for a human. See [Escalation](#escalation). |
| `TEMPORAL_PROXY_DENIAL_TASK_QUEUE` | — | Task queue that only the proxy polls. Setting it makes a denied activity call fail in the workflow as `PolicyDenied` instead of rejecting the task. See [Denied calls](#denied-calls). |

---

## Tool-call verification

The proxy enforces the rules that keep a workflow on its own task queue itself:
- activities on the queue that issued the workflow task token are allowed;
- child workflows must run on that queue, in the identity's namespace;
- continue-as-new must stay on that queue.

Work that leaves the queue is where untrusted workflows reach trusted systems, so it becomes a
**tool call** that a tool verifier judges:

| Command | Tool name | Parameters |
|---------|-----------|------------|
| `ScheduleNexusOperation` | `<endpoint>/<service>/<operation>` | the operation input (zero or one) |
| `ScheduleActivityTask` on another task queue | `<taskQueue>/<activityType>` | one per input argument |

With `TEMPORAL_PROXY_TOOL_VERIFIER=none` (the default), cross-queue activities are denied and Nexus
operations are allowed. This is how the proxy behaved before tool calls existed.

With `TEMPORAL_PROXY_TOOL_VERIFIER=nexus`, the proxy asks a Temporal Nexus service you operate.
Each `RespondWorkflowTaskCompleted` that makes tool calls costs one verification round trip; calls
without tool calls skip it. The proxy invokes the operation as a **standalone Nexus operation**
(`StartNexusOperationExecution`, then `PollNexusOperationExecution` until it closes) over its upstream
connection, using the upstream credentials. The Temporal server must support standalone Nexus
operations and have them enabled. On a self-hosted server or the dev server, that's the
`nexusoperation.enableStandalone` dynamic config (for example
`temporal server start-dev --dynamic-config-value nexusoperation.enableStandalone=true`).

The contract is defined in
[`proto/toolpolicy/v1/toolpolicy.proto`](proto/toolpolicy/v1/toolpolicy.proto). Go code generated
from it lives in `gen/toolpolicy/v1`; run `make generate` after changing the proto.

**Input**: `VerifyToolCallsRequest`, sent as a `json/protobuf` payload:

```json
{
  "caller": {
    "namespace": "default",
    "subject": "fleet-a",
    "taskQueue": "my-queue",
    "workflowId": "order-1234"
  },
  "toolCalls": [
    {
      "name": "payments/billing/Charge",
      "parameters": [
        { "@type": "type.googleapis.com/google.protobuf.Value", "value": { "amount": 500, "currency": "USD" } }
      ]
    }
  ]
}
```

- `caller` identifies the workflow making the calls. `taskQueue` is the queue that issued its
  workflow task token. The proxy records the workflow ID when it hands that token out.
- Each parameter is a `google.protobuf.Any`, typed where possible:

| Input payload encoding | Parameter |
|------------------------|-----------|
| `json/protobuf` with `messageType` | an Any of that message type (its JSON fields under `"@type"`) |
| `binary/protobuf` of a Temporal API or well-known type | an Any of that type |
| `binary/protobuf` of any other type | **the workflow task is rejected**: the proxy can't render it for verification. Send such inputs as `json/protobuf`. |
| `json/plain` | `google.protobuf.Value` |
| `binary/plain` | `google.protobuf.BytesValue` |
| `binary/null` | a null `google.protobuf.Value` |
| anything else (for example encrypted payloads) | the packed `temporal.api.common.v1.Payload`, which is opaque but still lets policies decide by tool name |

  A verifier decoding the request with a protobuf JSON decoder must be able to resolve the
  parameter types it receives. Alternatively, it can treat parameters as plain JSON.

**Output**: `VerifyToolCallsResponse` (`decision`, `reason`), as a `json/protobuf` or
`binary/protobuf` payload. Plain JSON such as `{"decision": "DECISION_APPROVED"}` also works.

| `decision` | The proxy |
|------------|-----------|
| `DECISION_APPROVED` | forwards the workflow task |
| `DECISION_DENIED` | rejects it with `PermissionDenied` and the reason; with `TEMPORAL_PROXY_DENIAL_TASK_QUEUE` set, a denied activity fails in the workflow as `PolicyDenied` instead (see [Denied calls](#denied-calls)) |
| `DECISION_ESCALATE` | needs human approval. By default treated like `DECISION_DENIED`, with a `pending human review: …` reason. With `TEMPORAL_PROXY_ESCALATION_ADDR` set, the task is held open instead. See [Escalation](#escalation). |
| `DECISION_RETRY_LATER` | the verifier can't decide right now (rate limit, a dependency is down). Rejected with `Unavailable`, like a verifier outage. |
| `DECISION_UNSPECIFIED`, an unknown value, or an empty response | denied |

A rejected workflow task isn't recorded in the workflow's history; the worker retries it on the
task's normal timeout.

- The proxy **fails closed**. A failed operation, a malformed result, or no result within
  `TEMPORAL_PROXY_TOOL_VERIFIER_TIMEOUT` rejects the call with `Unavailable`, and the worker retries.

### Escalation

With `TEMPORAL_PROXY_ESCALATION_ADDR` set (`host:port` or `unix:<path>`), a `DECISION_ESCALATE` no longer
denies the task. The proxy records a pending decision, keyed by the workflow run (namespace, workflow ID,
run ID) and the call (a digest of the tool-call names and parameters), and answers the worker with
`Unavailable`, so it retries the task later. While the decision is pending, retries get `Unavailable`
without asking the verifier again.

A human resolves the decision on that address. It is unauthenticated: bind it to loopback or a Unix
socket reachable only by the control plane.

```
GET  /decisions[?state=pending]
POST /decisions/{id}      {"decision": "approve" | "deny", "reason": "...", "reviewer": "..."}
```

- **Approve**: the retried task passes, and the same call in that run is never sent to the verifier again.
- **Deny**: the call is denied like a verifier denial (`denied by <reviewer>: …`) and stays denied: a
  `PolicyDenied` activity failure with `TEMPORAL_PROXY_DENIAL_TASK_QUEUE` set, otherwise `PermissionDenied`.

`reviewer` is optional; it names the person in the decision (`resolvedBy`) and the audit log.

Decisions are kept in the proxy's memory and lost on restart, after which the next retry escalates
afresh. `toolpolicy.Escalations` implements this.

### Denied calls

By default a denied call rejects the whole workflow task, and the worker retries it forever. With
`TEMPORAL_PROXY_DENIAL_TASK_QUEUE` set, a denied **activity** call is an ordinary failure the workflow
can handle instead:

- The proxy rewrites the denied `ScheduleActivityTask` command before forwarding the task: it targets
  the denial queue, has a single attempt, and carries the denial in its `temporal-proxy-policy-denial`
  header. Its activity type, ID and input are unchanged, so the workflow's history replays (SDKs match
  a scheduled activity by ID and type, not task queue). The call never reaches its own task queue.
- The proxy polls the denial queue itself, with its upstream credentials, and fails each activity with
  a non-retryable `ApplicationFailure` of type `PolicyDenied`. Its details are the denial as JSON:
  `tool`, `target`, `verdict` (`denied`, or `rejected` by a reviewer), `decided_by`, `rule`, `message`,
  `policy_hash`, `decision_id`. Workers can't poll the queue (no identity includes it), and a command
  that targets it directly is rejected.
- When several calls of one task are denied together, the proxy asks the verifier about each on its
  own and diverts only the denied ones.

Denied Nexus operations still reject the task.

### Audit log

The control-plane API also serves the proxy's decisions as an append-only feed, kept in memory (the
latest 2000 records):

```
GET /audit?since=<seq>    {"records": [...], "next": <seq>}
```

`records` are those with `seq` greater than `since` (default 0), oldest first, at most 500; pass
`next` as the following `since`. Each record:

| Field | Meaning |
|-------|---------|
| `seq`, `time` | position in the log; RFC 3339 UTC time |
| `namespace`, `workflow_id`, `run_id` | the run the record is about |
| `kind` | `activity`, `nexus` or `rpc` |
| `name` | activity type, Nexus `<service>/<operation>`, or RPC method |
| `target` | task queue or Nexus endpoint (may be empty) |
| `args_summary` | the call's arguments, shortened |
| `verdict` | `allowed`, `denied`, `escalated`, `approved` or `rejected` |
| `decided_by` | `verifier`, `proxy-allowlist`, `reviewer` or `stored-decision` |
| `rule`, `message` | the rule and reason reported by whoever decided |
| `policy_hash` | the policy digest the verifier reported (only on verifier decisions) |
| `decision_id` | the escalation, if the record concerns one |

It records each tool-call verdict, each escalation once (not every retry while it is pending), each
reviewer answer, each retry answered by a stored decision, and refused non-poll RPCs (for example a
worker's `StartWorkflowExecution`). Polls and other allowed worker RPCs are not recorded. A refused
RPC names no run of its own; it is attributed to the run of the last activity task the same worker
identity was handed, and the run the request asked about is in `args_summary`.

### Input events

A policy often needs to know what the workflow was given, not just what it's asking for. For example,
"an agent may only email addresses the customer provided", or "only charge after a CRM lookup". So in
`nexus` mode the proxy also sends each workflow run's **input events** to the verifier, through a
second operation on the same Nexus service: `RecordInputEvents`, defined by
`RecordInputEventsRequest` in the same proto. The verifier never judges these events. It stores them
per run, keyed by `caller.workflowId` and `caller.runId`, and uses them when deciding that run's tool
calls.

| Kind (in filters) | Event | Name |
|-------------------|-------|------|
| `workflow` | the workflow's start input | the workflow type |
| `activity` | an activity result | `<taskQueue>/<activityType>` |
| `nexus` | a Nexus operation result | `<endpoint>/<service>/<operation>` |
| `signal` | a signal and its input | the signal name |
| `update` | an update request and its input | the update name |

Payloads are mapped like tool-call parameters. A payload the proxy can't render is passed as the
packed `Payload` instead of being rejected.

**Filtering.** `TEMPORAL_PROXY_TOOL_VERIFIER_INPUT_INCLUDE` (default `*`) and `..._INPUT_EXCLUDE`
take comma-separated `<kind>:<glob>` patterns, where `*` matches anything, including `/`. An event
is sent if it matches an include pattern and no exclude pattern. For example,
`EXCLUDE=activity:web-tools/*` keeps scraped web content from counting as something the customer
said. `INCLUDE=workflow:*,signal:*,update:*` sends only what the customer sent.

**Delivery.** The proxy takes the events from the workflow-task poll responses it relays. It records
them with the verifier *before* handing the task to the worker, so the verifier always has the
context before any tool call based on it.
- If recording fails, the worker gets `Unavailable` instead of the task, and the task is
  redelivered after its timeout.
- An eagerly dispatched task in a `RespondWorkflowTaskCompleted` response is dropped instead, and
  the worker polls for it normally.
- Each recording is a standalone Nexus operation. That adds latency to polls that carry new events,
  and on Temporal Cloud it counts as an action.

**Per-run state.** With sticky execution a poll carries only the events since the worker's previous
task. The proxy therefore remembers, per run, how far it has recorded and which activity and Nexus
results are still pending. That state uses the token cache's backend:
- `local`: in memory, so it's lost when the proxy restarts.
- `valkey`: shared between proxy instances, and it survives restarts.

A batch that starts at the run's first history event sets `fromHistoryStart`. The verifier can use
that to tell whether it has the run's full context.

`cmd/example-verifier` is a reference handler in Go. It allows the tool names listed in
`VERIFIER_ALLOWED_TOOLS`, escalates those listed in `VERIFIER_ESCALATE_TOOLS`, and denies the rest:

```bash
temporal operator nexus endpoint create --name tool-verifier \
  --target-namespace default --target-task-queue tool-verifier
VERIFIER_ALLOWED_TOOLS=echo/echo/Echo go run ./cmd/example-verifier   # also TEMPORAL_ADDRESS, TEMPORAL_NAMESPACE, TEMPORAL_API_KEY, VERIFIER_TASK_QUEUE, VERIFIER_SERVICE
TEMPORAL_PROXY_TOOL_VERIFIER=nexus \
TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_NAMESPACE=default \
TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_ENDPOINT=tool-verifier \
TEMPORAL_PROXY_TOOL_VERIFIER_NEXUS_SERVICE=tool-policy \
  go run ./cmd/temporal-proxy
```

[`verifiers/cedar`](verifiers/cedar) is a policy-driven alternative written in Rust. Each tool is a
[Cedar](https://www.cedarpolicy.com) action with typed parameters, so rules like "charges up to 1000,
in USD or EUR" are policies rather than code. It uses the same endpoint and environment variables as
`cmd/example-verifier`.

[`verifiers/dogwood`](verifiers/dogwood) does the same with [Dogwood](https://github.com/dogwood-policy/dogwood)
policies: Cedar plus temporal conditions over what each workflow run has received, such as "only
refund what an `approval` signal named". It keeps that history in a durable store, so it survives
verifier restarts. Both verifiers share the Nexus worker in [`verifiers/host`](verifiers/host).

[`verifiers/analytics`](verifiers/analytics) is the policy of the
[dogwood-analytics](demos/dogwood-analytics) demo written as plain Go instead of Dogwood policies: it
parses each query's SQL, keeps queries read-only, and forbids publishing from a run that read the
customers table. It shows what such a policy looks like as ordinary code.

Run the verifier on trusted infrastructure, never behind the proxy itself: it decides what
untrusted workers may do.

---

## Demos

[`demos/`](demos) has scripted, recordable walkthroughs that each run a complete local stack. For
example, [`demos/cedar-tool-calls`](demos/cedar-tool-calls) shows untrusted workflows calling
trusted tools, allowed or blocked by Cedar policies, and
[`demos/dogwood-tool-calls`](demos/dogwood-tool-calls) shows the same cases decided by Dogwood.

---

## The verify examples

`examples/` holds three small programs used to exercise the proxy end-to-end, across two ecosystems:
a Go module (`examples/go.mod`) with `verify-worker` and `verify-client`, and a separate npm package
(`examples/verify-worker-ts`) with a TypeScript port of the worker. They are also the reference for
how a real worker and control-plane client interact with the proxy.

- **`examples/verify-worker`** — a minimal Temporal Go SDK worker that connects **through the proxy**
  using an API-key/JWT credential, exactly as an untrusted worker would. It registers `EchoWorkflow`
  (schedules an activity) and `CrossQueueWorkflow` (deliberately targets a forbidden queue so the
  proxy's command validation is observable). On startup it also fetches and logs its Cloud Run
  identity token if one is available.
- **`examples/verify-worker-ts`** — the same worker (identical `EchoWorkflow`/`CrossQueueWorkflow`/
  `EchoActivity`, identical `VERIFY_*` env vars) written against the official `@temporalio/*` SDK
  instead, a drop-in swap for `verify-worker` when you want a TypeScript/Node reference. One knob
  can't be mirrored: the SDK's `TLSConfig` type has no certificate-verification-skip option, so
  `VERIFY_TLS_SKIP_VERIFY=true` makes it fail fast. Its native Rust addon (`@temporalio/core-bridge`)
  ships glibc-only prebuilt binaries, so its `Dockerfile` uses a Debian-slim base — never Alpine.
- **`examples/verify-client`** — a **direct** (non-proxied) client that talks straight to the real
  Temporal server to start the workflow (`StartWorkflowExecution` is *not* an allowed proxy RPC), then
  awaits the result produced by the proxied worker, and asserts the cross-queue command was blocked.
  Works against either worker, since it only starts workflows by name.

### Verify env vars

`verify-worker` and `verify-worker-ts` share the identical set:

| Variable                         | Default              | Description                                                                                                                                                             |
| -------------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `VERIFY_PROXY_ADDR`              | `127.0.0.1:7243`     | The proxy address to connect to.                                                                                                                                        |
| `VERIFY_NAMESPACE`               | `default`            | Namespace (must match the identity's).                                                                                                                                  |
| `VERIFY_TASK_QUEUE`              | `proxy-test-queue`   | Task queue (must match the identity's).                                                                                                                                 |
| `VERIFY_AUTH_MODE`               | `static`             | `static` (use `VERIFY_API_KEY`) or `jwt` (use the Cloud Run identity token). Mirrors the proxy.                                                                         |
| `VERIFY_API_KEY`                 | —                    | Required in `static` mode.                                                                                                                                              |
| `VERIFY_CLOUDRUN_TOKEN_AUDIENCE` | `$VERIFY_PROXY_ADDR` | Audience requested for the Cloud Run identity token; match the proxy's `TEMPORAL_PROXY_JWT_AUDIENCE`.                                                                   |
| `VERIFY_TLS_MODE`                | `plaintext`          | `plaintext` or `tls`. Use `tls` to reach a Cloud Run proxy. Also `VERIFY_TLS_CA_FILE`, `VERIFY_TLS_SERVER_NAME`, `VERIFY_TLS_SKIP_VERIFY` (Go worker only — see above). |

`verify-client` uses `VERIFY_UPSTREAM_ADDR` (default `127.0.0.1:7233`), `VERIFY_NAMESPACE`,
`VERIFY_TASK_QUEUE`, and the same `VERIFY_TLS_*` set.

---

## Local development

```bash
# 1. A local Temporal dev server (frontend on :7233)
temporal server start-dev

# 2. The proxy: upstream = dev server, downstream = :7243, static auth from testdata
TEMPORAL_PROXY_UPSTREAM_ADDR=127.0.0.1:7233 \
TEMPORAL_PROXY_LISTEN_ADDR=127.0.0.1:7243 \
TEMPORAL_PROXY_STATIC_AUTH_FILE=testdata/static-auth.json \
go run ./cmd/temporal-proxy

# 3. The worker, through the proxy (testkey123 → default / proxy-test-queue in the testdata file)
cd examples && VERIFY_API_KEY=testkey123 go run ./verify-worker

# 3 (alternative). Or the TypeScript worker instead - same effect, don't run both at once
cd examples/verify-worker-ts && npm ci && npm run build && VERIFY_API_KEY=testkey123 npm start

# 4. Drive a workflow directly against the dev server and assert end-to-end behavior
cd examples && go run ./verify-client
```

---

## Building container images

The two Go binaries are built and pushed with [`ko`](https://ko.build) (no Dockerfile);
`verify-worker-ts` is a Node/TypeScript project, which `ko` can't build, so it uses a plain
`Dockerfile` + `docker buildx` instead. See the `Makefile`.

```bash
# install ko if needed
make ko-install

# build & push all three images under one repo (needs ko + a running Docker daemon)
make images KO_DOCKER_REPO=ghcr.io/you/repo

# or individually, with a tag
make image-proxy            KO_DOCKER_REPO=ghcr.io/you/repo TAGS=v0.1.0
make image-verify-worker    KO_DOCKER_REPO=ghcr.io/you/repo TAGS=v0.1.0
make image-verify-worker-ts KO_DOCKER_REPO=ghcr.io/you/repo TAGS=v0.1.0
```

This publishes `$(KO_DOCKER_REPO)/temporal-proxy`, `$(KO_DOCKER_REPO)/verify-worker`, and
`$(KO_DOCKER_REPO)/verify-worker-ts` (multi-arch `linux/amd64,linux/arm64` by default).
`verify-worker` builds from the `examples/` Go module; `verify-worker-ts` builds from
`examples/verify-worker-ts` via Docker (needs Docker/OrbStack running locally).

---

## Deploying on Cloud Run

A natural topology: run the **proxy as a Cloud Run service** (it serves gRPC) and the
**verify-worker as a Cloud Run worker pool** (it polls outbound and serves nothing). The JWT auth
mode is designed for this — the worker pool's service-account identity token *is* the credential the
proxy validates.

### 1. Proxy — a Cloud Run **service**

```bash
gcloud run deploy temporal-proxy \
  --image=ghcr.io/you/repo/temporal-proxy:v0.1.0 \
  --use-http2 \
  --allow-unauthenticated \
  --min-instances=1 --max-instances=1 \
  --port=8080 \
  --set-env-vars=TEMPORAL_PROXY_LISTEN_ADDR=0.0.0.0:8080 \
  --set-env-vars=TEMPORAL_PROXY_AUTH_MODE=jwt \
  --set-env-vars=TEMPORAL_PROXY_JWT_AUDIENCE=https://temporal-proxy-xxxx.run.app \
  --set-env-vars=TEMPORAL_PROXY_UPSTREAM_ADDR=<ns>.<acct>.tmprl.cloud:7233 \
  --set-env-vars=TEMPORAL_PROXY_UPSTREAM_TLS_MODE=tls \
  --set-env-vars=TEMPORAL_PROXY_UPSTREAM_AUTH_MODE=api-key \
  --set-secrets=TEMPORAL_PROXY_UPSTREAM_API_KEY=temporal-api-key:latest \
  --set-secrets=/etc/temporal/auth.json=proxy-auth-file:latest \
  --set-env-vars=TEMPORAL_PROXY_STATIC_AUTH_FILE=/etc/temporal/auth.json
```

Cloud Run specifics that matter here:

- **`--use-http2`** — the proxy speaks gRPC (HTTP/2). Cloud Run terminates public TLS and forwards
  cleartext HTTP/2 (h2c) to the container, so keep `TEMPORAL_PROXY_DOWNSTREAM_TLS_MODE=plaintext` and
  listen on `0.0.0.0:8080`.
- **`--allow-unauthenticated`** — the proxy does its *own* application-level auth. Cloud Run's IAM
  invoker auth also consumes the `Authorization: Bearer …` header, which would collide with the
  API-key/JWT the worker sends there. Let the proxy authenticate instead of Cloud Run IAM. (In `jwt`
  mode the proxy is effectively validating a Google identity token itself — the same kind of token
  Cloud Run IAM would check — but mapping its email to a namespace/queue rather than an IAM role.)
- **Token cache backend:** the default `local` cache is in-memory and per-instance, so keep
  `--min-instances=1 --max-instances=1` unless you configure
  `TEMPORAL_PROXY_TOKEN_CACHE_BACKEND=valkey`. With the Valkey backend, point
  `TEMPORAL_PROXY_VALKEY_ADDRS` at GCP Memorystore for Valkey and proxy instances can share issued
  task tokens across horizontal scale-out. Cache read/put failures fail closed; terminal token-delete
  failures are logged and ignored after the upstream terminal RPC succeeds.
- The auth file and upstream API key are injected from **Secret Manager** (a mounted secret volume
  and an env secret, respectively).

### 2. verify-worker — a Cloud Run **worker pool**

Worker pools run pull-based workloads that don't serve requests — a perfect fit for a Temporal worker
that polls outbound. Deploy it with its own service account whose email is listed in the proxy's
`emails` table.

```bash
gcloud run worker-pools deploy verify-worker \
  --image=ghcr.io/you/repo/verify-worker:v0.1.0 \
  --service-account=worker@my-project.iam.gserviceaccount.com \
  --set-env-vars=VERIFY_PROXY_ADDR=temporal-proxy-xxxx.run.app:443 \
  --set-env-vars=VERIFY_TLS_MODE=tls \
  --set-env-vars=VERIFY_AUTH_MODE=jwt \
  --set-env-vars=VERIFY_CLOUDRUN_TOKEN_AUDIENCE=https://temporal-proxy-xxxx.run.app \
  --set-env-vars=VERIFY_NAMESPACE=default \
  --set-env-vars=VERIFY_TASK_QUEUE=proxy-test-queue
```

Key points:

- **JWT auth end-to-end:** in `jwt` mode the worker fetches its service-account identity token from
  the GCP metadata server and presents it as the credential. `VERIFY_CLOUDRUN_TOKEN_AUDIENCE` (the
  audience it requests) **must equal** the proxy's `TEMPORAL_PROXY_JWT_AUDIENCE`, and the worker's SA
  email must be an entry in the proxy's `emails` table. No shared secret is exchanged.
- **TLS to the proxy:** the worker connects to the Cloud Run service's public TLS endpoint on `:443`,
  so set `VERIFY_TLS_MODE=tls` (Cloud Run presents a publicly-trusted cert; system roots suffice).
- To scale the fleet, raise the worker pool's instance count. Multiple worker instances are fine; the
  proxy service can also scale horizontally when it uses the Valkey token-cache backend.
- Swap `verify-worker` for your own worker image the same way; the proxy is worker-agnostic (it only
  depends on `go.temporal.io/api`, so any SDK/language that speaks the same gRPC surface works).
  `verify-worker-ts` (`$(KO_DOCKER_REPO)/verify-worker-ts`) is a ready-made example of that swap.
