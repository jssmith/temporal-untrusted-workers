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
   - `RespondWorkflowTaskCompleted` additionally has every emitted **command** validated so a
     workflow cannot schedule activities / child workflows / continue-as-new outside the task queue
     that issued the workflow task token or outside the identity's namespace.

4. **Logs billable actions.** On success, the proxy emits a `cloud action consumed` log line per
   billable [Temporal Cloud action](https://docs.temporal.io/cloud/actions) it can observe in worker
   traffic (commands in `RespondWorkflowTaskCompleted`, plus activity heartbeats), attributed to the
   identity. See `internal/actions`. This is a worker-attributable *lower bound* — client-initiated
   actions (workflow starts, signals, queries, schedules, resets) never traverse the proxy.

---

## Authentication

Workers authenticate to the proxy using one of three modes, selected at startup with
`TEMPORAL_PROXY_AUTH_MODE`. All resolve a credential to the same identity table, loaded once at
startup from a single JSON **auth file**.

### The auth file

One file holds all credential tables; a deployment uses only the sections that match its auth mode.

```json
{
  "keys": {
    "wk_live_abc123...": { "namespace": "default", "task_queues": ["my-queue", "my-other-queue"], "subject": "fleet-a" }
  },
  "emails": {
    "worker@my-project.iam.gserviceaccount.com": { "namespace": "default", "task_queues": ["my-queue"], "subject": "fleet-a" }
  },
  "actors": {
    "actor/my-atespace/sandbox-1": { "namespace": "default", "task_queues": ["sandbox-1"] }
  }
}
```

- `namespace` and `task_queues` are required per entry; `task_queues` must be a non-empty array of
  non-empty names. `subject` is an optional label used only in logs.
- Each identity is still limited to one namespace, even when it is authorized for multiple task queues.
- API keys are stored hashed (sha256) in memory; emails and actor subjects are stored as-is.
- `actors` keys must have the form `actor/<atespace>/<name>`; `subject` defaults to the actor subject.
- A default file is baked into the proxy image at build time (`cmd/temporal-proxy/kodata/static-auth.json`,
  exposed at runtime via `KO_DATA_PATH`), so the container starts out of the box. Mount your own file
  over it, or point `TEMPORAL_PROXY_STATIC_AUTH_FILE` elsewhere, to authorize real workers.

### Modes

| Mode | `TEMPORAL_PROXY_AUTH_MODE` | Credential presented by the worker | Resolved via |
|------|---------------------------|------------------------------------|--------------|
| **static** (default) | `static` | A shared API key string | the `keys` table |
| **jwt** | `jwt` | A Google-signed ID token (e.g. a Cloud Run identity token) | the `email` claim → the `emails` table |
| **substrate-jwt** | `substrate-jwt` | An Agent Substrate actor JWT (injected by Substrate's egress gateway), or an API key | the `sub` claim → the `actors` table; API keys → the `keys` table |

In `jwt` mode the proxy verifies the token's signature against Google's public certs, checks its
audience against `TEMPORAL_PROXY_JWT_AUDIENCE`, requires `email_verified`, and maps the `email` claim
to the `emails` table. `TEMPORAL_PROXY_JWT_AUDIENCE` is required in this mode.

In `substrate-jwt` mode the proxy fetches the issuer's signing keys through OIDC discovery
(`TEMPORAL_PROXY_SUBSTRATE_ISSUER` + `/.well-known/openid-configuration`), caches them by `kid`
(refetching on an unknown `kid` at most every 30 seconds), requires issuer, audience
(`TEMPORAL_PROXY_SUBSTRATE_AUDIENCE`) and expiry, and maps the `sub` claim
(`actor/<atespace>/<name>`) to the `actors` table. Credentials that are not valid actor JWTs are
then tried against the `keys` table, so workers outside Substrate keep their API keys.

---

## Registered agents (optional)

An agent host can register agents at runtime instead of listing them in the auth file. Each agent is
one sandboxed worker on its own task queue. This is off unless `TEMPORAL_PROXY_ADMIN_LISTEN_ADDR` is
set.

**The admin API** listens on its own address and requires the bearer token in
`TEMPORAL_PROXY_ADMIN_TOKEN_FILE`. Only the trusted agent host should reach it.

| Method | Path | |
|--------|------|-|
| `POST` | `/v1/agents` | Register (idempotent on `agent_id`; 201 when new, 200 when updated, 409 if the queue or workflow ID changes) |
| `GET` | `/v1/agents`, `/v1/agents/{id}` | List, get (registration and counters) |
| `DELETE` | `/v1/agents/{id}` | Deregister (unknown IDs are not an error) |
| `GET` | `/metrics`, `/healthz` | Prometheus metrics and liveness (no token) |

```json
{
  "agent_id": "a1",
  "static_key": "per-agent-secret",
  "namespace": "default",
  "task_queue": "sandbox-a1",
  "agent_workflow_id": "agent-a1",
  "allowed_nexus_endpoints": ["human"],
  "allowed_activity_task_queues": ["agent-tools"],
  "allowed_child_workflows": [{"workflow_type": "SubAgent", "task_queue": "agent-children"}],
  "allowed_search_attributes": ["SessionTitle"]
}
```

- **Credential:** exactly one of `static_key` (stored as its sha256) or `subject`, a Substrate actor
  subject (`actor/<atespace>/<name>`) when `TEMPORAL_PROXY_AGENT_AUTH_MODE=substrate-jwt`.
- **Persistence:** registrations survive restarts in a bbolt file (`TEMPORAL_PROXY_STORE_PATH`).
- **Authentication:** the registry is tried first, then the auth file's authenticator.

**What an agent identity may do.** It gets a narrower RPC allowlist: workflow polls and responses,
plus `GetWorkflowExecutionHistory` for its own workflows. Activities and Nexus handlers run on
trusted workers. In place of the task-queue check on commands, each `RespondWorkflowTaskCompleted`
goes through the agent's command policy:

| Command | Allowed when |
|---------|--------------|
| `ScheduleNexusOperation` | the endpoint is in `allowed_nexus_endpoints` |
| `ScheduleActivityTask` | the task queue is in `allowed_activity_task_queues` (never the sandbox's own queue) |
| `StartChildWorkflowExecution` | type and queue are in `allowed_child_workflows` (no queue = the agent's own), same namespace |
| `SignalExternal…`, `RequestCancelExternal…` | the target is one of the agent's children |
| `UpsertWorkflowSearchAttributes` (and search attributes on children and continue-as-new) | every key is in `allowed_search_attributes` |
| `ContinueAsNewWorkflowExecution` | same task queue and workflow type |
| timers, markers, memo, cancels of its own work, completion, protocol messages | always |
| anything else | never |

Empty lists allow only Nexus operations on `allowed_nexus_endpoints`. The policy is a
`CommandValidator`. Further validators, such as a tool-call verifier, can follow it in a chain: they
get the request context and the caller, including the workflow run.
`TEMPORAL_PROXY_AGENT_POLICY_MODE=audit` logs what the policy would deny and forwards it anyway. Use
it to find the commands a new agent emits, never in production.

### Wake and idle

For a registered agent the proxy is the only poller of the sandbox's task queue. It also polls the
worker's sticky queue once the worker names one. Tasks go into a per-agent inbox. The worker's polls
are answered from the inbox and held until a task arrives or `TEMPORAL_PROXY_WORKER_POLL_TIMEOUT`
passes. The proxy therefore knows when an agent is idle and when work arrives, and it suspends and
resumes the sandbox:

```
AWAKE --idle--> SUSPENDING --> SUSPENDED --task--> RESUMING --> AWAKE
```

- **Idle:** no outstanding task and an empty inbox for the registration's `idle_timeout_seconds`
  (default `TEMPORAL_PROXY_DEFAULT_IDLE_TIMEOUT`). The proxy suspends the sandbox.
- **Work for a suspended agent:** the proxy resumes the sandbox, then delivers the task to the
  resumed worker's first poll.
- **Silent worker:** the agent is awake with work waiting, but its worker has not polled for
  `TEMPORAL_PROXY_WORKER_SILENT_TIMEOUT`. The sandbox is presumed dead and cycled (suspended, then
  resumed).
- **Expired tasks:** a task whose `workflow_task_timeout_seconds` passes in the inbox is dropped; the
  server retries it.

**The lifecycle contract.** Each registration names a workflow (`lifecycle.workflow_id`), usually
the agent host's, which implements:

| Handler | Default name | Argument | Contract |
|---------|--------------|----------|----------|
| update | `sandbox-suspend` | `{"agent_id", "reason"}` (`idle` or `silent-worker`) | idempotent; returns once the sandbox is suspended |
| update | `sandbox-resume` | `{"agent_id", "reason"}` (`work`) | idempotent; returns once the worker is running |
| query | `sandbox-state` | — | `"running"`, `"suspended"` or `"gone"` |

Registrations can rename them
(`"lifecycle": {"workflow_id": …, "suspend_update": …, "resume_update": …, "state_query": …}`).
Each attempt uses a new update ID. The proxy calls them through its own SDK client, built from the
upstream settings. After a restart it asks each agent's state query to recover suspended agents.

The admin API's agent view adds the state, inbox depth, held polls and wake/suspend counters.
`/metrics` adds wake, suspend and failure counters, resume and suspend latency, task-to-worker
latency, agents by state, held polls, upstream polls in flight and inbox depth.

---

## Configuration (proxy)

All configuration is via environment variables (`internal/config/config.go`).

### Worker-facing (downstream)

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_LISTEN_ADDR` | `127.0.0.1:7243` | Address the proxy listens on. Use `0.0.0.0:8080` on Cloud Run. |
| `TEMPORAL_PROXY_AUTH_MODE` | `static` | `static`, `jwt` or `substrate-jwt`. |
| `TEMPORAL_PROXY_STATIC_AUTH_FILE` | baked-in default | Path to the unified auth file. |
| `TEMPORAL_PROXY_JWT_AUDIENCE` | — | Required in `jwt` mode; expected `aud` of the worker's ID token. |
| `TEMPORAL_PROXY_SUBSTRATE_ISSUER` | — | Required in `substrate-jwt` mode; OIDC discovery base URL of the actor JWT issuer. |
| `TEMPORAL_PROXY_SUBSTRATE_AUDIENCE` | — | Required in `substrate-jwt` mode; expected `aud` of actor JWTs. |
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

### Registered agents

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_PROXY_ADMIN_LISTEN_ADDR` | — | Admin API address. Setting it turns registered agents on; the auth file is then optional. |
| `TEMPORAL_PROXY_ADMIN_TOKEN_FILE` | — | File holding the admin API bearer token. Required with the admin listener. |
| `TEMPORAL_PROXY_STORE_PATH` | `proxy.db` | bbolt file for registrations. |
| `TEMPORAL_PROXY_AGENT_AUTH_MODE` | `static` | `static` (per-agent keys) or `substrate-jwt` (actor subjects; uses `TEMPORAL_PROXY_SUBSTRATE_ISSUER` / `_AUDIENCE`). |
| `TEMPORAL_PROXY_AGENT_POLICY_MODE` | `enforce` | `enforce` or `audit`. |
| `TEMPORAL_PROXY_DEFAULT_IDLE_TIMEOUT` | `60s` | Idle time before suspend, when the registration sets none. |
| `TEMPORAL_PROXY_WORKER_POLL_TIMEOUT` | `60s` | How long a worker poll is held before an empty answer. |
| `TEMPORAL_PROXY_MAX_HELD_POLLS` | `10` | Worker polls held per agent. |
| `TEMPORAL_PROXY_WORKER_SILENT_TIMEOUT` | `2m` | Awake, work waiting and no worker poll for this long: cycle the sandbox. |
| `TEMPORAL_PROXY_LIFECYCLE_NAMESPACE` | `default` | Namespace of the lifecycle client. |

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
