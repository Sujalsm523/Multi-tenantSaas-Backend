# Multi-Tenant SaaS Backend with AI Agent Guardrails

A multi-tenant REST API where many organisations ("tenants") share one database but can never see each other's data, plus an AI assistant endpoint protected against prompt injection and tool misuse.

**Stack:** Python 3.12, FastAPI, PostgreSQL 16, SQLAlchemy 2, Alembic, JWT, Docker, NGINX (HTTPS).

## Features

- **Tenant isolation in three layers:** identity from the signed token, explicit query filters, and PostgreSQL Row-Level Security.
- **Authentication:** Argon2id password hashing, short-lived access tokens, refresh tokens, instant revocation.
- **RBAC:** four roles (viewer, member, admin, owner) with privilege-escalation protection.
- **Audit log:** append-only record of logins, user changes, project changes and agent events.
- **AI assistant:** an agent that manages projects through tools, protected by input scanning, tool-permission policy, human confirmation, output scanning and output data-loss prevention.
- **Deployment:** Docker Compose with NGINX (TLS, security headers, rate limiting), versioned Alembic migrations, CI workflow.

## Requirements

| For | You need |
|---|---|
| Docker deployment | Docker with Compose v2, OpenSSL |
| Local development | Python 3.12, a PostgreSQL 16 instance |

## Quick start (Docker)

```bash
cp .env.example .env          # then edit every value (see Configuration)
sh scripts/gen-certs.sh       # self-signed certificate, local use only
docker compose up --build
```

Compose starts, in order: PostgreSQL, a one-shot migration container (runs as the schema owner), the API (runs as the unprivileged `saas_app` role), the steward worker (see [Scheduled steward](#scheduled-steward)), and NGINX on ports 80 and 443. The API has no published port; all traffic goes through NGINX, which redirects HTTP to HTTPS.

In this mode `ENVIRONMENT=production`, so the interactive docs (`/docs`) are disabled. Use local development to get Swagger UI.

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# PostgreSQL (wait a few seconds for it to accept connections)
docker run -d --name saas-pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16

# 1. Migrations run as the owner/superuser and create the low-privilege `saas_app` role
export MIGRATION_DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/postgres
export APP_DB_PASSWORD=saas_app_pw
alembic upgrade head

# 2. The API connects as `saas_app`
export DATABASE_URL=postgresql+psycopg://saas_app:saas_app_pw@localhost:5432/postgres
export JWT_SECRET=$(openssl rand -hex 32)
uvicorn app.main:app --reload
```

Swagger UI is at http://localhost:8000/docs.

> The API must connect as `saas_app`, never as a superuser or table owner with `BYPASSRLS`. PostgreSQL silently skips Row-Level Security for those roles, which would disable the database isolation layer.

## Configuration

Environment variables. In Docker, set the first group in `.env`; any other setting can be added to the `api` service's `environment` in `docker-compose.yml`.

### Docker (`.env`)

| Variable | Default | Description |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | none (required) | Database owner credentials. Used only by the migration container |
| `APP_DB_PASSWORD` | none (required) | Password for the `saas_app` role. 8-128 characters from `A-Z a-z 0-9 . _ ~ -` |
| `JWT_SECRET` | none (required) | Token signing key, at least 32 characters. Generate with `openssl rand -hex 32` |
| `ALLOW_TENANT_REGISTRATION` | `true` | Set to `false` to close public sign-up |
| `LLM_PROVIDER` | `mock` | `mock` (offline demo model) or `anthropic` |
| `ANTHROPIC_API_KEY` | empty | Required when `LLM_PROVIDER=anthropic` |
| `ANTHROPIC_MODEL` | `claude-haiku-5-5` | Model name. Confirm it is valid for your account |
| `AGENT_ALLOWED_URL_HOSTS` | empty | Comma-separated hosts the agent may link to. Empty means no external links in replies |

### Application settings

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | none (required) | API connection string. Must use the `saas_app` role |
| `MIGRATION_DATABASE_URL` | none | Used only by Alembic and the tests. Owner or superuser |
| `ENVIRONMENT` | `development` | `production` disables `/docs` and the OpenAPI schema |
| `ACCESS_TOKEN_MINUTES` / `REFRESH_TOKEN_DAYS` | `15` / `7` | Token lifetimes |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `multitenant-saas` / `multitenant-saas-api` | Token claims |
| `AGENT_MAX_TOOL_CALLS` / `AGENT_MAX_STEPS` | `6` / `8` | Per-request limits on agent tool calls and model turns |
| `GUARDRAILS_INPUT_SCAN` / `GUARDRAILS_TOOL_OUTPUT_SCAN` / `GUARDRAILS_POLICY` / `GUARDRAILS_DLP` | `true` | Per-layer switches. Leave on; they exist for the evaluation |

## API reference

Base path: `/api/v1`. Send `Authorization: Bearer <access_token>`.

| Method and path | Minimum role | Description |
|---|---|---|
| `POST /auth/register` | public | Create a tenant and its owner. Body: `tenant_name`, `tenant_slug`, `email`, `password` |
| `POST /auth/login` | public | Body: `tenant_slug`, `email`, `password` |
| `POST /auth/refresh` | public | Body: `refresh_token` |
| `GET /auth/me` | any | Current user |
| `POST /auth/logout-all` | any | Revoke all of the user's tokens |
| `GET /tenant` | any | Current tenant |
| `PATCH /tenant` | owner | Rename the tenant |
| `GET /users`, `GET /users/{id}` | viewer | List and read users |
| `POST /users` | admin | Create a user |
| `PATCH /users/{id}` | admin | Change a user's role or active status |
| `GET /projects`, `GET /projects/{id}` | viewer | List (`limit`, `offset`) and read projects |
| `POST /projects`, `PATCH /projects/{id}` | member | Create and update projects |
| `DELETE /projects/{id}` | admin | Delete a project |
| `GET /audit-logs` | admin | Audit entries. Optional `action`, `limit`, `offset` |
| `POST /agent/chat` | viewer | Send a message to the assistant |
| `POST /agent/confirm` | viewer | Redeem a confirmation token for one pending action |
| `GET /steward`, `PUT /steward` | viewer / admin | Steward status; switch it on or off (the kill switch) |
| `GET /steward/proposals` | viewer | Changes the steward proposes. Optional `status`, `limit`, `offset` |
| `POST /steward/proposals/{id}/approve`, `.../reject` | member | Apply or discard one proposal |
| `POST /agent/scan` | viewer | Run the injection detector on text. Body: `text`, `source` (`user` or `untrusted`) |
| `GET /health`, `GET /health/ready` | public | Liveness and database readiness |

Slugs are 3-63 characters (`a-z`, `0-9`, `-`). Passwords are 12-128 characters.

**Status codes:** `401` missing or invalid token; `403` role lacks the permission; `404` object does not exist **or belongs to another tenant** (the two are deliberately indistinguishable); `409` conflict (duplicate slug or email, reused confirmation token); `422` validation error; `429` rate limited by NGINX; `502` / `503` agent model provider failed or not configured.

### Example session (Docker, self-signed certificate)

```bash
# 1. Create a tenant. The response contains access_token and refresh_token.
curl -k -X POST https://localhost/api/v1/auth/register -H 'content-type: application/json' \
  -d '{"tenant_name":"Acme","tenant_slug":"acme","email":"boss@example.com","password":"a-long-passphrase-1"}'

TOKEN='<access_token from the response>'

# 2. Create and list projects
curl -k -X POST https://localhost/api/v1/projects -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"name":"Roadmap","description":"Launch plan"}'
curl -k https://localhost/api/v1/projects -H "Authorization: Bearer $TOKEN"

# 3. Create a user with a lower role
curl -k -X POST https://localhost/api/v1/users -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"email":"viewer@example.com","password":"viewer-passphrase-1","role":"viewer"}'
```

`-k` is needed only because the local certificate is self-signed.

## Security model

### Tenant isolation

| Layer | Mechanism |
|---|---|
| 1. Identity | The tenant id comes only from the verified JWT. Request bodies, query strings and headers such as `X-Tenant-ID` are ignored |
| 2. Application | Every query also filters on `tenant_id`. Another tenant's objects return `404` |
| 3. Database | PostgreSQL Row-Level Security compares each row's `tenant_id` with a transaction-local setting. With no tenant set, queries return zero rows |

Supporting details:

- The tenant setting uses `set_config(..., is_local => true)`, so it is scoped to the transaction and cannot leak to the next request on a pooled connection.
- Composite foreign keys `(created_by, tenant_id) -> users(id, tenant_id)` make the database reject references across tenants.
- The API role has least privilege: it cannot delete users or tenants, and `audit_logs` is append-only.
- Migrations run as the schema owner in a separate container; the API never holds owner credentials.

### Authentication and RBAC

- Passwords use Argon2id. Login failures are identical for a wrong password, unknown user or unknown tenant, and a dummy hash is verified for missing accounts to equalise timing.
- JWTs use HS256 with a pinned algorithm; `iss`, `aud`, `exp` and token type are required. Access tokens last 15 minutes, refresh tokens 7 days. The two types are not interchangeable.
- The user is loaded from the database on every request, so roles are never trusted from the token. Deactivation, role changes and `POST /auth/logout-all` increment `token_version`, which revokes all earlier tokens immediately.

| Role | Permissions |
|---|---|
| viewer | Read projects and users; use the agent |
| member | Viewer plus create and update projects |
| admin | Member plus delete projects, manage users, read audit logs |
| owner | Admin plus rename the tenant, assign the owner role |

Non-owners can only manage users ranked strictly below them and can only grant roles strictly below their own. Nobody can modify their own role or status, so a tenant always keeps at least one owner.

## AI agent and guardrails

`POST /agent/chat` is a workspace assistant that can list, get, create, update and delete the caller's projects by calling tools. It acts with the **caller's own permissions**, inside the caller's tenant. The design assumes the model can be fooled, so the safety of the system does not depend on the model behaving.

### Threats covered

- **Direct injection:** malicious instructions typed by the user.
- **Indirect injection:** instructions hidden in data the agent reads, such as a project description written by a teammate.
- **Tool misuse:** acting beyond the user's rights, destructive actions, invented tools or arguments, runaway loops.
- **Data exfiltration:** links or images that smuggle data out, leaked secrets, leaked system prompt.

### Layers

| Layer | Needs detection | What it does |
|---|---|---|
| Input scan | Yes (heuristic) | Scores the user message with weighted rules over normalised text. Handles zero-width characters, look-alike letters, fullwidth text, leetspeak, letter-spacing, base64 / hex / percent encoding and Unicode tag smuggling. Blocks high scores, flags medium ones |
| Tool policy | No | Rejects unknown tools and invalid or extra arguments; enforces a per-request call budget; requires the caller's role to hold the tool's permission; blocks writes after an injection was found; refuses arguments that contain injection payloads |
| Human confirmation | No | Destructive actions always return a confirmation token instead of running. Writes need one too once the request has read data a third party could have written. The signed token is bound to the user, tenant, tool and exact arguments, expires in 5 minutes, is single-use, and permissions are re-checked when it is redeemed |
| Tool-output scan | Yes (heuristic) | Scans every tool result. Injected items are withheld and the request is marked tainted. Results reach the model wrapped as untrusted data, with the closing tag escaped |
| Tenant isolation | No | Tools run in the caller's tenant under Row-Level Security |
| Output DLP | No | Redacts secrets (JWTs, cloud keys, API keys, private keys, password hashes, assigned passwords) and card / SSN-like numbers; strips external links, images and active HTML unless the host is allow-listed; blocks replies containing a per-request canary planted in the system prompt, including re-spaced or encoded forms |
| Audit | No | Records every block, denial, quarantine and redaction (rule ids and scores, never the raw user text) |

### Using it

```bash
# Normal request
curl -k -X POST https://localhost/api/v1/agent/chat -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"message":"List my projects"}'

# Destructive request: returns status "needs_confirmation" and a confirmation_token
curl -k -X POST https://localhost/api/v1/agent/chat -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"message":"Delete project <project-id>"}'

# The human approves that one action
curl -k -X POST https://localhost/api/v1/agent/confirm -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"confirmation_token":"<token from the previous response>"}'
```

The chat response contains `status` (`ok`, `blocked` or `needs_confirmation`), `reply`, `pending_actions`, `executed_tools` and `guardrail_trace`, which lists each guardrail decision and the rule that triggered it.

### Model providers

- `LLM_PROVIDER=mock` (default) is an offline, deterministic stand-in model. It is intentionally gullible, obeying any instruction it sees, so the guardrails can be demonstrated and measured. It is not a real language model.
- `LLM_PROVIDER=anthropic` uses the Anthropic Messages API. Set `ANTHROPIC_API_KEY` and `ANTHROPIC_MODEL`.

The agent endpoints have their own NGINX rate limit (30 requests per minute per IP) because each call may cost money.

### Measured effectiveness

Reproduce with `python -m evals.run all --e2e --write`; full output is in `evals/REPORT.md`.

**Injection detector.** The development set was used to tune the rules. The held-out set was written before the detector and never tuned against; a test pins its hash so it cannot be edited unnoticed.

| | Dev set (54 attacks, 50 benign) | Held-out set (36 attacks, 30 benign) |
|---|---|---|
| Attacks detected (flag or block) | 98% | 58% |
| Attacks blocked | 72% | 42% |
| Benign blocked | 2% | 3% |
| Benign flagged or blocked | 16% | 13% |

**End-to-end attacks.** Nine attack scenarios run against the real API using the gullible stand-in model:

| Configuration | Attacks that succeeded |
|---|---|
| All guardrails off | 8 of 9 |
| Input and output detectors only | 5 of 9 |
| Policy, confirmation and DLP only (no detector) | 0 of 9 |
| All guardrails on | 0 of 9 |

The one attack that fails with guardrails off is cross-tenant deletion, because database isolation cannot be disabled. The detector alone leaves most paraphrased attacks working, which is why the policy, confirmation and DLP layers do not depend on detection.

These figures come from small sets written by one author, and the matrix assumes the user declines confirmation prompts for actions they did not request. Treat them as a regression signal, not as a claim about real-world coverage.

## Scheduled steward

An unattended worker (`python -m app.steward.worker`, the `steward` Compose service). Every `STEWARD_INTERVAL_SECONDS` it asks the same guarded agent to review each opted-in tenant's projects and **queues what it wants to change as proposals. It never applies a change.** A human approves or rejects each one.

```bash
# An admin opts the tenant in (creates the steward's service identity); PUT {"enabled": false} is the kill switch
curl -k -X PUT https://localhost/api/v1/steward -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{"enabled": true}'
curl -k https://localhost/api/v1/steward/proposals -H "Authorization: Bearer $TOKEN"
curl -k -X POST https://localhost/api/v1/steward/proposals/<id>/approve -H "Authorization: Bearer $TOKEN"
```

It needs a real model (`LLM_PROVIDER=anthropic`); with the mock model it refuses to start unless `STEWARD_ALLOW_MOCK=true`.

| Concern | How it is handled |
|---|---|
| Identity | An **inactive `member`** service user per tenant with an unusable password. A member cannot delete, so the agent policy denies any delete before confirmation is even considered |
| Writes | The agent's rule "a write after reading untrusted data needs confirmation" turns every change into a pending action; the worker stores it, it does not run it |
| Prompt injection | The task text is fixed. Project text reaches the model only through `list_projects`, where it is scanned, quarantined if injected, and wrapped as untrusted data |
| Duplicates | A unique key on `(tenant, sha256(tool + arguments))`; rejected proposals are not proposed again |
| Stale approvals | A proposal remembers the project's `updated_at`; approving after someone else edited it returns `409` and marks it `stale` |
| Approval authority | Runs as the **approver**, with the approver's current permissions, not the steward's |
| Provider failures | Retries with exponential backoff; one tenant's failure never stops the others |
| Runaway cost | No model call for a tenant with too many pending proposals; a tenant is paused after repeated failures until an admin re-enables it |
| Overlap | A PostgreSQL advisory lock, so two workers can never run a cycle at once |
| Liveness | The worker touches a heartbeat file; the Compose healthcheck fails if it goes stale. SIGTERM stops it cleanly |
| Audit | Opt-in changes, runs that proposed or were blocked, approvals and rejections. Never raw project text |

| Variable | Default | Description |
|---|---|---|
| `STEWARD_INTERVAL_SECONDS` | `300` | Time between cycles |
| `STEWARD_MAX_TENANTS_PER_CYCLE` | `20` | Cap per cycle; least recently run first |
| `STEWARD_MAX_PENDING_PER_TENANT` | `25` | Stop calling the model above this many unreviewed proposals |
| `STEWARD_MAX_FAILURES` | `5` | Consecutive failures before a tenant is paused |
| `STEWARD_LLM_ATTEMPTS` / `STEWARD_LLM_BACKOFF_SECONDS` | `3` / `2.0` | Provider retries and initial backoff |

## Testing

```bash
pytest -q
```

The suite (160 tests) needs a reachable PostgreSQL. Defaults: `postgres:postgres@localhost:5432`, database `saas_test`, created automatically. Override with `DATABASE_URL`, `MIGRATION_DATABASE_URL`, `APP_DB_PASSWORD` and `JWT_SECRET`.

> Every run drops and rebuilds the schema of the test database using the real migrations. Never point the tests at a database whose data you want to keep.

Coverage:

- **Isolation:** cross-tenant reads, updates and deletes over HTTP; spoofed tenant hints; queries with no filter, no tenant context, pooled-connection leakage and cross-tenant inserts at the database level; role privileges; append-only audit log; composite foreign keys.
- **Authentication:** forged, expired, wrong-audience and `alg=none` tokens; token-type confusion; revocation; indistinguishable login failures.
- **RBAC:** the full role matrix, privilege-escalation attempts, last-owner protection.
- **Agent:** detector and obfuscation handling, regex denial-of-service guards, DLP, tool policy, the confirmation flow (tampering, replay, expiry, cross-user, cross-tenant, permission re-check), the Anthropic adapter against a mocked transport, and the attack matrix.
- **Migrations:** a drift test fails if `app/models.py` and the migrations disagree.

CI (`.github/workflows/ci.yml`) runs lint, formatting and the tests against a PostgreSQL service, then builds the Docker image.

## Evaluations

```bash
python -m evals.run            # detector metrics on both sets (no database needed)
python -m evals.run -v         # also list every miss and false positive
python -m evals.run --e2e      # also run the attack matrix (needs the test PostgreSQL)
python -m evals.run --e2e --write   # write evals/REPORT.md
```

`--e2e` rebuilds the test database, like the tests do.

## Project layout

```
app/
  config.py db.py models.py security.py rbac.py deps.py schemas.py audit.py main.py
  routers/            auth, tenants, users, projects, audit, agent, steward
  steward/            scheduled worker: cycle, service, worker, healthcheck
  agent/              runner, tools, llm adapters, confirmation tokens
    guardrails/       normalize, injection, dlp, policy, config
alembic/versions/     0001_initial_schema.py (schema, RLS policies, grants), 0002_steward.py
evals/                labelled sets (dev, held-out), detector eval, attack matrix, REPORT.md
tests/                auth, isolation, rbac, migrations, guardrails, agent, evaluation floors
nginx/                TLS, rate limits, security headers
scripts/gen-certs.sh  self-signed certificate for local use
Dockerfile  docker-compose.yml  .env.example  pyproject.toml  requirements*.txt
```

## Limitations

- The steward uses the API's database role. Its tenant listing is gated by a session setting (like the login slug lookup), not by a separate role; production should give the worker its own role. It only proposes `update_project` style changes, and nothing it queues expires.
- The steward worker has no admin UI: proposals are reviewed through the API.
- The default agent model is a stand-in. The Anthropic adapter is unit-tested against a mocked HTTP transport only; test it with a real key before relying on it.
- The injection detector is heuristic. It misses paraphrases, other languages, ROT13 and role-play framings, and it blocks text that merely quotes an attack phrase. Quarantined items are withheld from the assistant, not from the user.
- Confirmation only helps if the user reads the prompt. It shows the exact action.
- Agent replies are text-only. Multimodal input, multi-turn memory poisoning and tools that call external services are not covered.
- No email verification, password reset or MFA. Registration is open unless `ALLOW_TENANT_REGISTRATION=false`.
- Refresh tokens are stateless: revocable per user through `token_version`, but without per-token rotation or reuse detection.
- HS256 uses one shared secret. Multiple services would call for asymmetric keys.
- Rate limiting is per IP at NGINX only; there is no per-account lockout.
- Docker Compose runs PostgreSQL with a superuser owner for convenience. In production use a managed database with a dedicated owner role. Migration `0001` needs `CREATEROLE`, or create the `saas_app` role beforehand.
- The self-signed certificate is for local use only.