# Microsoft Defender for Endpoint MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that gives AI assistants controlled
access to the [Microsoft Defender for Endpoint API](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list).
It is written in Kotlin with the official [Kotlin MCP SDK](https://github.com/modelcontextprotocol/kotlin-sdk),
Ktor (OkHttp client, CIO server), coroutines and Clikt. It is built to be safe against prompt injection.

**Safe by default:** the server starts read-only. Every state-changing call needs explicit approval
from a human through the MCP client. All Defender data comes back fenced as untrusted. See
[docs/SECURITY.md](docs/SECURITY.md).

## API coverage

| Area | Tools | Access |
|---|---|---|
| Advanced hunting (via Microsoft Graph `runHuntingQuery`) | `defender_run_advanced_query` | read |
| Automated investigations | `defender_list_investigations`, `defender_get_investigation` | read |
| | `defender_start_investigation` | write + approval |
| | `defender_get_investigation_package_uri` (reads only, but returns a download credential) | write + approval |
| | `defender_collect_investigation_package` | destructive + approval |
| Domain-related alerts | `defender_get_domain_alerts`, `defender_get_domain_machines`, `defender_get_domain_stats` | read |
| IP-related alerts | `defender_get_ip_alerts`, `defender_get_ip_stats` | read |
| Machines | `defender_list_machines`, `defender_get_machine`, `defender_get_machine_logon_users`, `defender_get_machine_alerts`, `defender_get_machine_software`, `defender_get_machine_vulnerabilities`, `defender_get_machine_recommendations`, `defender_get_machine_missing_kbs`, `defender_find_machines_by_ip`, `defender_find_machines_by_tag`, `defender_list_machine_actions`, `defender_get_machine_action` | read |
| | `defender_tag_machine`, `defender_set_device_value` | write + approval |
| | `defender_tag_machines_bulk`, `defender_update_machine` (replaces the tag set) | destructive + approval |
| Remediation activity | `defender_list_remediation_tasks`, `defender_get_remediation_task`, `defender_get_remediation_task_machines` | read |
| Users | `defender_get_user_alerts`, `defender_get_user_machines` | read |
| Alerts | `defender_list_alerts`, `defender_get_alert`, `defender_get_alert_entities` | read |
| Files | `defender_get_file`, `defender_get_file_stats` | read |
| Antivirus health | `defender_get_device_av_health` | read |
| Custom indicators (IoCs) | `defender_list_indicators` | read |
| | `defender_submit_indicator`: Audit/Warn at write; Block, BlockAndRemediate and Allowed need destructive | write/destructive + approval |
| | `defender_delete_indicator` | destructive + approval |
| File samples | `defender_get_collected_file_link` (reads only, but returns a download credential) | write + approval |
| | `defender_collect_file` (live response `GetFile` only, no scripts) | destructive + approval |
| Response actions | `defender_unisolate_machine`, `defender_unrestrict_app_execution`, `defender_run_av_scan`, `defender_cancel_machine_action` | write + approval |
| | `defender_isolate_machine`, `defender_restrict_app_execution`, `defender_stop_and_quarantine_file` | destructive + approval + containment budget |
| Composite (concurrent) | `defender_machine_triage`, `defender_indicator_lookup` | read |
| Meta | `defender_server_info` | read |

**Containment actions** (isolate, restrict app execution, stop-and-quarantine) take extra precautions:
- They need a comment of at least 10 characters, e.g. an alert or ticket reference.
- They count against a separate hourly containment budget (default 5).
- They refuse devices carrying a tag listed in `DEFENDER_PROTECTED_TAGS`. The server also never removes a protected
  tag, not even by replacing a device's tag set, so one routine-looking approval can't re-enable containment. Use
  **portal-assigned** tags for this: Defender also reports registry-based tags set on the device itself, so an
  attacker with local admin rights could tag a device to opt it out. Every such refusal is audited
  (`refused_protected_tag`), so a SOC can spot devices that tagged themselves.
- They first look the device up (and, for quarantine, the file), and show the approver what Defender reports. If that
  lookup fails, nothing is done.

The reversals (unisolate, unrestrict) sit at the lower write tier, so undoing containment never needs the destructive
level.

**Custom indicators:**
- An expiration is required, at most 365 days ahead.
- Microsoft's per-type action rules are enforced, and retired actions are refused.
- CIDR, ranges and wildcards are refused.
- Domains Windows, Defender and Microsoft 365 depend on can't be flagged (audit, warn or block), and neither can their
  subdomains, such as `login.microsoftonline.com`. A domain indicator also matches every subdomain. Hosts that belong to
  one customer, such as `evil.blob.core.windows.net`, can still be blocked.
- URLs on sign-in, update, Defender, Graph and mail hosts can't be flagged at all. On other critical hosts the root URL is
  refused, and a deeper path carries a warning for the approver.
- Before submitting, the server looks for an existing indicator, so the approver sees whether it creates a new one or
  overwrites an old one.

**File collection:**
- It uses live response `GetFile` only; the server never pushes files or runs scripts.
- Credential stores are refused: registry hives, `NTDS.dit`, LSASS dumps, shadow files, SSH keys and key files, browser
  profiles on Windows, Linux and macOS, and password files such as `.netrc` and `.git-credentials`.

**Investigation packages:** collecting one needs a comment of at least 10 characters, and the approver sees the device
and any protected tag. Protected devices are not refused, because collecting evidence doesn't disrupt them.

**After approval,** the server repeats the protected-tag and overwrite checks just before it acts. If something changed
while the prompt was open, nothing is done.

Offboarding and the rest of live response are deliberately **not** included. See
[docs/API_GAP_ANALYSIS.md](docs/API_GAP_ANALYSIS.md) for the remaining gaps and the plan.

## Prerequisites

- JDK 21 or newer (the build targets JVM 21 bytecode).
- An Entra ID app registration with a client secret. Grant it these **application** permissions on
  *WindowsDefenderATP* and give admin consent. Grant only what you use:

| Permission | Used by |
|---|---|
| `ThreatHunting.Read.All` (on **Microsoft Graph**, not WindowsDefenderATP) | advanced hunting |
| `Machine.Read.All` | machine reads, machine actions |
| `Machine.ReadWrite.All` | tagging, device value, update machine |
| `Machine.Isolate`, `Machine.RestrictExecution`, `Machine.Scan`, `Machine.StopAndQuarantine` | isolate/unisolate, restrict/unrestrict, AV scan, stop and quarantine (cancel needs the permission of the action it cancels) |
| `File.Read.All` | file information and statistics |
| `Ip.Read.All` | IP statistics: `defender_get_ip_stats`, IP lookups in `defender_indicator_lookup`, related IPs in `defender_get_alert_entities` |
| `URL.Read.All` | domain statistics: `defender_get_domain_stats`, domain lookups in `defender_indicator_lookup`, related domains in `defender_get_alert_entities` |
| `Ti.ReadWrite.All` | custom indicators (Defender has no read-only indicator permission, so even listing needs it; the server's access level is what keeps it read-only) |
| `Machine.LiveResponse`, `Machine.ReadWrite.All` | file collection and its download link. The device group also needs an automated remediation level |
| `Machine.CollectForensics` | collect investigation package |
| `Alert.Read.All` / `Alert.ReadWrite.All` | domain/IP/user/machine alerts, investigations (start needs ReadWrite) |
| `User.Read.All` | user tools |
| `Software.Read.All`, `Vulnerability.Read.All`, `SecurityRecommendation.Read.All` | software, vulnerabilities, recommendations, missing KBs |
| `RemediationTasks.Read.All` | remediation activity |

## Build

```bash
./gradlew release
```

This runs every check, then writes `build/libs/microsoft-defender-mcp-0.4.1-all.jar` and its `.sha256` file.
- **Checks only:** `./gradlew check` runs the kotest suite and enforces the JaCoCo coverage gate (90% line, 80% branch).
  The HTML report is in `build/reports/jacoco/test/html`.
- **JAR only:** `./gradlew shadowJar` skips the tests. Use it for local work, never for a release.

**Updating a dependency:** Gradle verifies every download against `gradle/verification-metadata.xml`, so refresh the
checksums after changing a version, and review the diff:

```bash
./gradlew --write-verification-metadata sha256 check shadowJar
```

This can miss the `.module` file of a BOM that is already in your Gradle cache. If CI then reports a missing checksum, compare
the file with Maven Central's published checksum and add the entry by hand.

**Releasing:** set the version in `build.gradle.kts` and `SERVER_VERSION`, then push a `vX.Y.Z` tag. The release workflow
runs the checks, builds and attests the JAR, and creates a **draft** release. Servers in the field install only
published releases, so review the draft before publishing it.

## Configure

Configuration comes from environment variables, so secrets never appear on a command line. See
[.env.example](.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET` | required (single tenant) | App registration credentials. For several tenants use `DEFENDER_TENANTS` instead (see [Multiple tenants](#multiple-tenants)) |
| `DEFENDER_TENANTS`, `DEFENDER_DEFAULT_TENANT` | unset | Named tenants, and the one used when a call names none |
| `DEFENDER_CLOUD` | `commercial` | `commercial`, `gcc`, `gcc-high`, `dod`. Sets the login host, API host and token scope together |
| `DEFENDER_REGION` | global | Regional endpoint (commercial cloud only): `us`, `eu`, `uk`, `au`, `swa`, `ina`, `aea` map to `https://<code>.api.security.microsoft.com`. Unset uses `https://api.security.microsoft.com` |
| `DEFENDER_ACCESS_LEVEL` | `read-only` | `read-only`, `write`, `destructive` |
| `DEFENDER_CONFIRMATION` | `elicit` | `elicit` (a human approves each state change) or `none` |
| `DEFENDER_MAX_ACTIONS_PER_HOUR` | `20` | State-changing calls allowed per rolling hour |
| `DEFENDER_MAX_CONTAINMENTS_PER_HOUR` | `5` | Isolations, restrictions and quarantines allowed per rolling hour (within the action budget) |
| `DEFENDER_PROTECTED_TAGS` | none | Comma-separated machine tags (e.g. `Tier0,DomainController`) whose devices containment actions refuse |
| `DEFENDER_MAX_CONCURRENT_REQUESTS` | `4` | Concurrent outbound API calls |
| `DEFENDER_TIMEOUT_MS` | `60000` | Per-request timeout |
| `DEFENDER_MAX_RESPONSE_BYTES` | `16777216` | Bytes read from one response (memory guard) |
| `DEFENDER_MAX_RESULT_CHARS` | `200000` | Characters one tool result may carry (context budget) |
| `DEFENDER_TOOLS` | all permitted | Comma-separated tool-name globs |
| `DEFENDER_MCP_AUTH_TOKEN` | unset | Bearer token for `--http`. Required, and at least 32 characters, off loopback |
| `DEFENDER_HTTP_ALLOWED_ORIGINS` | none | Browser origins allowed in `--http` mode |
| `DEFENDER_DISABLE_AUTO_UPDATE` | off | `1` reports a newer release but never installs it |
| `DEFENDER_DISABLE_UPDATE_CHECK` | off | `1` skips the release check entirely (no call to GitHub) |

### Multiple tenants

To serve several Defender tenants from one server, give each one a name and its own app registration.
Set `DEFENDER_TENANTS` instead of the three single-tenant variables:

```bash
DEFENDER_TENANTS=contoso,fabrikam-lab
DEFENDER_CONTOSO_TENANT_ID=…        DEFENDER_CONTOSO_CLIENT_ID=…        DEFENDER_CONTOSO_CLIENT_SECRET=…
DEFENDER_FABRIKAM_LAB_TENANT_ID=…   DEFENDER_FABRIKAM_LAB_CLIENT_ID=…   DEFENDER_FABRIKAM_LAB_CLIENT_SECRET=…
DEFENDER_FABRIKAM_LAB_REGION=eu     # optional per tenant: _CLOUD, _REGION, _ACCESS_LEVEL
DEFENDER_CONTOSO_ACCESS_LEVEL=read-only
```

- **Names:** 1-32 lowercase letters, digits or `-`, starting with a letter. In variable names the name is
  upper-cased and `-` becomes `_` (`fabrikam-lab` → `DEFENDER_FABRIKAM_LAB_…`).
- **Shared defaults:** `DEFENDER_CLOUD` and `DEFENDER_REGION` apply to every tenant that sets neither (a region only to
  commercial tenants). A tenant's `_ACCESS_LEVEL` can narrow the server-wide `DEFENDER_ACCESS_LEVEL` but never widen it.
  A tenant that asks for more is capped. The server says so in a startup warning and in `defender_server_info`'s
  `accessWarnings`, so set `DEFENDER_ACCESS_LEVEL` (or `--access`) as well.
- **The `tenant` argument:** every API tool gains a `tenant` argument listing the configured names. It is required
  unless `DEFENDER_DEFAULT_TENANT` names a default. Each result starts with `Tenant: <name>`, and approval prompts
  and audit lines name the tenant.
- **Isolation:** each tenant has its own API client (token cache, rate limits, concurrency) and its own page tokens,
  so a `page_token` from one tenant is meaningless to another. The hourly state-change budget is shared, because it
  exists to stop a runaway agent, whichever tenant it targets.
- **Mixing is refused:** setting `DEFENDER_TENANTS` together with `DEFENDER_TENANT_ID` / `CLIENT_ID` / `CLIENT_SECRET`
  is refused. The single-tenant variables keep working on their own, as one tenant named `default`.
- **`--check`:** checks every tenant concurrently and reports each by name.

Check the configuration (this acquires a Defender API token and a Microsoft Graph token per tenant, then exits):

```bash
java -jar build/libs/microsoft-defender-mcp-0.4.1-all.jar --check
```

## Run

```text
Usage: microsoft-defender-mcp [<options>]

  --stdio / --http             Transport (default --stdio)
  --host TEXT                  HTTP bind address (default 127.0.0.1)
  --port INT                   HTTP port (default 3074)
  --region [us|eu|uk|au|swa|ina|aea]   (single tenant only)
  --access [read-only|write|destructive]
  --no-confirm                 Skip human approval (unattended automation only)
  --max-actions-per-hour INT
  --tools TEXT                 Tool-name glob(s), repeatable
  --no-auto-update             Report new releases but never install them
  --no-update-check            Never contact GitHub for releases
  --check                      Validate configuration and exit
```

### Claude Desktop / Claude Code (stdio)

```json
{
  "mcpServers": {
    "defender": {
      "command": "java",
      "args": ["-jar", "C:/path/to/microsoft-defender-mcp-0.4.1-all.jar"],
      "env": {
        "DEFENDER_TENANT_ID": "…",
        "DEFENDER_CLIENT_ID": "…",
        "DEFENDER_CLIENT_SECRET": "…"
      }
    }
  }
}
```

### Streamable HTTP / SSE

```bash
DEFENDER_MCP_AUTH_TOKEN=$(openssl rand -hex 32) java -jar microsoft-defender-mcp-0.4.1-all.jar --http --port 3074
```

Streamable HTTP is served at `/mcp` and the legacy HTTP+SSE transport at `/sse`.
- **Idle sessions:** an `/mcp` session with no request for 30 minutes is closed. The client's next call gets a 404 and it
  has to initialize again. An open event stream does not count as activity.
- **Session cap:** at most 32 sessions are live. When the cap is reached, sessions that never initialized are closed first,
  then the least recently used one with no tool call in flight.

## Automatic updates

At startup the server checks this repository's latest GitHub release, in the background, so startup never waits on it.
With `--http` it checks again every 24 hours, or after an hour if GitHub gave no answer.
- **Installing:** when a newer release publishes `microsoft-defender-mcp-<version>-all.jar` with GitHub's SHA-256
  digest, the server downloads it, verifies the digest and that it really is this server, and replaces the running JAR.
  On Windows the running JAR is locked, so the verified file is staged and swapped in when the server exits.
- **Restart:** the new version runs after the next restart. Your MCP client gets a notification, and
  `defender_server_info` reports the update state, and when it was last checked, under `update`.
- **What it never does:** it never sends Defender credentials to GitHub, never downgrades, never installs prereleases,
  and only downloads from GitHub's own hosts.
- **What it can't protect against:** the digest comes from the same GitHub release as the JAR. Someone who takes over the
  repository or a maintainer's account could publish a release that passes every check and is installed automatically.
  If you can't accept that, turn off automatic installation and update by hand.
- **Opting out:** `DEFENDER_DISABLE_AUTO_UPDATE=1` (or `--no-auto-update`) keeps the notice but never installs.
  `DEFENDER_DISABLE_UPDATE_CHECK=1` (or `--no-update-check`) makes no GitHub call at all.

## Design notes

- **Coroutines** run all I/O. A `Semaphore` limits concurrency. Sliding-window limiters that suspend
  rather than block keep calls within Defender's quotas (100/min, 45/min for hunting, 2/min for package
  links). Token refresh is single-flight behind a `Mutex`. The triage tools use structured concurrency
  (`coroutineScope` + `async`) to fetch independent resources in parallel.
- **Paging** follows [Microsoft Graph paging](https://learn.microsoft.com/en-us/graph/paging). The first request of a
  listing uses `top`, `skip` and `filter`. Each later page is fetched by requesting `@odata.nextLink` verbatim, never by
  rebuilding it from `$skip`/`$skiptoken`. The link stays on the server: the model gets an opaque `page_token`
  (30-minute lifetime, bound to the tool and resource) and passes it back to continue. `max_pages` (1-10) follows
  several links in one call. A page trimmed to fit the output budget resumes at the exact next record. If the API
  rejects a page token with `DirectoryPageTokenNotFoundException`, the server re-reads the last successful page once,
  skips the records already returned and continues. If that also fails, it asks for the listing to be restarted.
- **Waiting for quota** is bounded. A read waits at most 75 seconds and a state-changing request at most 20. Beyond that
  the call fails, says nothing was sent, and says when to retry.
- **Retries:** a 429 is retried after `Retry-After`, up to a cap; if it is returned instead, the result says how long to
  wait. Transient 5xx errors and dropped connections are retried only for reads. Timeouts are never retried. A 401
  refreshes the token once. If a state-changing request may have been sent but got no clear answer, the result says the
  outcome is unknown and to check before repeating it.
