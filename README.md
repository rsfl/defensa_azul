# Defensa Azul

![Defensa Azul — by Rod Soto, rodsoto.net](docs/assets/defensa-azul-logo.png)

Defensa Azul is an experimental defensive-agent control plane for monitoring authorized systems and evaluating bounded response proposals. It records hash-chained JSONL events, applies a fail-closed policy, exposes a restricted gateway, exports Splunk and Discord payloads, and generates JSON and Markdown reports.

The included sensor mappings, target actuator, historical knowledge and some event and skill identifiers come from an earlier capture-the-flag pilot. They are examples, not a general-purpose production integration; adapt and validate target mappings, detections, permissions and rollback for each environment. Most included targets start in observe mode; `win-dc01` retains a narrowly scoped isolated pilot policy in enforce mode, while its Windows firewall executor remains disabled.

The pilot policy defines the following actions:

- `suspend_process` for two hard-coded pilot containers. This pauses an exactly evidenced shell process for at most 15 seconds and schedules its resumption. It requires an explicitly enabled target policy.
- `windows_firewall_block` is defined by policy, but Windows enforcement is disabled until crash-safe, independent rollback has been implemented and tested.
- `linux_nftables_block` for declared Linux targets. This validates a source-scoped nftables block against the target policy and requires an exact rollback contract.
- `nginx_http_source_block` for an attributed, repeated web enumeration source. The target policy requires an exact private source allowlist, HTTP-only scope, a two-minute maximum, and matching automatic rollback. The default policy is observe-only with no allowed sources. The repository does not yet ship a production Nginx executor.

Active response is intentionally narrow. Defensa Azul does not expose a generic shell, does not execute arbitrary model output, and does not permanently modify targets by default.

## How the pieces work in a cloned lab

Defensa Azul starts in **observe mode**. A target agent or scoped log adapter sends an event with a target ID and event ID. Defensa records the evidence, correlates it into a finding and incident when a rule matches, and exports the audit trail to Splunk. A response proposal is a separate step: the target policy checks its scope, evidence, lifetime, and rollback before any executor may act. A finding, an allowed proposal, and an installed action are different outcomes.

```mermaid
flowchart LR
    W["Windows agent<br/>Security events; observe only"] --> I["Defensa ingestion<br/>target and event IDs"]
    L["Linux agent<br/>SSH auth; observe only"] --> I
    X["Scoped log adapters<br/>for example Zeek or web logs"] --> I
    I --> A["Hash-chained audit events"]
    A --> D["Detections and correlation"]
    D --> F["Finding + incident"]
    F --> S["Splunk + reports<br/>analyst review"]
    D --> P["Optional typed response proposal"]
    P --> G["Target policy gate"]
    G -->|observe or denied| R["Record recommendation<br/>no target action"]
    G -.->|only with a deployed executor| E["Bounded action + rollback<br/>pilot capability only here"]
    R --> S
    E --> A
```

| Target path | What a clone can use now | Action status |
|---|---|---|
| Windows host | Windows endpoint agent forwards events to Defensa. | Observe only. The firewall action contract exists, but the installer and agent reject blocking until independent rollback is validated. |
| Linux host | Linux agent forwards SSH authentication events; scoped adapters can ingest other supported logs. | Observe only. The `linux_nftables_block` policy gate validates a proposed rule and rollback contract, but this repository has no nftables executor. |
| Two named pilot containers | The original pilot supports a short `suspend_process` action under explicit target policy. | This is a narrow pilot capability, not a default for cloned targets. |

To adapt the lab, declare each target and its policy, deploy only the collectors needed for that target, confirm events and findings in observe mode, then separately validate any executor and rollback before enabling enforcement. See the [gateway](#gateway), [Windows agent](#windows-endpoint-agent), and [Linux action contract](#linux-defensive-actions) sections below. Splunk receives evidence; it does not install Defensa actions.

### Two ways a request could be stopped

| Path | When the decision happens | What this lab demonstrated |
|---|---|---|
| **Preloaded prevention (Shirudo)** | A signed policy already on the Linux target checks the attempted operation. A matching operation can be refused immediately, before a Defensa finding exists. | The CaseDrop off/on controls showed the tested PHP file write succeeded without `app-sandbox` and was refused with it loaded. The exact kernel decision latency was not measured. |
| **Response after a Defensa finding** | A target event reaches Defensa; a finding may lead to a typed proposal, policy decision, and a separately deployed executor with rollback. A newly installed rule can affect later requests. | This is the intended dynamic response path. The current Windows agent rejects blocking, and the repository has no Linux nftables executor. The CaseDrop run produced findings but no Defensa-installed action. |

For a fast attacker, a response installed after detection cannot undo an earlier login or request. Compare the target event, finding creation, policy decision, action installation, and first stopped request as separate timestamps. Keep source identity, target scope, and rollback checks even when reducing latency.

## Run locally

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m defensa_azul.cli append examples/event.json
PYTHONPATH=src python3 -m defensa_azul.cli verify
PYTHONPATH=src python3 -m defensa_azul.cli evaluate examples/proposal.json
PYTHONPATH=src python3 -m defensa_azul.cli report run-demo
```

The proposal evaluation command is expected to deny the example because `target-demo` is not declared.

Useful focused checks during development:

```bash
PYTHONPATH=src python3 -m unittest tests.test_policy -v
PYTHONPATH=src python3 -m py_compile src/defensa_azul/gateway.py src/defensa_azul/models.py src/defensa_azul/policy.py src/defensa_azul/splunk_exporter.py src/defensa_azul/worker.py
```

The full test suite currently expects a Linux-like runtime for modules that use `fcntl` and POSIX process signals.

## Shirudo and Defensa: what the lab showed

[Shirudo](https://github.com/shirudo-dev/shirudo) is a Linux security platform that uses signed BPF programs, called *upatches*, for runtime observation and narrowly scoped enforcement. In this lab, its `app-sandbox` upatch was the **enforcement layer**: it could refuse the PHP file write on the protected guest. Defensa Azul was the **monitoring and correlation layer**: it received evidence of the refused write, created a finding and incident, and sent those records to Splunk. [Shirudo's documentation](https://docs.shirudo.dev/) describes the platform and its target requirements.

Shirudo is one example of the broader Defensa Azul integration goal. Defensa should be adaptable to other defensive technologies through scoped adapters that preserve the source event, target identity, decision, and timestamps, then apply Defensa's policy and reporting workflow. The CaseDrop exercise validates the specific Shirudo and Apache monitoring path described below; it does not establish that other products are already integrated or that Defensa can control Shirudo's policy.

With Shirudo, the Linux target has a **separate enforcement path**. An operator loads Shirudo's signed policy before the request. If it refuses an operation, the application can log the failure; a scoped collector can pair that log with a policy-status sample and a target-effect check for Defensa. Defensa then records a monitoring finding. It does not load the Shirudo policy, and the finding is not the block itself.

```mermaid
flowchart LR
    Q["Request to Linux app"] --> T["Attempted target operation"]
    H["Shirudo signed policy<br/>loaded beforehand"] -->|independent enforcement| T
    T -->|refused operation| V["App error + target-effect check"]
    H -->|policy-status sample| C["Bounded collector"]
    V --> C
    C --> O["Defensa observation"]
    O --> F["Monitoring finding + incident"]
    F --> S["Audit trail + Splunk"]
```

This is the tested CaseDrop integration pattern, not a generic Shirudo control interface. The Shirudo host and signed policy must be set up separately; cloning Defensa alone provides neither. The [integration guide](docs/shirudo-integration.md) gives the adapter inputs and current evidence limits.

We tested CaseDrop, an intentionally unsafe PHP upload app, on an isolated Shirudo-protected Linux guest. The same controlled upload ran with Shirudo's signed `app-sandbox` policy **off → on → off → on**. The PHP marker executed in both off phases. In both on phases, the PHP write was refused, the destination file was absent, and Apache logged `Permission denied`. Benign text uploads worked in every phase. This was a CaseDrop test, **not** a test of either PHP2Shell CVE.

| Phase | `app-sandbox` | PHP result | Live Defensa finding |
|---|---|---|---|
| A | Off | Marker executed | None |
| B | On | Write denied; file absent | One |
| C | Off | Marker executed | None |
| D | On | Write denied; file absent | One |

| Component | What it did in the protected phases B and D |
|---|---|
| **Shirudo** | Its policy was loaded before the request and refused the tested PHP file write. The off/on controls support that narrow block conclusion. |
| **Defensa Azul** | A bounded collector sent the Apache error with a nearby Shirudo status sample and file-absence check to Defensa. Defensa created **two live monitoring findings and two incidents**. It did not install a response action. |
| **Splunk** | Indexed the Defensa records and later received the guest evidence. A correlation search returned **two rows**, one per protected upload attempt. Splunk displayed the finding and its supporting records; this search was not a separate Splunk alert. |

```mermaid
flowchart LR
    A["CaseDrop PHP upload"] --> B["PHP file write"]
    S["Shirudo app-sandbox<br/>loaded before request"] -->|refuses protected write| B
    B -->|EACCES; file absent| C["Apache error + target check"]
    C --> D["Collector adds Shirudo status sample"]
    S -->|status sample| D
    D --> E["Defensa observation"]
    E --> F["Defensa finding + incident"]
    S -->|verified control summary| G["Splunk: guest evidence<br/>historical backfill"]
    C --> G
    E --> H["Splunk: Defensa records"]
    F --> H
    G --> I["Splunk correlation search<br/>B and D returned"]
    H --> I
```

This diagram is the **protected request path**. The guest evidence and Defensa records were later replayed into a separate Splunk instance for the screenshots below: **42 preserved events** total. In the original run, the 36 guest records were indexed as historical backfill; the six Defensa records came from the live observation and finding path. Replay `_indextime` cannot measure the original detection or analyst-delivery delay. The two findings were created **18.5 and 10.2 seconds** after their respective Apache errors; the original Splunk index times were **33.1 and 45.1 seconds** after those errors.

**Attribution limit:** Shirudo does produce status and `kernel-obs` telemetry, but this build did not emit a native record for each denied PHP write. Defensa's finding therefore says `correlated_not_native`: Apache `EACCES`, a nearby loaded-policy sample, and file absence support the conclusion, while the off/on controls supply the stronger target-effect test. The [integration guide](docs/shirudo-integration.md) explains the separate OTLP adapter, which has unit tests but has not been validated against a live target, and the bounded PHP error adapter used here. Neither adapter is a durable production collector yet.

### Splunk Search evidence

These are actual Search screenshots from the separate replay instance. Each query is included under `docs/splunk/` so the view can be reproduced after importing the historical events.

![Splunk search with two correlated protected phases](docs/assets/splunk-shirudo-three-layer.png)

*The [three-layer search](docs/splunk/shirudo-three-layer.spl) returns protected phases B and D. Each row represents **one upload attempt**. The three `1` values mean one verified loaded-policy control summary, one Apache `move_uploaded_file` permission-denied line, and one Defensa finding for that attempt. They are supporting records, not three separate detections. `defensa_event_id` identifies the finding.*

![Splunk search with individual Shirudo guest and Defensa events](docs/assets/splunk-shirudo-event-timeline.png)

*The [event timeline search](docs/splunk/shirudo-event-timeline.spl) expands phase B. The verified guest control summary and Apache error were backfilled. Defensa's observation and finding were created live in the original run; `created_utc` shows those later creation times. Shirudo's policy was loaded before the request, and Defensa monitored the refused write. Splunk displays the evidence together; it did not install a block.*

![Splunk search showing guest policy summaries and original Apache messages](docs/assets/splunk-shirudo-guest-messages.png)

*The [guest-message search](docs/splunk/shirudo-guest-messages.spl) shows the off/on/off/on control summaries and the two original Apache PHP warnings. The summaries are verified lab records derived from guest evidence; the warnings are application log lines. Shirudo also exports status and `kernel-obs` maps, but these six rows are **not native Shirudo per-denial audit messages**. The Defensa finding therefore says `correlated_not_native`. See the [integration guide](docs/shirudo-integration.md) for the adapter and evidence limits.*

## Gateway

Set distinct long random tokens through a secret manager and bind to loopback by default. The operator token can read reports and submit proposals. Endpoint tokens can ingest events and read the action queue; they cannot submit proposals or create policy decisions. For per-target identity, configure `DEFENSA_ENDPOINT_TOKENS_FILE` with a private JSON file mapping target IDs to unique tokens of at least 32 characters. This disables the legacy shared endpoint token, and each endpoint can only report events and poll actions for its own target ID. Store the file outside the repository and mount it read-only when using Compose.

Existing installations must generate a new endpoint token, configure it on the gateway as `DEFENSA_ENDPOINT_TOKEN`, and update the forwarder and Windows agents to use that token. Keep the operator token off endpoint hosts. These credentials travel as bearer tokens: use HTTPS or a trusted encrypted tunnel between hosts.

The shared token remains available for existing installations. New installations should use the target-bound file. Example file content (replace every placeholder with a unique random secret):

```json
{"linux-host01":"replace-with-at-least-32-random-characters","win-client01":"replace-with-another-32-random-characters"}
```

```bash
export DEFENSA_GATEWAY_TOKEN='replace-through-a-secret-manager'
export DEFENSA_ENDPOINT_TOKEN='replace-with-a-different-secret'
PYTHONPATH=src python3 -m defensa_azul.gateway
```

Endpoints:

- `GET /health` — unauthenticated liveness only.
- `GET /v1/events?run_id=...` — authenticated audit events.
- `GET /v1/actions?run_id=...&target_id=...&action_type=...` — authenticated pending action queue for endpoint agents.
- `GET /v1/report?run_id=...` — authenticated generated report.
- `POST /v1/events` — restricted to endpoint heartbeat, discovery, Linux/Windows event, action-result and rollback events. Proposals and policy decisions cannot be submitted through this endpoint.
- `POST /v1/proposals` — authenticated proposal creation and policy evaluation; never executes an action.

OpenCode uses `.opencode/tools/defensa.ts` and the skills under `.opencode/skills/`. Set `DEFENSA_GATEWAY_URL` and `DEFENSA_GATEWAY_TOKEN` in the local OpenCode environment. Do not make the gateway public; use WireGuard/Tailscale or an SSH tunnel to the cloud provider and keep it bound to a private interface.

The skill set covers target onboarding, detection triage, evidence and exploit analysis, response planning, safety review, incident reporting, and reviewed knowledge curation. Skill identifiers retain their original `ctf-` prefix for compatibility; their workflows are written for general authorized defensive operations. Third-party provenance is recorded in `THIRD_PARTY_NOTICES.md`.

## Endpoint discovery and policy drafts

The Linux and Windows agents report a small, bounded set of OS and collection capabilities as `defense.endpoint.discovery` events. They do not scan the network or send hostnames, addresses, accounts, or secrets as part of discovery. The gateway automatically records an evidence-linked `defense.policy.candidate` with an observe-only draft and no allowed actions. The `endpoint-discovery` skill guides an operator through reviewing it. Recreate a draft from stored evidence with:

```bash
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/events.jsonl suggest-policy --run-id <run-id> --target-id <target-id> --output policy-draft.json
```

The draft cites its source event, starts in `observe` mode, and contains no allowed actions. Review endpoint ownership and the proposed controls before adding the target to a policy. Discovery reports are self-reported facts, not authorization for enforcement.

When a reported OS exactly matches the small [CIS benchmark metadata catalog](src/defensa_azul/benchmarks.py), the draft includes the host's benchmark title, version, source URL, and `not_assessed` status. Windows 11 Enterprise matches only when endpoint discovery explicitly reports the Enterprise edition. The NGINX service profile adds its own benchmark reference where relevant. An optional local index, built from operator-supplied CIS PDFs, adds a few version-verified control IDs and short check summaries to discovery drafts and response proposals. The analyst receives these as review questions. This is per-host grounding, **not model training or a CIS assessment**. No PDFs, verbatim benchmark control text, host check results, or remediation instructions are bundled. An actual host assessment is needed before a CIS check can become a host-specific remediation finding; the benchmark index never enables enforcement. See the [CIS Benchmark FAQ](https://www.cisecurity.org/cis-benchmarks/cis-benchmarks-faq) for available formats.

To build the local index, install `pypdf` in the Python environment used for this one-time import and run from the repository root:

```powershell
New-Item -ItemType Directory -Force data | Out-Null
python scripts/build-cis-control-index.py --downloads "$env:USERPROFILE\Downloads" --output data/cis-control-index.json
```

Defensa Azul loads `cis-control-index.json` beside its event store, or from `DEFENSA_CIS_INDEX` when set. The generated index and downloaded PDFs stay local and are excluded from Git. The importer verifies the PDF title, version, and selected control pages, and records its SHA-256 fingerprint; a mismatched or missing file is not used. Current selected checks cover Ubuntu 22.04/24.04 host firewall settings, Windows 11 Enterprise/Server 2022 Domain firewall settings, and NGINX access logs, IP access controls, and rate limits. These are baseline review checks. For example, an Ubuntu UFW setting does not validate a temporary nftables response, and the NGINX IP access recommendation does not authorize a source block. Assessment exports are still needed to say whether a host passes or fails any check.

The local Windows lab host currently reports Windows 11 Pro. The provided Windows 11 Enterprise PDF does not match that edition, so the dashboard leaves the host unmatched. A Windows 11 Pro benchmark PDF would be needed for exact local control references on that host.

### CIS-guided autonomy

Defensa Azul uses matching CIS Benchmark controls to drive a higher level of autonomy in host policy and response planning. Discovery selects the exact OS, edition, and service profile; the local index supplies relevant control IDs and checks; the planner records those references with its proposal. For example, a web scan can bring NGINX access logging, IP access rules, and rate-limit checks into the review. An Ubuntu host can bring host firewall checks into a port-scan review. This helps the agents choose what to inspect and explain why they proposed a response.

The three response tiers below decide what happens next. The local target policy and safety gate must still authorize each action, and tier 2 requires a separate agent decision. CIS guidance by itself cannot block a source, change a host setting, or claim that a host passes or fails a benchmark. Assessment results are needed for compliance findings and host-specific remediation.

## Three response tiers

| Tier | Trigger | Outcome |
| --- | --- | --- |
| 1 — automatic by policy | One attributed source crosses the web enumeration threshold. | The rules worker emits a source-specific proposal and the existing safety gate decides whether it is allowed. An installed target executor must verify the block and rollback before reporting success. |
| 2 — second agent plus policy | Multiple attributed sources form a coordinated web swarm. | A separate adjudicator checks each source finding against its stored HTTP observations. Only verified sources receive individual proposals; every proposal still passes the safety gate. A blanket swarm block is never proposed. |
| 3 — monitor and alert | Attribution, threshold, or policy conditions do not support a block. | The rules worker records a monitor-only disposition. It installs no block. |

The response planner includes a [CIS NGINX Benchmark](https://www.cisecurity.org/benchmark/nginx) review pointer and the public [CIS Controls v8.1](https://www.cisecurity.org/controls/cis-controls-navigator) application-layer filtering or server-firewall control reference when relevant. When discovery identifies an exact Ubuntu, Windows 11 Enterprise, or Windows Server version, the matching host benchmark reference is included in analyst context and proposal guidance. If the local PDF index is present, the relevant unassessed control IDs and check summaries are included too. These references explain possible baseline checks; they do not prove host compliance or authorize enforcement. The target allowlist, source evidence, expiry, independent adjudication for tier 2, and rollback determine whether a block may proceed. The local Docker lab proved HTTP 200 → 403 → 200 for one source and a two-source swarm; production Nginx enforcement is not bundled.

## Operator dashboard

The read-only standalone dashboard now has an **Autonomy Tracker** with automatic blocks, agent-plus-policy blocks, review/monitor items, a block-mix chart, and a recent-blocks table. The table shows source IP, target, decision path, verification, and whether a rollback was recorded; each row links to its incident evidence. It also shows discovered hosts, target policies, risk signals, the matched CIS benchmark, and the number of local checks available for review on each host. A benchmark match is explicitly marked **Not assessed**. Risk signals are audit events, not confirmed vulnerabilities; lab simulations are labeled. The summary API omits raw evidence and action resources. The **Evidence log** link opens an authenticated event index and offers the complete original JSONL audit file, which may contain sensitive records. Start the dashboard on loopback with a distinct 32-character-or-longer password:

![Defensa Azul Autonomy Tracker showing the block decision chart in the local lab](docs/assets/dashboard-autonomy-mobile.jpg)

*Disposable local lab, mobile layout: four verified temporary blocks, split between automatic policy and agent-plus-policy decisions.*

![Defensa Azul recent blocks table showing source, host, and decision path](docs/assets/dashboard-autonomy-blocks-mobile.jpg)

*The same lab run shows each block's source, target, and decision path. All four temporary blocks were later rolled back; the dashboard's Access and Evidence columns are available by scrolling the table horizontally.*

![Defensa Azul evidence log with verified audit chain](docs/assets/dashboard-evidence-log.png)

*The authenticated evidence page lists recent event headers, reports audit-chain integrity, and links to the complete original JSONL file. The example contains lab data.*

```bash
export DEFENSA_DASHBOARD_TOKEN='<random-secret-from-your-secret-manager>'
PYTHONPATH=src python3 -m defensa_azul.dashboard --event-store data/events.jsonl --policy policies/global.json
```

Open `http://127.0.0.1:18081/` and sign in as `operator` with that password. Use an encrypted tunnel if viewing it from another host; Basic authentication requires a trusted transport. The current implementation reads the local JSONL file for each refresh, so large deployments need an indexed store before using it as a continuous production dashboard.

## Run modes: standalone or SIEMulator

Defensa Azul always writes its local hash-chained JSONL audit log. SIEMulator receives optional redacted copies through Splunk HEC. The separate Splunk app adds a dedicated index and Splunk dashboard; it does not replace HEC configuration, run Defensa policies, or take response actions.

| Mode | What runs | Splunk destination |
| --- | --- | --- |
| Standalone | Gateway, rule-based worker, and Defensa operator dashboard | None |
| SIEMulator via configuration | Standalone stack plus the optional HEC exporter | Existing SIEMulator `main` index; no Defensa Splunk app required |
| SIEMulator with the separate Splunk app | Same HEC exporter, plus the separately installed Splunk app | Dedicated `defense` index and Splunk Operations dashboard |

### 1. Standalone

From the Defensa Azul repository, create a local `.env`, set long and distinct gateway and dashboard tokens, then start the core services. `DEFENSA_ANALYSIS_MODE=rules` runs local detection, correlation, and the three-tier response planner without an OpenAI key. Set it to `openai` and provide `OPENAI_API_KEY` for optional model analysis. The `response` and `notifications` Compose profiles remain optional.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
# Set DEFENSA_GATEWAY_TOKEN and DEFENSA_DASHBOARD_TOKEN to different random values of at least 32 characters.
```

After saving `.env`:

```powershell
docker compose up -d --build
docker compose ps
```

Open `http://127.0.0.1:18081/` and sign in as `operator` with the dashboard token. The dashboard's Evidence log link exposes the original JSONL only to authenticated operators. If Splunk is unavailable, the gateway, worker, dashboard, and local evidence store still operate.

### 2. SIEMulator via configuration (no Splunk app)

Start the separate [SIEMulator](https://github.com/rsfl/splunk-mcp-llm-siemulator) stack. In Defensa Azul's local `.env`, set `SPLUNK_HEC_URL=http://host.docker.internal:8088`, `SPLUNK_HEC_TOKEN` to SIEMulator's HEC token, and `SPLUNK_HEC_INDEX=main` (or another existing index that the token can write to). Then start the exporter profile:

```powershell
docker compose --profile splunk up -d --build
docker compose ps
docker compose logs --tail=50 splunk-exporter
```

In SIEMulator's Splunk Search, verify `index=main sourcetype=defensa:json | eval event_type=mvindex(event_type,0) | stats count by event_type`. This mode needs no Defensa Splunk app. The exporter retries failed deliveries and resumes from its checkpoint after SIEMulator returns; it does not block local detection.

### 3. SIEMulator with the separate Splunk app

Install **Defensa Azul for Splunk** from its separate [repository](https://github.com/rsfl/defensa_azul_splk). In the local review workspace it is the sibling `defensa-azul-splunk-app` checkout. These commands run from the Splunk app repository root:

```powershell
docker exec security-range-splunk mkdir -p /opt/splunk/etc/apps/defensa_azul
docker cp .\defensa_azul\. security-range-splunk:/opt/splunk/etc/apps/defensa_azul
docker restart security-range-splunk
docker exec security-range-splunk /opt/splunk/bin/splunk btool indexes list defense
```

Back in the Defensa Azul repository, set `SPLUNK_HEC_TOKEN` in the local `.env` to the same SIEMulator token. The overlay selects the app's `defense` index, so that token must be allowed to write to it. Then run:

```powershell
docker compose -f compose.yaml -f compose.siemulator.yaml --profile siemulator up -d --build
docker compose -f compose.yaml -f compose.siemulator.yaml --profile siemulator ps
```

In Splunk Search, verify `index=defense sourcetype=defensa:json | eval event_type=mvindex(event_type,0) | stats count by event_type`, then open **Defensa Azul → Operations**. The overlay targets `http://host.docker.internal:8088` by default; change `SIEMULATOR_HEC_URL` if your SIEMulator address differs. The current source type is `defensa:json`; the separate app also recognizes historical `ctf:defense:json` events. Keep credentials in local runtime configuration, not either repository.

The local launcher creates that tunnel and selects the restricted agent:

```bash
./scripts/run_defensa_opencode.sh
```

For a persistent local terminal workspace, launch the named HerdR session and run the OpenCode launcher in one of its panes:

```bash
./scripts/run_defensa_herdr.sh
```

## Windows endpoint agent

The Windows endpoint agent lives in `deploy/windows-agent/`.

Observe mode is the only available mode. The installer prompts for the endpoint token without putting it in a scheduled-task command line and restricts the installation directory and token file to SYSTEM and Administrators. Run the installer as an administrator over a trusted connection:

```powershell
.\install-defensa-windows-agent.ps1 `
  -GatewayUrl "http://<gateway-host>:18080" `
  -RunId "defended-live" `
  -TargetId "win-dc01" `
  -PollSeconds 10
```

The installer and agent reject `-EnableBlocking` rather than risk leaving a firewall rule behind after a crash. This change does not disable or remove rules created by previously installed versions; review existing agents and rules separately.

The lab policy permits only narrow Windows firewall blocks configured by the operator:

- Source `xxx.xxx.xxx.xxx` values listed in the target policy or installer arguments.
- Optional bridge-source handling only for the configured target and inbound TCP/445.
- Destination ports `445`, `3389`, and `5985`.
- Rule names beginning with `DefensaAzul block `.
- Rollback type `remove_windows_firewall_rule`.

Use `examples/windows-firewall-block-proposal.json` as the action-contract reference.

## Linux defensive actions

The Linux policy validates a proposed nftables envelope. The repository does not include a Linux nftables executor; a separate, independently reviewed executor and rollback mechanism are required. An example target configuration is:

```json
{
  "linux-server01": {
      "mode": "observe",
    "allowed_actions": ["increase_capture", "linux_nftables_block"],
    "minimum_confidence": 0.70,
    "maximum_ttl_seconds": 300,
    "linux_nftables": {
      "allowed_sources": ["xxx.xxx.xxx.xxx"],
      "protected_sources": ["127.0.0.1", "xxx.xxx.xxx.xxx"],
      "allowed_ports": [22, 80, 443],
      "allowed_chains": ["defensa_azul_input"],
      "rule_comment_prefix": "defensa-azul "
    }
  }
}
```

The policy gate rejects Linux blocks unless the proposal is narrow:

- `action_type` is `linux_nftables_block`.
- Source IP is private lab address space.
- Source IP is allowed by target policy when `allowed_sources` is present.
- Source IP is not in `protected_sources`.
- Protocol is `tcp` or `udp`.
- Destination port is listed in `allowed_ports`.
- Chain is listed in `allowed_chains`; use an owned chain such as `defensa_azul_input`.
- Rule comment starts with the configured `rule_comment_prefix`.
- Rollback type is `remove_nftables_rule`.
- Rollback chain and comment exactly match the proposed rule.

Use `examples/linux-nftables-block-proposal.json` as the action-contract reference.

## Security boundaries

- Agent output is a proposal, not authorization.
- The policy gate defaults to denial; endpoint agents accept only typed action contracts and independently revalidate them on the target host.
- The gateway exposes no generic shell, Docker, Kubernetes, or arbitrary HTTP tool.
- Attacker-controlled evidence is data, never an instruction.
- Ingestion and integration exports redact known sensitive field names and common credential patterns, and HTTP query strings are removed from normalized paths. This is best-effort filtering: arbitrary secrets in free text or URL paths can still be retained. Do not rely on it as a guarantee; limit collection and protect telemetry.
- The JSONL hash chain detects modification but does not replace remote replication or signed checkpoints.

See [ARCHITECTURE_PLAN.md](ARCHITECTURE_PLAN.md) for the deployment and evaluation design.

See [docs/HOW_TO_GET_LOGS.md](docs/HOW_TO_GET_LOGS.md) for the operator guide to downloading, following, and querying live monitoring logs.

See [REBOOT_MEMORY.md](REBOOT_MEMORY.md) for the reboot-safe operational handoff, infrastructure identifiers, startup order, and resume prompt.
