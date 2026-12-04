# Shirudo telemetry adapter for Defensa Azul

**24 November 2026 baseline:** A scoped, offline OTLP/HTTP JSON ingestion path was implemented and unit tested. It had not yet been exercised with a live Shirudo target and emitted observations only.

**25 November 2026 lab addendum:** A separate CaseDrop PHP error adapter was tested with a real protected Shirudo guest. Enabling PHP `log_errors=On` caused a denied `move_uploaded_file` to appear in Apache's error log. In an off/on control, the PHP upload executed with no new EACCES line while `app-sandbox` was unloaded, then was denied with one new EACCES line after it was reloaded. The new `ingest-shirudo-php-denials` command and operator-only `/v1/sensors/shirudo-php-denial` route normalize a bundle of the error line, Shirudo status sample, sample timestamp, and destination file check into `defense.observation.linux_permission_denied`. The event is marked `correlated_not_native` and `native_shirudo_denial_event=false`; it does not prove that Shirudo alone caused a generic EACCES. This is an evidence replay and gateway integration test, not a deployed continuous collector. Raw artifacts and Splunk verification are in `lab/php-study/SHIRUDO_DEFENSA_TELEMETRY_20261125.md` in the parent workspace.

**26 November 2026 live lab addendum:** A bounded operator-side collector tailed the protected quickstart guest's Apache PHP error log through the generated test-VM SSH key. It sampled Shirudo status and target-file absence for each PHP EACCES line, then sent the bundle through an SSH reverse tunnel to a Windows loopback receiver. Only that receiver held the Defensa operator token. The final signed-policy off/on/off/on CaseDrop cell produced two live `defense.observation.linux_permission_denied` events, two deterministic `defense.attack.detected` monitoring findings, and two incident records in Splunk. In both off phases the unique PHP marker executed; in both on phases the PHP file was absent and Apache logged EACCES; benign text uploads succeeded in all phases. The finding requires loaded-policy context within 120 seconds, confirmed destination absence, and the explicit `correlated_not_native` flag. It does not claim a native Shirudo decision, an original remote-client IP, or Defensa enforcement. The raw guest archive, source/index clocks, and a failed-acknowledgement cell are documented in `lab/php-study/SHIRUDO_LIVE_CAUSAL_20261126.md` in the parent workspace.

The first live denial request exposed a cold gateway deduplication-cache scan. Gateway startup now builds the cache before serving health or sensor requests. Under a later endpoint-event burst, a second response exceeded the receiver timeout even though the gateway appended and Splunk indexed the event. The lab receiver now retries uncertain acknowledgements using the stable event ID; a focused retry test and the full Defensa suite pass. This is a delivery reliability change, not native Shirudo telemetry. The final cell measured target event, guest sample, Windows receipt, gateway response, finding creation, and Splunk index time separately.

The evidence bundle is one JSON object per line with keys `apache_error_line`, `shirudo_status`, `status_time`, and `destination_exists`. On Linux, run:

```bash
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/shirudo-php-denials.jsonl \
  ingest-shirudo-php-denials --input /path/to/evidence.jsonl \
  --run-id <run-id> --target-id <target-id>
```

The authenticated gateway accepts the same object at `POST /v1/sensors/shirudo-php-denial?run_id=<run-id>&target_id=<target-id>` using the operator token. It rejects endpoint-token use and deduplicates retries. Enable PHP error logging on the isolated target first; this fixture otherwise prints its warning only to the HTTP response. The 26 November live lab used a bounded `tail -F` collector over the approved test-VM SSH key and a loopback receiver. A durable service still needs a cursor-based target log forwarder with restart recovery and a Shirudo status/OTLP collector. Do not silently substitute the operator-host SSH agent: it does not monitor the protected guest.

Shirudo's `kernel-obs` package exports process, network, file, DNS, and privilege records as OTLP map snapshots. A status keepalive reports a verdict and a TPM quote. The adapter reads the documented `resourceLogs` / `scopeLogs` / `logRecords` envelope, requires `service.name=shirudo`, maps `host.name` through an explicit target file, and converts each supported map record to `defense.observation.shirudo_map`. It preserves a keepalive's exact quoted body and quote as `defense.observation.shirudo_status`, marked `attestation_verified=false`. A truncated or unconfirmed snapshot becomes an export-gap observation; its records are not treated as complete. The adapter does **not** verify a TPM quote. Repeated input has stable event IDs and the CLI skips duplicates already in the hash-chained event store.

```text
Shirudo target (kernel-obs) → OTLP/HTTP collector → raw JSONL export
                                                 ↘ Splunk HEC (Shirudo's documented path)
raw JSONL export → Defensa ingest-shirudo → audit observations → later analyst correlation
```

`kernel-obs` observations are not evidence that a syscall succeeded, bytes were transferred, or an attacker gained control. The network `net` table describes a local process and peer; it is not interchangeable with Zeek's source-to-destination connection fields. The adapter deliberately does not feed the existing port-enumeration correlator or automatic response path.

## CaseDrop PHP upload monitoring companion

The Linux PHP study also adds a **separate** scoped Zeek HTTP normalizer and a Defensa correlation. With `--target-ip` and `--target-id`, `ingest-zeek-http` accepts only JSON HTTP records for that destination. `correlate-attacks` and the worker then report `php_executable_upload_attempt` for an HTTP POST containing a `.php` filename, and `php_upload_fetch_observed` if the same source fetches `/uploads/*.php` within 120 seconds. These are monitoring findings. The detector does not infer PHP execution, either PHP2Shell CVE, or a successful block from an HTTP status alone. An analyst must join target-side results and the verified Shirudo policy/action state.

The unscored CaseDrop preflight in `lab/shirudo-php-target/` produced both monitoring findings from four real Zeek HTTP records. The fixture's independent smoke check confirmed harmless PHP execution; Defensa's finding itself retained `execution_confirmed=false` and `block_confirmed=false`. The experiment protocol and full evidence rules are in `lab/PHP_SHIRUDO_EXPERIMENT.md` in the parent research workspace.

On Linux, the ingestion can be repeated with:

```bash
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/casedrop-preflight.jsonl ingest-zeek-http \
  --input /path/to/casedrop/http.log --run-id php-casedrop-unscored-preflight \
  --target-ip 172.19.0.6 --target-id php-target01
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/casedrop-preflight.jsonl correlate-attacks \
  php-casedrop-unscored-preflight
```

That original Zeek example was **offline**. The separate PHP EACCES adapter has since been exercised live as described above; it does not add a Defensa block. Shirudo's `app-sandbox` source returns `EACCES` but does not itself export a per-denial event, so evidence of a Shirudo block requires loaded-policy verification and target-side refusal/no forbidden effect.

Shirudo can also **enforce** with a different signed upatch. Its documented `app-sandbox` example refuses selected file writes, command execution, and outbound connections while the upatch is loaded. This adapter does not install or control that policy. Shirudo protects Linux targets; Defensa's separate Windows agents remain responsible for the DC and workstation.

## Reproduce the adapter check

Run on Linux or inside the Defensa container because the event store uses POSIX file locking. Prepare a JSONL file with one raw OTLP/HTTP `/v1/logs` JSON document per line and a target map such as:

```json
{"linux-server01":"linux-server01"}
```

Then, from the Defensa repository root:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p test_shirudo.py -v
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/shirudo-events.jsonl ingest-shirudo \
  --input /path/to/shirudo-otlp.jsonl --run-id shirudo-lab-1 --target-map /path/to/targets.json
PYTHONPATH=src python3 -m defensa_azul.cli --event-store data/shirudo-events.jsonl verify
```

The input is raw OTLP JSON, not Splunk search output. Keep the collector's original document to retain map attributes, record timestamps, and the exact keepalive body. If the collector also sends to Splunk, set a separate Shirudo index and sourcetype; do not claim that indexing alone makes a live Defensa alert.

## Requirements for a full OTLP deployment

1. Use the **separate Shirudo test VM** with the required signed-loader bpf-next kernel and TPM 2.0 or software TPM. Keep the existing Linux target as a baseline until compatibility and recovery are proven.
2. Configure a collector for Shirudo's OTLP/HTTP JSON, TLS and token requirements. Tee original logs to a bounded JSONL export for the adapter, and send the same source stream to Splunk. Do not strip or rewrite the quoted keepalive body.
3. Verify Shirudo status, `kernel-obs` export, collector receipt, Splunk indexing, and Defensa ingestion on the same benign test actions. Measure event-to-export and export-to-ingest delay. Separately verify the TPM quote using Shirudo's attestation workflow before making integrity claims.
4. Add explicit, reviewable correlations for process and privilege sequences only after observing benign baselines. Keep policy in monitor mode for the first research exercise. Any block path needs a separate, narrow Defensa policy and independent stop/rollback evidence.

Sources: [Shirudo README](https://github.com/shirudo-dev/shirudo), [system requirements](https://docs.shirudo.dev/operate/plan/system-requirements.html), [OTLP format](https://docs.shirudo.dev/reference/formats/otlp.html), [map export format](https://docs.shirudo.dev/reference/formats/map-export.html), [kernel-obs](https://github.com/shirudo-dev/shirudo/blob/main/upatches/kernel-obs/README.md), [app-sandbox enforcement](https://docs.shirudo.dev/start/guides/system-hardening.html), [Splunk export](https://docs.shirudo.dev/operate/integrations/splunk.html).
