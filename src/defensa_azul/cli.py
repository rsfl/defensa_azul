from __future__ import annotations

import argparse
import json
from pathlib import Path

from .attacks import correlate_observed_recon, correlate_php_executable_uploads, correlate_runtime_attacks
from .discovery import suggest_policy
from .cis_local import index_path, load_index
from .event_store import JsonlEventStore
from .models import ActionProposal, AuditEvent
from .policy import SafetyGate
from .reporting import build_report, write_report
from .sensors import NORMALIZERS, read_jsonl
from .shirudo import normalize_shirudo_otlp
from .shirudo_php_denial import normalize_php_upload_denial
from .zeek_http import normalize_zeek_http


def _json_file(path: str) -> dict:
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def main() -> None:
    parser = argparse.ArgumentParser(prog="defensa-azul")
    parser.add_argument("--event-store", default="data/events.jsonl")
    commands = parser.add_subparsers(dest="command", required=True)

    append = commands.add_parser("append", help="Append a typed event from JSON")
    append.add_argument("event")

    verify = commands.add_parser("verify", help="Verify the JSONL hash chain")
    verify.set_defaults(command="verify")

    evaluate = commands.add_parser("evaluate", help="Evaluate and audit an action proposal")
    evaluate.add_argument("proposal")
    evaluate.add_argument("--policy", default="policies/global.json")

    report = commands.add_parser("report", help="Generate JSON and Markdown run reports")
    report.add_argument("run_id")
    report.add_argument("--output-dir", default="reports")

    suggest = commands.add_parser("suggest-policy", help="Draft an observe-only policy from endpoint discovery")
    suggest.add_argument("--run-id", required=True)
    suggest.add_argument("--target-id", required=True)
    suggest.add_argument("--output", help="Write the draft to a file for operator review")

    ingest = commands.add_parser("ingest", help="Normalize a sensor JSONL file into the audit store")
    ingest.add_argument("--sensor", choices=sorted(NORMALIZERS), required=True)
    ingest.add_argument("--input", required=True)
    ingest.add_argument("--run-id", required=True)

    ingest_shirudo = commands.add_parser(
        "ingest-shirudo", help="Normalize scoped Shirudo OTLP/HTTP JSON logs into observations"
    )
    ingest_shirudo.add_argument("--input", required=True, help="JSONL of OTLP log documents")
    ingest_shirudo.add_argument("--run-id", required=True)
    ingest_shirudo.add_argument("--target-map", required=True, help="JSON object mapping host.name to target_id")

    ingest_zeek = commands.add_parser(
        "ingest-zeek-http", help="Normalize Zeek HTTP JSON for one explicitly scoped target"
    )
    ingest_zeek.add_argument("--input", required=True)
    ingest_zeek.add_argument("--run-id", required=True)
    ingest_zeek.add_argument("--target-ip", required=True)
    ingest_zeek.add_argument("--target-id", required=True)

    ingest_php_denial = commands.add_parser(
        "ingest-shirudo-php-denials", help="Correlate Apache PHP EACCES with sampled Shirudo state"
    )
    ingest_php_denial.add_argument("--input", required=True, help="JSONL evidence bundles")
    ingest_php_denial.add_argument("--run-id", required=True)
    ingest_php_denial.add_argument("--target-id", required=True)

    correlate = commands.add_parser("correlate-attacks", help="Create deduplicated attack records")
    correlate.add_argument("run_id")
    correlate.add_argument("--window-seconds", type=int, default=300)

    args = parser.parse_args()
    store = JsonlEventStore(args.event_store)

    if args.command == "append":
        raw = _json_file(args.event)
        event = AuditEvent(**raw).to_dict()
        print(json.dumps(store.append(event), indent=2, sort_keys=True))
        return
    if args.command == "verify":
        issues = store.verify()
        print(json.dumps({"valid": not issues, "issues": issues}, indent=2))
        raise SystemExit(1 if issues else 0)
    if args.command == "evaluate":
        proposal = ActionProposal.from_dict(_json_file(args.proposal))
        proposal_event = AuditEvent(
            event_type="defense.proposal",
            actor={"type": "agent", "id": "response-planner"},
            payload=proposal.to_dict(),
            run_id=proposal.run_id,
            target_id=proposal.target_id,
            incident_id=proposal.incident_id,
            evidence_ids=proposal.evidence_ids,
            confidence=proposal.confidence,
        )
        store.append(proposal_event.to_dict())
        decision = SafetyGate.from_file(args.policy).evaluate(proposal)
        decision_event = AuditEvent(
            event_type="defense.decision",
            actor={"type": "policy-gate", "id": "safety-gate"},
            payload={"proposal_id": proposal.proposal_id, **decision.to_dict()},
            run_id=proposal.run_id,
            target_id=proposal.target_id,
            incident_id=proposal.incident_id,
            evidence_ids=proposal.evidence_ids,
        )
        appended = store.append(decision_event.to_dict())
        print(json.dumps(appended, indent=2, sort_keys=True))
        return
    if args.command == "report":
        generated = build_report(store.read(), args.run_id)
        paths = write_report(generated, args.output_dir)
        print(json.dumps({"json": str(paths[0]), "markdown": str(paths[1])}, indent=2))
        return
    if args.command == "suggest-policy":
        draft = suggest_policy(store.read_run(args.run_id), args.run_id, args.target_id,
                               load_index(index_path(store.path)))
        rendered = json.dumps(draft, indent=2, sort_keys=True) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
        return
    if args.command == "ingest":
        normalizer = NORMALIZERS[args.sensor]
        existing_ids = {event.get("event_id") for event in store.read()}
        appended = 0
        skipped = 0
        for record in read_jsonl(args.input):
            event = normalizer(record, args.run_id)
            if event["event_id"] in existing_ids:
                skipped += 1
                continue
            store.append(event)
            existing_ids.add(event["event_id"])
            appended += 1
        print(json.dumps({"appended": appended, "skipped_duplicates": skipped}, indent=2))
        return
    if args.command == "ingest-shirudo":
        target_map = _json_file(args.target_map)
        if not isinstance(target_map, dict) or not target_map or not all(
            isinstance(host, str) and host and isinstance(target, str) and target
            for host, target in target_map.items()
        ):
            raise ValueError("target-map must be a nonempty host.name-to-target_id JSON object")
        existing_ids = {event.get("event_id") for event in store.read()}
        appended = skipped = 0
        for document in read_jsonl(args.input):
            for event in normalize_shirudo_otlp(document, args.run_id, target_map):
                if event["event_id"] in existing_ids:
                    skipped += 1
                    continue
                store.append(event)
                existing_ids.add(event["event_id"])
                appended += 1
        print(json.dumps({"appended": appended, "skipped_duplicates": skipped}, indent=2))
        return
    if args.command == "ingest-zeek-http":
        existing_ids = {event.get("event_id") for event in store.read()}
        appended = skipped = out_of_scope = 0
        for record in read_jsonl(args.input):
            event = normalize_zeek_http(
                record, args.run_id, target_ip=args.target_ip, target_id=args.target_id
            )
            if event is None:
                out_of_scope += 1
                continue
            if event["event_id"] in existing_ids:
                skipped += 1
                continue
            store.append(event)
            existing_ids.add(event["event_id"])
            appended += 1
        print(json.dumps({"appended": appended, "skipped_duplicates": skipped, "out_of_scope": out_of_scope}, indent=2))
        return
    if args.command == "ingest-shirudo-php-denials":
        existing_ids = {event.get("event_id") for event in store.read()}
        appended = skipped = ignored = 0
        for evidence in read_jsonl(args.input):
            event = normalize_php_upload_denial(evidence, args.run_id, args.target_id)
            if event is None:
                ignored += 1
            elif event["event_id"] in existing_ids:
                skipped += 1
            else:
                store.append(event)
                existing_ids.add(event["event_id"])
                appended += 1
        print(json.dumps({"appended": appended, "skipped_duplicates": skipped, "ignored": ignored}, indent=2))
        return
    if args.command == "correlate-attacks":
        existing_ids = {event.get("event_id") for event in store.read()}
        events = list(store.read())
        attacks = [
            *correlate_runtime_attacks(events, args.run_id, window_seconds=args.window_seconds),
            *correlate_observed_recon(events, args.run_id, window_seconds=args.window_seconds),
            *correlate_php_executable_uploads(events, args.run_id),
        ]
        appended = 0
        skipped = 0
        for event in attacks:
            if event["event_id"] in existing_ids:
                skipped += 1
                continue
            store.append(event)
            existing_ids.add(event["event_id"])
            appended += 1
        print(json.dumps({"attacks_appended": appended, "skipped_duplicates": skipped}, indent=2))


if __name__ == "__main__":
    main()
