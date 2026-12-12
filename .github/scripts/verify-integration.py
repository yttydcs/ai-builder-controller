"""Check real-service evidence and skips in a full go test -json run."""

import json
import sys
from collections import defaultdict
from pathlib import Path


def verify(events):
    app = "github.com/ai-builder/controller/internal/app"
    pg_ready = "testkit: PostgreSQL schema ready"
    es_ready = "testkit: Elasticsearch endpoint ready"
    required = {
        (app, "TestAppPostgresResidentGrantsAndLabels"): {pg_ready},
        (app, "TestAppPostgresCaseCardRace"): {pg_ready},
        (app, "TestAppPostgresMyDelegation"): {pg_ready},
        (app, "TestAppPostgresProtocolDelivery"): {pg_ready},
        (app, "TestAppPostgresCaseAutomationWithoutMessaging"): {pg_ready},
        **{(app.removesuffix("app") + "kernel", name): set() for name in (
            "TestPGPublishLedger", "TestPGDryRun", "TestPGResourceRace",
            "TestPGTreeDecisions", "TestPGExpiredLeaseRetainsSlot", "TestPGDelegation",
        )},
        (app.removesuffix("app") + "api/kernelhttp", "TestPGMutation"): set(),
        (app, "TestAppPostgresControlHTTP"): {pg_ready},
        (app, "TestAppPostgresElasticsearchTables"): {pg_ready, es_ready},
        (app, "TestAppPostgresUpgradeAndRestart"): {pg_ready},
        (app, "TestAppPostgresCapabilitySwitchesAndLockLoss"): {pg_ready},
        (app, "TestAppPostgresElasticsearchMessageTableReference"): {pg_ready, es_ready},
        (app, "TestAppPostgresElasticsearchMessagingBatch"): {pg_ready, es_ready},
        (app, "TestNodeAccountAcknowledgementsThroughControllerHTTP"): {pg_ready},
        ("github.com/ai-builder/controller/internal/integration/controllerpeer", "TestClusterControllerPeer"): {pg_ready},
        ("github.com/ai-builder/controller/internal/capabilities/storage", "TestStorageDriversRejectLoopbackAtDial"): {pg_ready},
    }
    output = defaultdict(set)
    passed = set()
    skipped = set()
    failed = set()
    for event in events:
        if event.get("Action") == "fail":
            failed.add(event.get("Test") or event.get("Package", "build"))
        if not event.get("Test"):
            continue
        key = (event["Package"], event["Test"])
        match event["Action"]:
            case "pass":
                passed.add(key)
            case "skip":
                skipped.add(key)
            case "output" if key in required:
                line = event.get("Output", "")
                output[key].update(marker for marker in required[key] if marker in line)

    errors = [
        f"unexpected skipped test: {package}/{test}"
        for package, test in sorted(skipped)
    ]
    errors.extend(f"failed test or package: {entry}" for entry in sorted(failed))
    for key, markers in required.items():
        if key not in passed or not markers <= output[key]:
            errors.append(f"missing passing service evidence: {key[0]}/{key[1]}")
    return errors


if __name__ == "__main__":
    with Path(sys.argv[1]).open(encoding="utf-8-sig") as log:
        errors = verify(json.loads(line) for line in log if line.strip())
    if errors:
        sys.exit("\n".join(errors))
    print("PostgreSQL and PostgreSQL + Elasticsearch tests passed; no unexpected test skips.")
