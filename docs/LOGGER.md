# QTRACE Logger SDK 1.0.0

These are the public logger sources. A configured SDK download from your signed-in client portal is bound to the portal shown in its private qtrace.config.json.
It includes Python 3.9+ and JavaScript (Node.js 18+) loggers with no third-party dependencies.
They record only messages your application explicitly sends. No device, keyboard, location, browser-history, personnel or background data is collected automatically.

## Protect the credential

qtrace.config.json contains a secret ingest-only collector credential. Keep it on a server or trusted tool, out of source control and public web folders. It expires after 30 days and can be revoked in QTRACE > Analyst Workbench > Logger SDK. It can append permitted log events only; it cannot read records, change rules, or enter another account, Gateway or agency. Use a backend proxy for browser apps. Do not embed this credential in public browser JavaScript.

## Python

Extract the ZIP and run from its root:

    import sys
    sys.path.insert(0, "python")
    from qtrace_logger import QTraceLogger, load_portal_config, collector_transport
    config = load_portal_config()
    with open("events.ndjson", "a", encoding="utf-8") as file:
        logger = QTraceLogger("my-service", service="api", stream=file,
                             transport=collector_transport(config))
        logger.info("Request completed", {"duration_ms": 42})
        receipt = logger.flush(confirm_non_sensitive=True)
        print(receipt)
        print("View in:", config["portal_url"])

For standard logging, explicitly attach QTraceHandler(logger) to your application's logging.Logger.
QTRACE_COLLECTOR_TOKEN can override the downloaded token from an environment variable.
Instances are intended for one application thread; use separate instances or your own lock for concurrent threads.

## JavaScript / Node.js 18+

    import { QTraceLogger, loadPortalConfig, createCollectorTransport }
      from "./javascript/qtrace-logger.mjs";
    const config = await loadPortalConfig();
    const logger = new QTraceLogger({
      source: "my-service", service: "api",
      transport: createCollectorTransport(config)
    });
    logger.info("Request completed", { duration_ms: 42 });
    console.log(await logger.flush({ confirmNonSensitive: true }));
    console.log("View in:", config.portal_url);

An optional sink(event) writes each redacted event wherever your application chooses.
logger.toNDJSON() exports buffered records; logger.drain() returns and clears them.

## Viewing and retrieval

Successful submissions appear in Security Operations > Event Explorer and Analyst Workbench > Discover of the configured portal. Refresh its stored snapshot, search by source, host, severity, time or message, inspect raw evidence, save a view or export a filtered CSV. The latest 1,000 events are loaded for analysis; this is not an unlimited archival search. The SDK credential has no retrieval permission. Read and export data after signing in to the client portal.

## Delivery and retries

Logging queues records in memory, up to 500 by default (configurable 1–5,000). Buffer overflow raises an error; no records are silently dropped. Use an NDJSON sink/file when local persistence is required. A process crash loses in-memory buffered records.

flush is explicit, sends at most 100 events per batch, and requires your non-sensitive-data confirmation. It removes only events acknowledged as saved. Partial receipts retain failed and unsent records, so another explicit flush retries those. A timeout or invalid receipt is uncertain: check the portal before retrying because the server may already have saved events. Imports append records and do not deduplicate repeated submissions. There is no automatic retry or network timer.

## Redaction and limits

Common email addresses, bearer ****** and secret-like context keys are redacted by the SDK. Common token/password patterns are redacted again by the server. This pattern matching is incomplete; review your logs and avoid classified information, CUI, credentials, protected personal information or other prohibited data. Redaction can remove useful fields, so verify your records.

Each event must be a JSON object under 16,000 UTF-16 characters. Required field: message.
Fields: timestamp, source, service, host, ip, severity, message; additional context is retained in raw JSON.
Levels: debug, info, warning, error, critical. Explicit host/service names only: no environment inspection.
HTTPS requests time out after 30 seconds. Keep system clocks accurate for time-window queries.

## Local smoke checks

    python3 tests/test_logger.py
    node tests/test_logger.mjs

These tests use mock transports and do not contact your portal.

## CVEs, vulnerabilities and explicit package checks

logger.vulnerability("CVE-2021-44228", asset="my-authorized-service",
                     component="log4j-core", version="2.14.1",
                     cvss_score=10.0, cvss_version="3.1",
                     cvss_source="https://nvd.nist.gov/vuln/detail/CVE-2021-44228")

JavaScript uses logger.vulnerability(cve, { asset, component, version, cvssScore, cvssVersion, cvssSource }).
These methods record a reported finding; they do not prove that an asset is vulnerable.
Ordinary explicitly logged messages also receive cve_ids tags when CVE-formatted IDs are present.

Python:
    results = logger.check_dependencies(
        [{"ecosystem": "PyPI", "name": "your-package", "version": "exact-version"}],
        confirm_public_lookup=True, asset="your-authorized-service")
    logger.flush(confirm_non_sensitive=True)

JavaScript:
    await logger.checkDependencies(
      [{ ecosystem: "npm", name: "your-package", version: "exact-version" }],
      { confirmPublicLookup: true, asset: "your-authorized-service" });
    await logger.flush({ confirmNonSensitive: true });

Package checks explicitly send supplied package names/versions to OSV's public API.
They do not enumerate installed software, inspect devices, scan networks, or exploit vulnerabilities.
Only npm and PyPI exact versions are supported, maximum 20 packages per call.
Matching CVE advisories are queued as reports with unknown numeric CVSS until reviewed.
No-match results do not establish that software is safe; inspect truncated results and vendor advisories.
The portal's Cybersecurity Factor can correlate logged references with CISA KEV, track evidence,
assign remediation, and record validation. It is an independent policy score, not a CVSS score,
a Rapid7 score, a probability, or an automated assertion that an asset is vulnerable.
