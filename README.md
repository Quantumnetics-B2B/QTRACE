# QTRACE SDK

**Application logging, CVE context, and structured security findings from Quantumπetics.**

[Company](https://quantumnetics.com/) · [Developer organization](https://github.com/Quantumnetics-B2B) · [Source](https://github.com/Quantumnetics-B2B/QTRACE)

QTRACE provides Python and JavaScript SDKs for explicit application logging, local JSON/NDJSON output, CVE references, opt-in package advisory queries, and submitting structured findings to an authorized QTRACE portal.

This repository publishes the existing Logger 1.0.0 and Scanner 1.1.0 modules. The scanner module supports declared assets and research-driven findings; it does not enumerate devices, scan ports, exploit hosts, or independently confirm that an asset is vulnerable.

## Try it locally

Python 3.9+ and Node.js 18+ are supported. No third-party dependencies are required.

```bash
git clone https://github.com/Quantumnetics-B2B/QTRACE.git
cd QTRACE
python3 examples/log-local.py
python3 examples/findings-local.py
node examples/log-local.mjs
node examples/findings-local.mjs
```

On Windows, use your Python launcher, such as `py`, instead of `python3`. These examples use local output and mock transports. They do not contact a portal or a public advisory service.

## What is included

| Module | Python | JavaScript | Purpose |
| --- | --- | --- | --- |
| Logger 1.0.0 | python/qtrace_logger.py | javascript/qtrace-logger.mjs | Explicit events, redaction, bounded buffers, JSON/NDJSON, controlled delivery and package advisory queries |
| Scanner 1.1.0 | python/qtrace_scanner.py | javascript/qtrace-scanner.mjs | Normalize declared findings, research with authorization, and submit finding/scan records |
| Examples and checks | examples/ and tests/ | examples/ and tests/ | Reproducible offline behavior |

## Connect your own portal

Local logging and finding normalization work without a portal connection. Sending records or using portal research requires the endpoint and ingest credential issued by your authorized Quantumπetics client portal.

1. Sign in to your intended Gateway/agency workspace.
2. Open QTRACE → Analyst Workbench → Logger SDK and obtain a configured SDK download.
3. Keep its `qtrace.config.json` private on your server or trusted tool. It is intentionally absent from this public repository.
4. Review the data and explicitly call the delivery or research method described in the documentation.

A configured portal download and its available backend determine which connected operations are supported. The public repository does not provision an account, create a collector, retrieve private records, or grant access to another workspace. Collector credentials are ingest-only, expire and can be revoked.

`qtrace.config.example.json` contains reserved example domains and no usable credential. Never commit a real configuration or expose it in public browser JavaScript.

## Documentation

- [Logger API, delivery behavior and limits](docs/LOGGER.md)
- [Scanner API and declared finding workflows](SCANNER.md)
- [Portal integration](docs/PORTAL_INTEGRATION.md)
- [Contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)

The SDK's redaction is pattern matching and is incomplete. Review records before delivery. A CVE reference or package/version advisory match is evidence to investigate, not proof that a deployed asset is exploitable. No numerical security score is presented as a probability.

## Run the checks

```bash
python3 tests/test_logger.py
python3 -m unittest discover -s tests -p "test_scanner.py" -v
node tests/test_logger.mjs
node --test tests/test_scanner.mjs
```

Tests use synthetic records and mocked transports. GitHub Actions runs these checks plus the offline examples. No live scanner, collector, account or paid API is used by the checks.

## License

The SDK retains its [MIT license](LICENSE), copyright © 2026 Quantumπetics.
