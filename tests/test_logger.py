import io
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from qtrace_logger import QTraceLogger, QTraceDeliveryError, extract_cve_ids

stream = io.StringIO()
log = QTraceLogger("smoke", stream=stream, transport=lambda events: {"total": len(events), "imported": len(events), "failures": []})
assert log.debug("filtered") is None
event = log.info("user@example.com password=hidden", {"api_key": "secret"})
assert "hidden" not in event["message"]
assert event["context"]["api_key"] == "[REDACTED]"
event["message"] = "mutated"
assert "mutated" not in log.to_ndjson()
try:
    log.flush()
    raise AssertionError("Confirmation required")
except ValueError:
    pass
assert log.flush(confirm_non_sensitive=True)["imported"] == 1
assert log.pending == 0
first = [True]
def partial_send(events):
    if first[0]:
        first[0] = False
        return {"total": 2, "imported": 1, "failures": [{"index": 1}]}
    return {"total": len(events), "imported": len(events), "failures": []}
partial = QTraceLogger("partial", transport=partial_send)
partial.info("one")
partial.info("two")
try:
    partial.flush(confirm_non_sensitive=True)
    raise AssertionError("Partial failure expected")
except QTraceDeliveryError:
    pass
assert partial.pending == 1 and "two" in partial.to_ndjson()
assert partial.flush(confirm_non_sensitive=True)["imported"] == 1
uncertain = QTraceLogger("uncertain", transport=lambda events: {})
uncertain.info("keep")
try:
    uncertain.flush(confirm_non_sensitive=True)
    raise AssertionError("Invalid receipt expected")
except QTraceDeliveryError as exc:
    assert exc.uncertain
assert uncertain.pending == 1
batches = []
def send(events):
    batches.append(len(events))
    return {"total": len(events), "imported": len(events), "failures": []}
many = QTraceLogger("batch", transport=send)
for i in range(110):
    many.info("event " + str(i))
many.flush(confirm_non_sensitive=True)
assert batches == [100, 10]
full = QTraceLogger("full", max_buffer=1)
full.info("one")
try:
    full.info("two")
    raise AssertionError("Buffer error expected")
except BufferError:
    pass
print("Python SDK checks passed. No network requests made.")

assert extract_cve_ids("cve-2021-44228 CVE-2021-44228") == ["CVE-2021-44228"]
cyber = QTraceLogger("cyber")
assert cyber.info("Review CVE-2021-44228")["cve_ids"] == ["CVE-2021-44228"]
assert cyber.vulnerability("CVE-2021-44228", asset="authorized-service", cvss_score=10)["severity"] == "critical"
import json
outbound = []
def public_mock(request, timeout):
    assert request.full_url == "https://api.osv.dev/v1/query"
    outbound.append(request.data.decode())
    return io.BytesIO(json.dumps({"vulns": [{"id": "GHSA-test", "aliases": ["CVE-2021-44228"], "summary": "Mock advisory"}]}).encode())
results = cyber.check_dependencies([{"ecosystem": "PyPI", "name": "declared-package", "version": "1.0.0"}], confirm_public_lookup=True, asset="private-asset", opener=public_mock)
assert "private-asset" not in outbound[0]
assert results[0]["advisories"][0]["cves"] == ["CVE-2021-44228"]
try:
    cyber.check_dependencies([{"ecosystem": "PyPI", "name": "x", "version": "1"}])
    raise AssertionError("Disclosure confirmation required")
except ValueError:
    pass
print("Python CVE and explicit package-query checks passed with mocked OSV.")
