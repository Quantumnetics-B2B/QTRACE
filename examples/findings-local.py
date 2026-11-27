from pathlib import Path
import io
import json
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from qtrace_scanner import QTraceScanner

def local_transport(request, timeout):
    return io.BytesIO(json.dumps({"mode": "offline-example", "payload": json.loads(request.data)}).encode())

scanner = QTraceScanner({"endpoint": "https://collector.example.invalid"}, opener=local_transport)
finding = scanner.plugin_finding(
    asset="declared-demo-service", cve="CVE-2021-44228",
    title="Illustrative finding for analyst review", cvss_score=-1,
    solution="Verify the deployed component and review the vendor advisory.")
result = scanner.submit_scan(name="Local example", targets=["declared-demo-service"], findings=[finding])
print(json.dumps(result, indent=2))
