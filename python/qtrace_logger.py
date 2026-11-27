"""QTRACE Logger SDK 1.0.0. Explicit logging only; no automatic collection."""
import copy
import datetime
import json
import logging
import os
from pathlib import Path
import re
import urllib.error
import urllib.request

def extract_cve_ids(value):
    return sorted(set(v.upper() for v in re.findall(r"\bCVE-\d{4}-\d{4,19}\b", str(value or ""), re.I)))[:100]

LEVELS = ("debug", "info", "warning", "error", "critical")
_SECRET = re.compile(r"password|passwd|secret|token|authorization|cookie|api[_-]?key", re.I)

def _text(value):
    value = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "[EMAIL REDACTED]", str(value), flags=re.I)
    value = re.sub(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", "Bearer [TOKEN REDACTED]", value, flags=re.I)
    return re.sub(r"""((?:password|passwd|api[_-]?key|access[_-]?token|secret)\s*["']?\s*[:=]\s*["']?)[^\s,"'}]+""", r"\1[REDACTED]", value, flags=re.I)

def _clean(value, depth=0):
    if depth > 8:
        return "[DEPTH LIMIT]"
    if isinstance(value, str):
        return _text(value)
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if _SECRET.search(str(k)) else _clean(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _text(value)

class QTraceDeliveryError(RuntimeError):
    def __init__(self, message, *, uncertain=False, receipt=None):
        super().__init__(message)
        self.uncertain = uncertain
        self.receipt = receipt

def load_portal_config(path=None):
    return json.loads(Path(path or Path(__file__).resolve().parent.parent / "qtrace.config.json").read_text(encoding="utf-8"))

def collector_transport(config, *, opener=None):
    endpoint = config.get("endpoint", "")
    token = os.environ.get("QTRACE_COLLECTOR_TOKEN") or config.get("collector_token", "")
    if not endpoint.startswith("https://") or not token:
        raise ValueError("Load the downloaded qtrace.config.json with its HTTPS endpoint and collector credential.")
    open_request = opener or urllib.request.urlopen
    def send(events):
        payload = json.dumps({"events": events, "source": config.get("source", "sdk"), "nonSensitive": True}, ensure_ascii=False, allow_nan=False).encode("utf-8")
        request = urllib.request.Request(endpoint, data=payload, headers={"Content-Type": "application/json", "X-QTrace-Token": token}, method="POST")
        try:
            with open_request(request, timeout=30) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                receipt = json.loads(exc.read().decode("utf-8"))
            except (ValueError, UnicodeError):
                receipt = {}
            raise QTraceDeliveryError(receipt.get("error", "Collector rejected the request."), uncertain=exc.code >= 500, receipt=receipt) from None
        except (OSError, ValueError, UnicodeError):
            raise QTraceDeliveryError("Delivery was not confirmed. Check QTRACE before retrying; events may have been saved.", uncertain=True) from None
    return send

class QTraceLogger:
    def __init__(self, source, *, host="", service="", min_level="info", max_buffer=500, stream=None, transport=None):
        if not isinstance(source, str) or not source.strip() or len(source) > 120:
            raise ValueError("Set a source name of 1–120 characters.")
        if min_level not in LEVELS or isinstance(max_buffer, bool) or not isinstance(max_buffer, int) or not 1 <= max_buffer <= 5000:
            raise ValueError("Invalid level or buffer limit.")
        self.source, self.host, self.service = source.strip(), str(host)[:200], str(service)[:120]
        self.min_level, self.max_buffer, self.stream, self.transport = min_level, max_buffer, stream, transport
        self._queue, self._flushing = [], False

    def log(self, severity, message, context=None):
        severity = "warning" if severity == "warn" else severity
        if severity not in LEVELS:
            raise ValueError("Invalid log severity.")
        if LEVELS.index(severity) < LEVELS.index(self.min_level):
            return None
        if not isinstance(message, str) or not message.strip():
            raise ValueError("A non-empty message is required.")
        if len(self._queue) >= self.max_buffer:
            raise BufferError("QTRACE buffer full. Flush or drain it; no record was dropped silently.")
        event = _clean({"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "source": self.source, "host": self.host, "service": self.service, "severity": severity, "message": message, "context": context or {}})
        line = json.dumps(event, ensure_ascii=False, allow_nan=False)
        cves = extract_cve_ids(line)
        if cves:
            event["cve_ids"] = cves
            line = json.dumps(event, ensure_ascii=False, allow_nan=False)
        if len(line.encode("utf-16-le")) // 2 > 16000:
            raise ValueError("Event exceeds the 16,000-character limit.")
        if self.stream:
            self.stream.write(line + "\n")
            self.stream.flush()
        self._queue.append(event)
        return copy.deepcopy(event)

    def debug(self, message, context=None): return self.log("debug", message, context)
    def info(self, message, context=None): return self.log("info", message, context)
    def warning(self, message, context=None): return self.log("warning", message, context)
    def warn(self, message, context=None): return self.warning(message, context)
    def error(self, message, context=None): return self.log("error", message, context)
    def critical(self, message, context=None): return self.log("critical", message, context)

    def vulnerability(self, cve, *, asset, title="", component="", version="", cvss_score=-1, cvss_version="", cvss_source="", evidence=""):
        cve = str(cve).upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve) or not isinstance(asset, str) or not asset.strip():
            raise ValueError("A CVE ID and declared asset are required.")
        if isinstance(cvss_score, bool) or not isinstance(cvss_score, (int, float)) or cvss_score != cvss_score or (cvss_score != -1 and not 0 <= cvss_score <= 10):
            raise ValueError("CVSS must be 0–10 or -1 for unknown.")
        severity = "critical" if cvss_score >= 9 else "error" if cvss_score >= 7 else "warning" if cvss_score >= 4 or cvss_score < 0 else "info"
        return self.log(severity, "Vulnerability report " + cve + ": " + (title or component or asset), {"qtrace_vulnerability": {"cve_id": cve, "asset": asset[:200], "title": title or "Review " + cve, "component": component, "version": version, "cvss_score": cvss_score, "cvss_version": cvss_version, "cvss_source": cvss_source, "evidence": evidence, "status": "reported"}})

    def check_dependencies(self, packages, *, confirm_public_lookup=False, asset="", opener=None):
        if not confirm_public_lookup:
            raise ValueError("Authorize public disclosure of package names and versions to OSV.")
        if not isinstance(packages, list) or not 1 <= len(packages) <= 20 or any(not isinstance(p, dict) or p.get("ecosystem") not in ("npm", "PyPI") or not isinstance(p.get("name"), str) or not p["name"].strip() or len(p["name"]) > 200 or not isinstance(p.get("version"), str) or not p["version"].strip() or len(p["version"]) > 100 for p in packages):
            raise ValueError("Supply 1–20 exact npm or PyPI package versions.")
        open_request, results = opener or urllib.request.urlopen, []
        for pkg in packages:
            payload = json.dumps({"package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]}, "version": pkg["version"]}).encode("utf-8")
            request = urllib.request.Request("https://api.osv.dev/v1/query", data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with open_request(request, timeout=15) as response:
                raw = response.read(3000001)
            if len(raw) > 3000000:
                raise ValueError("OSV response exceeds 3 MB.")
            data = json.loads(raw.decode("utf-8"))
            advisories = []
            for item in [v for v in data.get("vulns", []) if not v.get("withdrawn")][:100]:
                cves = sorted({v for v in [item.get("id", ""), *item.get("aliases", [])] if re.fullmatch(r"CVE-\d{4}-\d{4,19}", v)})
                advisory = {"id": item.get("id", ""), "cves": cves, "summary": str(item.get("summary") or item.get("details") or "")[:2000]}
                advisories.append(advisory)
                if cves:
                    for cve in cves:
                        self.vulnerability(cve, asset=asset or pkg["name"], title=advisory["summary"], component=pkg["name"], version=pkg["version"], evidence="OSV package/version match " + advisory["id"] + "; validate deployed asset applicability.")
                else:
                    self.warning("OSV package advisory " + advisory["id"], {"package": pkg["name"], "version": pkg["version"], "ecosystem": pkg["ecosystem"], "osv_id": advisory["id"], "applicability": "unverified"})
            results.append({**pkg, "advisories": advisories, "truncated": bool(data.get("next_page_token")) or len(data.get("vulns", [])) > 100})
        return results

    @property
    def pending(self): return len(self._queue)

    def to_ndjson(self):
        return "".join(json.dumps(e, ensure_ascii=False, allow_nan=False) + "\n" for e in self._queue)

    def drain(self):
        if self._flushing:
            raise RuntimeError("Cannot drain during delivery.")
        records, self._queue = copy.deepcopy(self._queue), []
        return records

    def flush(self, *, confirm_non_sensitive=False):
        if not confirm_non_sensitive:
            raise ValueError("Confirm that these logs contain only permitted non-sensitive data.")
        if not self.transport:
            raise ValueError("Configure a collector transport first.")
        if self._flushing:
            raise RuntimeError("A flush is already running.")
        self._flushing, imported = True, 0
        try:
            pending = list(self._queue)
            while pending:
                batch, size = [], 0
                while pending and len(batch) < 100:
                    next_size = len(json.dumps(pending[0], ensure_ascii=False).encode("utf-16-le")) // 2 + 1
                    if batch and size + next_size > 800000:
                        break
                    size += next_size
                    batch.append(pending.pop(0))
                receipt = self.transport(copy.deepcopy(batch))
                failures = receipt.get("failures")
                valid = isinstance(failures, list) and all(type(f.get("index")) is int and 0 <= f["index"] < len(batch) for f in failures)
                if not valid or receipt.get("total") != len(batch) or type(receipt.get("imported")) is not int or len({f["index"] for f in failures}) != len(failures) or receipt["imported"] != len(batch) - len(failures):
                    raise QTraceDeliveryError("Invalid receipt. Check QTRACE before retrying.", uncertain=True)
                failed = {f["index"] for f in failures}
                saved = {id(event) for index, event in enumerate(batch) if index not in failed}
                self._queue = [event for event in self._queue if id(event) not in saved]
                imported += receipt["imported"]
                if failures:
                    raise QTraceDeliveryError("Partial delivery. Only failed and unsent events remain buffered.", receipt={**receipt, "imported_total": imported})
            return {"imported": imported, "pending": len(self._queue)}
        finally:
            self._flushing = False

class QTraceHandler(logging.Handler):
    """Attach explicitly to an application logger. Never installs itself globally."""
    def __init__(self, logger):
        super().__init__()
        self.qtrace = logger

    def emit(self, record):
        try:
            level = "critical" if record.levelno >= 50 else "error" if record.levelno >= 40 else "warning" if record.levelno >= 30 else "info" if record.levelno >= 20 else "debug"
            self.qtrace.log(level, record.getMessage(), getattr(record, "qtrace_context", {}))
        except Exception:
            raise
