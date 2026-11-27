"""QTRACE Scanner 1.1.0 — research-driven vulnerability reporting. No network scanning."""
import json
import re
import urllib.error
import urllib.request

QTRACE_SCANNER_VERSION = "1.1.0"
SEVERITIES = ("critical", "high", "medium", "low", "info")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,19}$")

POLICIES = (
    {"id": "basic-network-scan", "name": "Basic ****** Scan", "family": "General",
     "queries": ["operating system", "network service", "remote access appliance", "web server"]},
    {"id": "credentialed-patch-audit", "name": "Credentialed Patch Audit", "family": "Patch management",
     "queries": ["operating system patch level", "installed package", "runtime version"]},
    {"id": "web-application-tests", "name": "Web Application Tests", "family": "Web applications",
     "queries": ["web framework", "cms plugin", "javascript library", "api gateway"]},
    {"id": "external-attack-surface", "name": "External Attack Surface", "family": "Perimeter",
     "queries": ["vpn appliance", "firewall", "edge gateway", "exposed admin interface"]},
    {"id": "cloud-posture", "name": "Cloud & Container Posture", "family": "Cloud",
     "queries": ["container image", "kubernetes", "cloud storage", "iam policy"]},
    {"id": "dependency-audit", "name": "Dependency Audit", "family": "Software supply chain",
     "queries": ["npm package", "pypi package", "container base image", "build dependency"]},
    {"id": "active-directory-audit", "name": "Active Directory Audit", "family": "Identity",
     "queries": ["domain controller", "kerberos", "ldap", "group policy"]},
)


def _clip(value, limit):
    return value.strip()[:limit] if isinstance(value, str) else ""


def _strings(value, limit, maximum):
    if not isinstance(value, list):
        return []
    seen, result = set(), []
    for item in value:
        if isinstance(item, str) and item.strip():
            text = item.strip()[:limit]
            if text not in seen:
                seen.add(text)
                result.append(text)
    return result[:maximum]


def severity_from_score(score):
    if not isinstance(score, (int, float)) or isinstance(score, bool) or score < 0:
        return "info"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


class QTraceScanError(RuntimeError):
    def __init__(self, message, *, uncertain=False, receipt=None):
        super().__init__(message)
        self.uncertain = uncertain
        self.receipt = receipt


class QTraceScanner:
    def __init__(self, config, *, opener=None):
        if not config.get("endpoint", "").startswith("https://"):
            raise ValueError("Load the downloaded qtrace.config.json with its HTTPS endpoint.")
        self.config, self.opener = config, opener or urllib.request.urlopen

    def _post(self, url, payload, timeout):
        request = urllib.request.Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-QTrace-Token": self.config.get("collector_token", "")},
            method="POST",
        )
        try:
            with self.opener(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                receipt = json.loads(exc.read().decode("utf-8"))
            except (ValueError, UnicodeError):
                receipt = {}
            raise QTraceScanError(receipt.get("error", "The portal rejected this submission."), uncertain=exc.code >= 500, receipt=receipt) from None
        except (OSError, ValueError, UnicodeError):
            raise QTraceScanError("Delivery was not confirmed. Check QTRACE before retrying.", uncertain=True) from None

    def research(self, queries, *, targets=None, confirm_internet_lookup=False):
        if not confirm_internet_lookup:
            raise ValueError("Confirm that only public technology names will be researched.")
        clean = _strings(queries, 120, 10)
        if not clean:
            raise ValueError("Supply 1–10 public technology or CVE queries.")
        endpoint = self.config.get("research_endpoint", "")
        if not endpoint.startswith("https://"):
            raise ValueError("This SDK build has no research endpoint. Download the SDK again.")
        return self._post(endpoint, {"action": "research", "queries": clean, "targets": _strings(targets or [], 200, 20), "confirmInternetLookup": True}, 120)

    def plugin_finding(self, *, asset, cve="", title="", plugin_id="", plugin_name="", family="", severity="", cvss_score=None,
                       cvss_vector="", cvss_version="", synopsis="", description="", solution="", component="", version="",
                       port="", protocol="", references=None, exploit_available=False, patch_available=False, output="", published_at="", cve_id="", plugin_family="", plugin_output="", status="", source=""):
        asset = _clip(asset, 200)
        if not asset:
            raise ValueError("A declared asset is required for every finding.")
        cve = _clip(cve or cve_id, 40).upper()
        family = family or plugin_family
        output = output or plugin_output
        if cvss_score == -1:
            cvss_score = None
        if cve and not CVE_PATTERN.match(cve):
            raise ValueError("Use a valid CVE-YYYY-NNNN identifier.")
        if cvss_score is not None and (isinstance(cvss_score, bool) or not isinstance(cvss_score, (int, float)) or not 0 <= cvss_score <= 10):
            raise ValueError("CVSS must be 0–10, or omit it when unknown.")
        return {
            "plugin_id": _clip(plugin_id, 40), "plugin_name": _clip(plugin_name or title, 200), "plugin_family": _clip(family, 100),
            "severity": severity if severity in SEVERITIES else severity_from_score(cvss_score), "cve_id": cve, "asset": asset,
            "port": _clip(str(port), 20), "protocol": _clip(protocol, 20), "title": _clip(title, 300) or ("Review " + cve if cve else "Finding"),
            "synopsis": _clip(synopsis, 1000), "description": _clip(description, 4000), "solution": _clip(solution, 4000),
            "component": _clip(component, 200), "version": _clip(version, 100), "cvss_score": -1 if cvss_score is None else cvss_score,
            "cvss_vector": _clip(cvss_vector, 200), "cvss_version": _clip(cvss_version, 10), "references": _strings(references or [], 500, 20),
            "exploit_available": exploit_available is True, "patch_available": patch_available is True,
            "plugin_output": _clip(output, 4000), "published_at": _clip(published_at, 40), "status": "reported", "source": "sdk",
        }

    def submit_findings(self, findings, *, scan=None):
        payload = [self.plugin_finding(**finding) for finding in findings]
        if not 1 <= len(payload) <= 100:
            raise ValueError("Submit 1–100 findings per request.")
        return self._post(self.config["endpoint"], {"action": "findings", "findings": payload, "scan": scan, "nonSensitive": True}, 45)

    def submit_scan(self, *, name, template="basic-network-scan", targets=None, findings=None, engine="sdk"):
        payload = [self.plugin_finding(**finding) for finding in (findings or [])]
        targets = _strings(targets or [], 200, 20)
        if not targets:
            raise ValueError("Declare at least one authorized target.")
        if len(payload) > 200:
            raise ValueError("Submit at most 200 findings per scan.")
        scan = {"name": _clip(name, 120) or "SDK scan", "template": _clip(template, 80) or "basic-network-scan", "targets": targets, "engine": engine, "findings": payload}
        return self._post(self.config["endpoint"], {"action": "scan", "scan": scan, "nonSensitive": True}, 45)
