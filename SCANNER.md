# QTRACE Scanner 1.1.0

The scanner module turns QTRACE into a Tenable-style vulnerability workflow: declare authorized
assets, research public vulnerability data on the internet, then submit plugin-style findings with
synopsis, solution, CVSS, exploit and patch context.

It does **not** probe hosts, enumerate ports, brute force credentials or exploit anything.
A finding states what public evidence says about a declared technology; an analyst must confirm
that the technology and version are actually deployed on the asset.

## What is included

    javascript/qtrace-scanner.mjs   Node.js 18+ (no dependencies)
    python/qtrace_scanner.py        Python 3.9+ (standard library only)

## Research (internet)

    import { QTraceScanner } from "./javascript/qtrace-scanner.mjs";
    const scanner = new QTraceScanner({config});
    const feed = await scanner.research(
      ["CVE-2021-44228", "OpenSSL 3.0.1", "nginx 1.18"],
      { targets: ["edge-gateway-01"], confirmInternetLookup: true }
    );
    console.log(feed.plugins.length, "plugin records", feed.sources);

Research reads public sources (NVD, CISA KEV, vendor and community advisories) and returns
plugin-style records. Only the queries and declared targets are sent. Never include classified
information, CUI, credentials or personal data in a query.

## Report findings

    const finding = scanner.pluginFinding({
      asset: "edge-gateway-01", cve: "CVE-2021-44228",
      pluginId: "155999", pluginName: "Apache Log4j Remote Code Execution",
      family: "CGI abuses", severity: "critical", cvssScore: 10,
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      synopsis: "The remote host runs a library with a known remote code execution flaw.",
      solution: "Upgrade to a fixed release and confirm the running build.",
      exploitAvailable: true, patchAvailable: true,
      references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
    });
    await scanner.submitFindings([finding], { scan: { name: "Edge review", template: "external-attack-surface", targets: ["edge-gateway-01"] } });

## Submit a whole scan

    await scanner.submitScan({
      name: "Weekly external review",
      template: "external-attack-surface",
      targets: ["edge-gateway-01", "vpn-01"],
      findings: [finding]
    });

The scan record appears under QTRACE > Scans with severity totals; findings land in the
vulnerability register where they can be validated, assigned, remediated and exported.

## Limits

- 1–10 research queries per call, 1–100 findings per submission, 200 findings per scan record.
- Severity must be critical, high, medium, low or info. Unknown CVSS is stored as unknown.
- The collector credential is ingest-only, expires after 30 days and can be revoked in the portal.
- Delivery timeouts are uncertain: check the portal before retrying to avoid duplicates.
