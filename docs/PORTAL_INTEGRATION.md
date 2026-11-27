# Portal integration

The public SDK source contains no configured endpoints or collector credentials. Obtain an account/Gateway- or agency-scoped configuration from the appropriate signed-in QTRACE portal. Keep it outside source control.

## Local work

QTraceLogger can write explicit records to NDJSON or a caller-provided sink. Finding normalization runs locally. Neither constructor starts a background collection loop. Host and service context is supplied by the caller.

## Connected operations

- Logger delivery sends explicitly queued events through the configured collector transport.
- Logger package advisory checks send explicitly supplied npm/PyPI package names and exact versions to OSV after opt-in.
- Scanner research sends approved queries and declared targets to the configured research endpoint after opt-in.
- Scanner submissions send caller-provided findings or scan records to the configured collector.

Each operation needs a compatible deployed backend and appropriate authorization. A successful SDK request does not bypass portal permissions. Collector credentials cannot retrieve records; use normal portal sign-in for viewing and exports.

## Delivery review

Logger buffers are in memory. Use a local NDJSON sink for persistence when needed. Overflow raises an error rather than silently dropping data. Flush is explicit, batches at most 100 events, and removes only records acknowledged as saved.

A partial logger receipt retains failed and unsent records. An uncertain timeout or invalid response may occur after the server saved data. Check the portal before explicitly retrying; the SDK does not promise exactly-once delivery.

Scanner requests likewise require review after uncertain delivery. The scanner module creates research and finding records; it performs no network discovery, host probing or exploitation.

## Source and product

- Public source: https://github.com/Quantumnetics-B2B/QTRACE
- Company: https://quantumnetics.com/
- Qyberia quantum software SDK: https://github.com/Quantumnetics-B2B/qyberia-sdk-repository

No tenant data or backend administration allowlists are included in this repository.
