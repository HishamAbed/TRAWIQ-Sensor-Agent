# Development Notes

## Current milestone

Complete and validate the standalone Windows sensor agent runtime and its initial integration with the main TRAWIQ Security backend.

## Runtime checklist

- [x] Provide a desktop application entry point.
- [x] Connect interface selection to live packet capture.
- [x] Display live traffic statistics and recent security events.
- [x] Report capture errors clearly and stop capture cleanly.
- [x] Generate a persistent Agent ID.
- [x] Implement the first TRAWIQ Security v1 heartbeat client.
- [x] Send adapter inventory, capture status, packet counters, rates, and packet-header summaries.
- [ ] Validate end-to-end against the deployed backend on a separate Windows machine.
- [ ] Rebuild and test the installer after backend integration changes.
- [ ] Implement Windows Service support.
- [ ] Implement IPv6 capture.

## Integration boundary

The standalone agent remains a separate project. It communicates with the existing backend contract in `HishamAbed/trawiq-security/backend/docs/API_CONTRACTS.md` using `POST /api/v1/sensors/heartbeat` and the `X-TRAWIQ-INGEST-KEY` header. Do not duplicate backend APIs or modify the main backend unless a contract defect is found and explicitly agreed.

Configure `TRAWIQ_BACKEND_URL` and `TRAWIQ_INGEST_API_KEY` through the process environment. Never commit a real key or embed the shared key in a public installer.

The main backend currently uses one shared ingestion key. This is not suitable for untrusted public distribution or a multi-customer service; per-sensor enrollment and tenant isolation must be implemented before that stage.

## Validation

Run module tests from the repository root. Packet-capture validation must be performed on Windows with a compatible Npcap installation and suitable permissions. The hosted integration test requires the actual HTTPS Render service URL and a valid ingestion key.
