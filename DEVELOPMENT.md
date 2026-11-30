# Development Notes

## Current milestone

Complete and validate the standalone Windows sensor agent runtime before integrating it with the main TRAWIQ Security backend.

## Runtime completion checklist

- [ ] Provide a desktop application entry point.
- [ ] Connect interface selection to live packet capture.
- [ ] Display live traffic statistics and recent security events.
- [ ] Report capture errors clearly and stop capture cleanly.
- [ ] Document installation, permissions, and test procedures.

## Integration boundary

The sensor agent remains a separate project. Backend communication is deferred until the TRAWIQ Security backend API contract is available. Do not invent endpoints or modify the main backend as part of this milestone.

## Validation

Run the existing module tests from the repository root after changes. Packet-capture validation must be performed on a Windows machine with a compatible Npcap installation and suitable permissions.
