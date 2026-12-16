# Live TCP SYN-Flood Detection Demo

The Sensor Agent now evaluates TCP SYN attempts directly from decoded live
packet headers. Qualified events are stored locally, then the existing
`BackendTelemetryPublisher` sends the related flow first and the rule event
second to the TRAWIQ Security backend. The backend can therefore validate the
flow reference and create a real SOC alert.

## Detection criteria

- 30 distinct initial TCP SYN attempts to the same destination IP.
- A rolling 1-second window.
- At least 50% of mature attempts remain without a completed three-way handshake.
- A 250 ms grace period allows normal handshakes to complete.
- A 60-second per-destination cooldown suppresses duplicate alerts.

The rule is classified as **HIGH** severity.

## Run the unit test

From the Sensor Agent repository root:

```powershell
py -3.14 -m unittest detection.test_live_syn_flood -v
```

## Run the live demo

1. Use a test network made only of VMs or systems you own and control.
2. Confirm the Sensor Agent is paired with the same TRAWIQ tenant that you will
   use to open the SOC dashboard.
3. Start the Sensor Agent and select the adapter connected to the isolated lab.
4. Confirm the UI reports that the backend is connected.
5. Generate a bounded test burst that meets the criteria above between the lab
   systems. Do not send high-rate traffic to public or production systems.
6. Wait for the next telemetry heartbeat. The Agent should log
   `[SECURITY ALERT] TCP_SYN_FLOOD`; the backend should accept the associated
   flow and rule event.
7. Open the SOC dashboard for the same tenant and verify the **TCP SYN Flood
   Detected** alert, HIGH severity, endpoints, and evidence metrics.

## Important integration details

- The live monitor runs the SYN rule on packet headers and periodically checks
  pending attempts, so a short burst can still be evaluated after it stops.
- A detection event carries the actual flow ID of one of the observed SYN
  attempts. The publisher sends that flow before the event because the backend
  validates external flow references.
- The event uses the existing per-device sensor credential and
  `X-TRAWIQ-SENSOR-KEY` authentication path. No credential is written into
  source files or the installer.
- Local unit tests do not prove the deployed database and dashboard path. The
  final check must use the paired device and the deployed backend.
