# Local endpoint discovery lab

Run the PowerShell script from the repository root on a Windows machine with Docker Desktop and the cached `defensa_azul-gateway:latest` and `agentic-swarm/linux-server:local` images:

```powershell
.\scripts\test-discovery-lab.ps1
.\scripts\test-discovery-lab.ps1 -IncludeLocalWindows
```

The script starts a temporary local gateway and two real Ubuntu 22.04 containers. Each Ubuntu container reports its OS, architecture, and available SSH event capability over HTTP to the gateway using a distinct target-bound token. Each also attempts to submit a report and poll actions as the other target; both requests must receive HTTP 403. The script then generates policy drafts and verifies they are `observe` with no allowed actions.

`-IncludeLocalWindows` runs one cycle of the actual Windows agent on the current host. It sends discovery and a heartbeat to the same local gateway. It uses `-Once`, zero-minute event lookback, and leaves blocking disabled. The script checks the Windows policy draft remains `observe`. An unprivileged Windows session can report an empty capability set when it cannot open the Security event log; this does not validate Security event collection. Run the same command in an authorized administrator session on a test Windows box to exercise that capability.

The script generates temporary credentials under the ignored `.secrets/` directory, binds the gateway to local loopback on a random port, and removes the containers, network, and credentials when it finishes. The Ubuntu image is a cached lab image; no package download or network scan is performed. The test is an integration check of discovery, target identity, and policy drafting. It does not test live containment, independent rollback, or a remote Windows VM.
