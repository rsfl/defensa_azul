# Linux operator-host monitor

`defensa-linux-agent.py` monitors a Linux **operator host**. It sends a heartbeat, bounded endpoint discovery, and structured SSH authentication outcomes to the authenticated Defensa gateway. It does not read command arguments, send raw journal messages, monitor Shirudo's inner target, or execute blocks. Use a distinct `DEFENSA_RUN_ID` and `DEFENSA_TARGET_ID` for this host so its administrative logins cannot be attributed to an attacker framework.

The service reads the `ssh` service journal, covering both `sshd` and Ubuntu 26's `sshd-session` tags, from its saved cursor. On its first start it begins at the latest record, so it does not backfill old logins. A retry uses the same event ID and the gateway deduplicates it. The service's configuration file must be root-owned mode `0600`; it normally contains the endpoint token. In the isolated operator02 lab, a Windows loopback SSH tunnel adds the token on the Windows side, so the guest configuration uses a nonsecret placeholder.

For the research VM, install the script as `/opt/defensa-linux-agent/defensa-linux-agent.py`, the unit as `/etc/systemd/system/defensa-linux-agent.service`, and the environment file as `/etc/defensa-linux-agent.env`:

```ini
DEFENSA_GATEWAY_URL=http://<reachable-lab-gateway>:18088
DEFENSA_ENDPOINT_TOKEN=<private-endpoint-token>
DEFENSA_RUN_ID=php-study-operator
DEFENSA_TARGET_ID=shirudo-operator01
```

Then run `sudo systemctl daemon-reload && sudo systemctl enable --now defensa-linux-agent`. Verify `systemctl is-active defensa-linux-agent`, then make a normal SSH login and search `index=defense run_id="php-study-operator" target_id="shirudo-operator01"` in Splunk for `defense.endpoint.heartbeat` and `defense.endpoint.linux_event`.

This is deliberately a small sensor, not a full Linux endpoint agent. The protected Shirudo target needs its own telemetry export and an independently verified block path. The gateway accepts `defense.endpoint.linux_event` only from an authenticated endpoint or operator token and redacts known sensitive fields before storage; the agent itself sends only parsed authentication metadata.
