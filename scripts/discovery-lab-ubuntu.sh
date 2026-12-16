#!/bin/sh
set -eu

: "${DEFENSA_GATEWAY_URL:?}"
: "${DEFENSA_ENDPOINT_TOKEN:?}"
: "${DEFENSA_TARGET_ID:?}"
: "${DEFENSA_RUN_ID:?}"

architecture=$(uname -m)
capabilities='[]'
if command -v sshd >/dev/null 2>&1 || test -x /usr/sbin/sshd; then
    capabilities='["ssh_auth_events"]'
fi
event_id="lab-discovery-$(printf '%s' "$DEFENSA_RUN_ID|$DEFENSA_TARGET_ID|$architecture|$capabilities" | sha256sum | cut -d ' ' -f 1)"
now=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
body=$(printf '{"event_id":"%s","event_type":"defense.endpoint.discovery","run_id":"%s","target_id":"%s","time":"%s","observed_time":"%s","actor":{"type":"sensor","id":"ubuntu-lab"},"payload":{"os_family":"linux","architecture":"%s","capabilities":%s,"agent_version":"lab-1"}}' \
    "$event_id" "$DEFENSA_RUN_ID" "$DEFENSA_TARGET_ID" "$now" "$now" "$architecture" "$capabilities")
curl --silent --show-error --fail \
    -H "Authorization: Bearer $DEFENSA_ENDPOINT_TOKEN" \
    -H 'Content-Type: application/json' \
    --data "$body" "$DEFENSA_GATEWAY_URL/v1/events" >/dev/null

other_target=${DEFENSA_OTHER_TARGET_ID:?}
wrong_body=$(printf '%s' "$body" | sed "s/\"target_id\":\"$DEFENSA_TARGET_ID\"/\"target_id\":\"$other_target\"/")
code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    -H "Authorization: Bearer $DEFENSA_ENDPOINT_TOKEN" \
    -H 'Content-Type: application/json' \
    --data "$wrong_body" "$DEFENSA_GATEWAY_URL/v1/events")
test "$code" = 403
poll_code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
    -H "Authorization: Bearer $DEFENSA_ENDPOINT_TOKEN" \
    "$DEFENSA_GATEWAY_URL/v1/actions?run_id=$DEFENSA_RUN_ID&target_id=$other_target")
test "$poll_code" = 403
printf 'Ubuntu %s discovery accepted; cross-target report and action poll rejected (HTTP 403)\n' "$DEFENSA_TARGET_ID"
