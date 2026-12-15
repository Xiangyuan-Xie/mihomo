# Interactive authentication v2

Check for the exact line "Interactive-Auth: 2" in -v output. Only when spawning
a compatible attached core, set MIHOMO_INTERACTIVE_AUTH=1 and write 32 random
bytes into a dedicated inherited stdin. Keep stdin open for the child lifetime.
Do not use -f - in this mode. Do not persist or log the key, input or messages.

Use the first 32 lower-case hex characters of SHA-256(key) as suffix.
Connect to /tmp/mihomo-auth-<suffix>/socket on Unix or the local Windows
pipe mihomo-auth-<suffix>. The local HTTP server is not mounted on any
other controller. Send Authorization: Bearer followed by a space and the
lower-case hex encoding of the full raw key. Use a fresh key on restart.

* GET /auth/capabilities: require version 2 and check manualTest and kinds.
* GET /auth/events: set X-Interactive-Auth: 2 for the single NDJSON stream.
  Empty ID indicates readiness or heartbeat.
* POST /auth/prepare-test: send group, node and optional provider only on a
  manual test of the selected node. Run the delay test after a ready result.
  Other results are skipped, cancelled and failed. Failures may include
  reason (authentication, deadline, connection or tunnel) and dialog=true
  if the challenge UI already received the failure.
* GET /auth/challenges: JSON snapshot after subscribing. Merge by ID.
* POST /auth/challenges/{id}/response: JSON object with string field response
  and a username for credentials only.
* DELETE /auth/challenges/{id}: cancel pending input.

Each login has a sessionId. Each stage has its own id and kind (credentials,
text, select, confirm or browser). Replace the previous stage for the same
sessionId. Events also have protocol, method, node, server, prompt, expires (Unix ms)
and state. Show pending requests as plain text. Submitted input is not
approval. Only approved indicates completed authentication; cancelled,
expired and rejected are terminal. Mutations return 204 once, 409 on
stale/repeated input. The session owner disconnecting invalidates outstanding
challenges. No verified handler means explicit failure for required input.

Submitting credentials or text stops the input timer. The live protocol
deadline and overall handshake limit still apply. Approval ends authentication,
not local tunnel setup or the delay test. Do not record a failed delay for a
preparation error or cancellation.

Test with go test -race ./component/interactive ./transport/openvpn.
No network account or persistent certificates are required.
