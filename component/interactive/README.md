# Interactive authentication v1

Check for the exact line "Interactive-Auth: 1" in -v output. Only when spawning
a compatible attached core, set MIHOMO_INTERACTIVE_AUTH=1 and write 32 random
bytes into a dedicated inherited stdin. Keep stdin open for the child lifetime.
Do not use -f - in this mode. Do not persist or log the key, input or messages.

Use the first 32 lower-case hex characters of SHA-256(key) as suffix.
Connect to /tmp/mihomo-auth-<suffix>/socket on Unix or the local Windows
pipe mihomo-auth-<suffix>. The local HTTP server is not mounted on any
other controller. Send Authorization: Bearer followed by a space and the
lower-case hex encoding of the full raw key. Use a fresh key on restart.

* GET /auth/events: one NDJSON stream, empty ID indicates readiness or heartbeat.
* GET /auth/challenges: JSON snapshot after subscribing. Merge by ID.
* POST /auth/challenges/{id}/response: JSON object with string field response.
* DELETE /auth/challenges/{id}: cancel pending input.

Events have id, protocol, method, node, server, prompt, expires (Unix ms)
and state. Show pending requests as plain text. Submitted input is not
approval. Only approved indicates completed authentication; cancelled,
expired and rejected are terminal. Mutations return 204 once, 409 on
stale/repeated input. The session owner disconnecting invalidates outstanding
challenges. No verified handler means explicit failure for required input.

Test with go test -race ./component/interactive ./transport/openvpn.
No network account or persistent certificates are required.
