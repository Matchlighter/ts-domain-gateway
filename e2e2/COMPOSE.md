# Compose E2E v2

Run `python3 e2e2/test.py`. The coordinator starts one disposable Headscale,
DNS, gateway, and deterministic upstream stack, installs the policy through
Headscale's database policy API, then runs fresh tagged client containers in a
fixed order. It removes containers, networks, and volumes on exit.

Before the probes, it restarts DNS with an expired key and re-enrolls a deleted
gateway, covering persisted-login reuse and auth-key recovery.

DNS passthrough uses a `proxy://` upstream that answers only when the PROXY
header names a Tailnet client.

The authorized client verifies synthetic and ordinary DNS, PTR, HTTP, HTTPS,
and the expected-red UDP path. Fresh denied and gateway-tagged clients then
verify that the protected name resolves to its ordinary upstream address even
after the synthetic allocation exists.
