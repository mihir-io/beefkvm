# Security Policy

beefkvm talks to a BMC, and a BMC is total control of a machine: power, boot
device, virtual media, and keyboard input. Please treat issues here accordingly.

## Reporting a vulnerability

Use GitHub's **[private vulnerability reporting](../../security/advisories/new)**
so the report stays confidential until there's a fix. If that isn't available
to you, email **laizhyi@gmail.com** with `beefkvm` in the subject.

Please include what it affects, how to reproduce it, and what an attacker
gains. A proof of concept helps enormously.

This is a small volunteer project, not a funded product: expect an
acknowledgement within about a week. There is no bug bounty. Credit is given in
the advisory and release notes unless you'd rather stay anonymous.

**Never include your BMC credentials, a session token (`?t=…`), or an
unredacted console capture in a report.** See the capture-scrubbing guidance in
[CONTRIBUTING.md](CONTRIBUTING.md#sharing-captures-safely).

## Supported versions

The project is pre-1.0 and moves fast. Only the `main` branch is supported —
fixes land there, and there are no backports.

## Known limitations — by design, not bugs

These are documented in the README's security section and are **not** what the
process above is for. Reporting them isn't a vulnerability report; improving
them is very welcome as a PR.

- The browser UI uses HTTPS and defaults to loopback. Its self-signed
  certificate is regenerated on each start. Verify the fingerprint logged at
  startup before trusting it, or provide a certificate trusted by your clients
  with `--tls-cert` and `--tls-key`. The HTTP listener redirects page requests
  and serves no authenticated endpoints in the default configuration.
- The optional 30-day remembered sign-in is granted to one browser at a
  time. The browser keeps the key in an HTTPS-only, HttpOnly cookie, and the
  server keeps an encrypted credential file. Someone with both can use the
  saved BMC credentials. Signing out revokes the saved sign-in.
- Browser sign-in verifies the submitted credentials with the BMC. One
  browser session is active at a time and expires server-side after 12 hours
  by default. A takeover revokes the previous browser session and the new
  session requires a fresh BMC login. Launch-time mode still uses a per-run
  token in its initial URL for local workflows.
- **Certificate pinning is the only transport authentication** to the BMC. The
  BMC's certificate is self-signed and typically expired, so it cannot be
  validated against a CA. Learn the pin over a network you trust; a mismatch
  aborts the connection.
- **Anyone who reaches the UI controls the machine.** There is no per-user
  authorisation model — it is a single-operator local tool.

## What is in scope

Things that would genuinely surprise an operator, for example:

- Bypassing the session token or the same-origin check.
- Certificate pinning that can be defeated, or a pin mismatch that fails open.
- Injection into the web UI — for instance BMC-supplied text (usernames, FRU
  strings, certificate fields) reaching the DOM unescaped.
- Credentials leaking into logs, error messages, or process arguments.
- Path traversal or arbitrary file read/write through the virtual-media upload
  or the server-side mount path.
- Memory-safety or panic-on-malformed-input bugs in the protocol and codec
  parsers, which handle untrusted data from the BMC.

## A note on your own deployment

If your BMC still has vendor-default credentials, change them before anything
else. That single step matters more than everything in this file.
