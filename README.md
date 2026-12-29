# xmip-core-identify

The first gate: who is claimed. It reads a claim out of an arrival — passed
by the sender, inferred from configuration, or detected in what is there — on
the transport layer and, once the connection may send, in the content of the
Xmip Stream, and hands it on. No Xmip Message exists before both are settled
(ADR-0013, amendment 2026-12-29).

Identification proves nothing. Whether the claim holds is the next gate's
question, and the two are kept apart because the estate needs them apart: X12
identifies and never authenticates, and a record that cannot tell a claim from
a proof cannot settle a dispute. It does not know the Party.

ADR-0019 orders the three gates and ADR-0050 makes each technology under this
repository one mechanism at this gate; `architecture.toml` names them.

Identification is inward alone. What Xmip presents outward, a Send
Location's identity, is the presenters of `xmip-core-authenticate`'s
mechanism modules (ADR-0019 clause 3).

`xmip-service` links the identifiers that need no configuration, `ip`,
`jwt`, `api-key`, `username` and `certificate`, each behind its
`identify-<technology>` feature, and the `broker` identifier in every build
([built, in the assembled service](../../../../doc/architecture/estate-map.md#arrival)).
It links none of the others.

## What both gates read, read once

A technology at this gate and its sibling at the next read the same bytes,
and neither may depend on the other (ADR-0044), so the reading is here and
both call it:

- `api_key` — the name an API (application programming interface) key with
  no ID of its own goes by.
- `authorization` — the `Authorization` header: the scheme, Basic's two
  halves, a quoted parameter list (RFC 7235, RFC 7616), a bearer token's
  short form.
- `evidence` — every name a claim carries across the gates, evidence and
  proof, declared once for the gate that writes it and the one that reads it.
  A `Presented` claim answers `evidence(name)` and `proof(name)` for them,
  the one lookup every verifier uses.
  A name a transport writes on the arrival — the peer's address, a header,
  the TLS (Transport Layer Security) peer certificate, the SSH (Secure
  Shell) exchange — is `context::property`'s, not this crate's (ADR-0019,
  amendment 2026-09-24).
- `mechanism` — the mechanisms more than one module reads, declared here,
  the lowest capability they share: each an identify technology reads and
  its authenticate sibling checks, and a bare username, a bearer token, a
  broker's sender and a TLS client certificate's handshake. A mechanism one
  module implements is declared by that module (ADR-0068, amendment
  2026-12-04).
- `principal` — user and service principal names, read and compared one way
  (ADR-0054).
- `jwt` — the compact JWT (JSON Web Token) a property carries, under its
  scheme or bare, and the principal name its claims name (ADR-0054). The
  token itself — its parts, its base64url, its claims set with every member
  named once — is `xmip-core-library-jose`'s (`jose::jwt::Token`), the one
  read the second gate verifies too, and this crate's error takes its
  failures with `From` (ADR-0050, amendment 2026-11-16).
- `kerberos` — the `Negotiate` token to its AP-REQ's ticket, Kerberos's
  application request: SPNEGO (the Simple and Protected GSS-API Negotiation
  Mechanism), GSS-API (Generic Security Service API) or bare, the service,
  the realm, the sealed cipher.
- `saml` — a SAML (Security Assertion Markup Language) assertion's base64
  and the principal it names.

`kerberos` carries a public `fixture` module that builds the bytes a client
makes, for both gates' tests; it verifies nothing.

The NTLM (NT LAN Manager) messages are not read here: their layout is
`xmip-core-library-ntlm`'s, which `ntlm` at both gates and the SMB transport
read and write through, and this crate's error takes its failures with
`From` (ADR-0050, amendment 2026-09-24).

## Also here

- `broker` — the `broker` identifier, in every build: the sender a message
  broker delivered a message as, read from the field its transport wrote,
  with the transport's word that it proved the broker handed on as proof to
  the `broker` authenticator (ADR-0019, amendment 2026-10-31).
- `text` — a Stream's content as a technology that reads a claim in it
  reads it: content that could not be read is an error, never content that
  names nothing.
