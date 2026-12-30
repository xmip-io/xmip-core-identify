# xmip-core-identity

Xmip's identity: who is claimed, whether the claim is true, and what a true
identity may do. Identity is the module; `identify`, `authenticate` and
`authorize` are its features, in that order on every arriving stream
(ADR-0019; ADR-0011 and ADR-0050, amendments 2026-12-30). What the three share
is here, and each technology is a repository of its own,
`xmip-core-identity-<technology>`, mounted beside this source.

## Identify

The first gate: who is claimed. It reads a claim out of an arrival — passed
by the sender, inferred from configuration, or detected in what is there — on
the transport layer and, once the connection may send, in the content of the
Xmip Stream, and hands it on. No Xmip Message exists before both are settled
(ADR-0013, amendment 2026-12-29).

Identification proves nothing. Whether the claim holds is the next gate's
question, and the two are kept apart because the estate needs them apart: X12
identifies and never authenticates, and a record that cannot tell a claim from
a proof cannot settle a dispute. It does not know the Party.

ADR-0019 orders the three gates and ADR-0050 makes each technology one
mechanism, each gate it stands at a feature of it; `architecture.toml` names
them.

Identification is inward alone. What Xmip presents outward, a Send
Location's identity, is the presenters of the mechanism modules (ADR-0019 clause 3).

`xmip-service` links the identifiers that need no configuration, `ip`,
`jwt`, `api-key`, `username` and `certificate`, each behind its
`identity-<technology>` feature, and the `broker` identifier in every build
([built, in the assembled service](../../../../doc/architecture/estate-map.md#arrival)).
It links none of the others.

### What both gates read, read once

What a technology is at this gate and at the next reads the same bytes, and
neither may depend on the other (ADR-0044), so the reading is here and both
call it:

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
  the base they share: each a technology reads at this gate and checks at
  the next, and a bare username, a bearer token, a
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

### Also here

- `broker` — the `broker` identifier, in every build: the sender a message
  broker delivered a message as, read from the field its transport wrote,
  with the transport's word that it proved the broker handed on as proof to
  the `broker` authenticator (ADR-0019, amendment 2026-10-31).
- `text` — a Stream's content as a technology that reads a claim in it
  reads it: content that could not be read is an error, never content that
  names nothing.

## Authenticate

Authentication in both directions, one module per mechanism mounted beside
this source. Inward it is the middle gate: is the claim true. Handed the
claim the first gate read out of an arrival and what the Receive
Location declared it takes, it verifies what was presented and resolves it
to a Party, or refuses. Outward, Xmip presents the identity a Send Location
resolves to (ADR-0019 clause 3) and the far side does its own checking: the
owner, 2026-12-04, *outwards we just have to present an identity. It is no
joke.* A mechanism's module holds both sides, the `Authenticator` that
checks it inward and the `Presenter` that presents it outward (the owner,
the same day: *Each authentication should be in its module aka repo*;
ADR-0019 and ADR-0068, amendments 2026-12-04).

ADR-0019 governs identity in both directions, ADR-0050 makes each module
under this repository one mechanism at this gate, and `architecture.toml`
names them. Identity per technology, against the standards, is
[doc/identity-by-technology.md](doc/identity-by-technology.md).

### The mechanisms

| Module | Inward, it proves | Outward, it presents |
| --- | --- | --- |
| `api-key` | a key against the hashed secret store, with its expiry | the key as held, in a field the protocol names |
| `aws-sigv4` | a request signed by AWS Signature Version 4, against the secret held for its access key ID | a request signed so, in `Authorization` |
| `azure-sas` | a Shared Access Signature, against its policy's key | a token made with the policy's key, in `Authorization` |
| `azure-shared-key` | a request signed by Azure Storage Shared Key, against the account key | a request signed so, in `Authorization` |
| `basic` | HTTP Basic's user and password, against the password store | `Basic`, in `Authorization` |
| `bearer` | an opaque token, against the hashed secret store | `Bearer`, in `Authorization` |
| `caching-sha2-password` | MySQL's `caching_sha2_password` login | a `password` identity, answering that plugin |
| `certificate` | a chain to a held anchor whose leaf key signed this arrival | nothing |
| `digest` | an HTTP Digest response, against the stored `HA1` | nothing |
| `jwt` | a JWS: its signature, window, issuer and audience | nothing |
| `kerberos` | an AP-REQ, against the node's keytab | nothing (open problem 288) |
| `ldap` | a user and password, by a simple bind at a directory | nothing |
| `mutual-tls` | what the TLS handshake proved, narrowed by issuer | a client certificate and its key, in the handshake |
| `mysql-native-password` | `mysql_native_password`'s answer | a `password` identity, answering that plugin |
| `ntlm` | an `NTLMv2` response, against the NT hash | a `password` identity, as an `NTLMv2` logon |
| `oauth2` | a token, by introspection at the authorization server | nothing |
| `oidc` | an ID token, against a held key set and a nonce | nothing |
| `pam` | a user and password, through a PAM stack | nothing |
| `password` | a user and password against the password store, SASL PLAIN among them | a password in a login, or SASL PLAIN |
| `saml` | an assertion's signature and conditions | nothing |
| `scram` | a SCRAM-SHA-256 or -512 exchange, against the stored verifiers | the same exchange, as the client |
| `ssh-key` | an SSH signature, against the held `authorized_keys` lines | SSH public key user authentication |
| `windows` | a user and password, through the host's own logon | nothing |

Each module's README says what of its mechanism is not built.

**What `xmip-service` links.** Inward, `mutual-tls`; a user name by its
password, in a Basic credential or as a login takes it, and an API key, each
proven by the secret the Party's `receive` identity names
(`runtime::party_secret`), under the mechanisms `username` and `api-key`; and
beside them `circumstance` and `broker`, which every build carries, and `ip`,
a sender's address, claimed and never proven
([built, in the assembled service](../../../../doc/architecture/estate-map.md#arrival)):
a Receive Location accepting any other mechanism is refused as the node
starts, since *no authenticator this node was built with verifies it*
(open problem 33). Outward, every module above that presents, each behind
the feature `identity-<mechanism>` a site names; a transport whose own
secret goes out in a form of its own brings that form's presenter, as
`transport-http` brings `identity-basic`. The inward sides a far end
steps a client through (below) serve the far ends the service's tests and
the System Tests stand.

### Presenting outward

`identity::authenticate::present` is the outward side's one trait. A protocol carries
an identity in a `Frame` — an HTTP `Authorization` value, SASL, a login, a
key, a TLS client certificate, SSH user authentication, a security token or
a login plugin's answer — and a technology declares the frames it carries
(`transport::Configured::FRAMES`). A `Presenter` declares its `Form`s, each
a frame and the name it goes by there, and for one identity, its value and
the secret proving it, says what goes in the frame a `Step` at a time,
answering the far side's challenge. The transport keeps only the framing.
A presenter is told the `Channel` it presents on, and one whose standard
forbids a clear channel refuses there, as SASL PLAIN does (RFC 4616
section 5), except to this machine: `localhost` or a loopback address, where
nobody is on the path. That one rule is `present::kept_secret`, and every
presenter that says a secret as it is held asks it. What it says, `Said`, is never printed and is zeroed as it is
dropped.

`Presenters` is what the composition root hands the runtime: every
presenter the build links, found by the mechanism of the identity it
presents (`Presenter::presents`) and the frames a technology carries. A
presenter may present another mechanism's identity: `ntlm`,
`mysql-native-password` and `caching-sha2-password` present a `password`
identity, since a user and a password are what they prove and the
protocol is only how. Which identity a Send Location presents, its own
secret or a Party's, is resolved once as the node starts (ADR-0019,
amendment 2026-12-03).

### A far end's inward side

`identity::authenticate::admit` is how a far end that logs a client in, or takes a
signed request, asks and never answers for itself (ADR-0068, amendment
2026-12-04). It is handed an `Admit`: `Gated` puts each mechanism's
`Inward` side, from its module, before the gates (`Gates`). The far end
opens each exchange with what it knows (`Opening`: the channel, the user
its protocol named first, a nonce it issued) and steps the client's
messages through it. The mechanism turns what the client finally presents
into a claim carrying its proof (`Claim::Presented`), which passes
identify, authenticate and authorize as every arrival does, and only a
claim the chain passed is `Answer::Admitted`. A far end standing alone has
one authenticator for its gates (`Proving`).

### The mechanisms declared

A mechanism is declared by the module that implements it
(`Mechanism::declare`, naming the module), and the program collects what it
links: two modules declaring one name refuse the node, naming both
(`xcore::mechanism::Declared::collect`; ADR-0068, amendment 2026-12-04).
`identity::authenticate::mechanism` declares the two no module of their own
implements, `circumstance` and `peer-credentials`, and `password`, which
several modules here present or check; it re-exports those the identify
capability declares for every module that reads or checks them
(`identity::identify::mechanism`). A mechanism one module here implements alone is
declared by that module's `mechanism()`, as `basic`'s is.
`mechanism::declared()` is every one the capability declares, its own and
identify's, each once: what the runtime hands the Security Report to find
a cluster's mechanisms by (ADR-0022, amendment 2026-12-09).

### The gate

The Party is the output, never the input. Anonymous is an authenticated
outcome, not a skipped gate. Authentication happens once, where the claim
arrives; whether the Party may do what it is about to do is authorization's
question, asked every time. A Receive Location's mechanisms are a closed
set: a claim under another is refused and tried against none
(`Refusal::MechanismNotDeclared`). One that names its Parties
(`Acceptance::from_party`) refuses a verified identity resolving to another
Party, `PartyNotPermitted`, or to none, `NoParty`: its closed set is of
identities as well as mechanisms (ADR-0019 clause 1, amendment 2026-10-19).

Only a proven or vouched identity resolves to a Party. A claim nothing
proved — an ISA06, a drop folder's circumstance — is a name anyone can
write, so it is authenticated as claimed and resolves to none, and a
Receive Location that names its Parties refuses it with `NoParty` rather
than letting it in as a default identity (the owner, 2026-11-10; ADR-0019,
amendment 2026-11-11).

The gate hands a claim to the authenticator whose mechanism has the claim's
name, and to no other; a verifier does not ask again which mechanism it was
handed. The verifiers of a user's password — `basic`, `digest`, `ldap`,
`pam`, `password`, `scram`, `windows` — read a claim filed under their own
name or a bare user name filed under `username`, through
`identity::authenticate::account::user_claim`; and `account::same_account` is the one
refusal of a claim whose `principal.user` evidence names another account
than the one the verifier read.

A `Conclusion` may say who the proof proved where the claim could not: a
Kerberos ticket's claim names the service, and its client is sealed. The
gate records that as the identity's value and resolves the Party by it,
never by the value claimed.

A verifier is handed `identity::identify::Presented` and names it from `identify`:
this crate re-exports nothing of the first gate's (the owner, 2026-09-24).

### What every build verifies

**A drop folder's circumstance.** `identity::authenticate::Circumstance` verifies the
`circumstance` mechanism, a drop folder's implied identity (ADR-0019 clause
7; `terminology.md`, *Implied identity*). Where nothing identified anything
— a dropped file, a raw socket — the runtime infers the place the Stream
came from as the transport identity; every node infers one, so every build
of `xmip-service` carries this verifier, and a Receive Location takes it
only where its `accept.mechanism` names `circumstance` (the owner,
2026-10-19). It refuses a circumstance a sender passed or that was detected
— nothing a sender writes can be its own drop folder — and one naming no
place, and answers *claimed*: who may write in the folder is the operating
system's permissions (ADR-0019 and ADR-0050, amendments 2026-10-20).

**The sender a broker delivered as.** `identity::authenticate::Broker` verifies the
`broker` claim: the sender a message broker delivered a message as, AMQP's
`user-id`, IBM MQ's `UserIdentifier` or SQS's `SenderId` (ADR-0019,
amendment 2026-10-31). *Vouched* where the transport says its own
connection proved the broker and names it, *claimed* where it says nothing,
and refused where the claim was not read out of a delivery, names no
sender, or the transport's word is another. A Receive Location takes it
only where its `accept.mechanism` names `broker`.

**The operate plane's caller.** Every node's operate listener proves every
caller it serves, and the runtime runs its caller's claim through
`identity::authenticate::authenticate` like any arrival's (ADR-0009, amendment
2026-11-01). `identity::authenticate::Handshake` is the one rule for a `mutual-tls`
handshake: proven where the `mutual-tls.handshake` proof the transport that
terminated it wrote says `verified` and the subject is not empty, refused
otherwise; the `mutual-tls` module asks it before it narrows by issuer.
`identity::authenticate::PeerCredentials` verifies `peer-credentials`, the account the
operating system names for a local endpoint's peer: proven for a claim
*detected*, read from the connection, naming an account, with the node's
`peer-credentials.system` proof saying `verified`; refused where it was
passed or inferred, names no account, or the word is missing or another.

### The clock, the window and what was presented before

`identity::authenticate::clock` is the one time every verifier reads and the one
window it holds what was presented to: from `not_before` until just before
`not_on_or_after`, as RFC 7519 and SAML Core say, widened by a leeway at both
ends. The time is
the estate's one clock, `xcore::SystemClock`, read in the seconds the
window counts.

`identity::authenticate::claims` is the one set of checks a signed token or assertion
is held to: `Expected` takes the issuer and the audience a verifier needs,
both required; `current` refuses one with no expiry or outside its window,
`within` holds a window that is optional by its standard. `jwt`, `oidc`,
`oauth2` and `saml` call them. `identity::authenticate::replay` is the one cache of
what was presented once: a key is kept until it would expire anyway, and a
cache full of keys that still matter refuses the next rather than forget
one. `saml` spends an assertion's `ID` there and `kerberos` an
authenticator.

### The stores

`identity::authenticate::store` (`CredentialStore`) is the password store the
password-shaped verifiers share — `password`, `basic`, `digest` and `scram`
— holding a SCRAM verifier, SHA-256 and SHA-512 where a user was enrolled
under it, and never the password; it derives RFC 5802's keys once, which
`scram` computes both sides with. `identity::authenticate::secret` is the hashed
secret store with expiry `api-key` and `bearer` verify against: a secret
the node minted with full entropy, kept as its SHA-256 under the name it was
issued to. Their SHA-256, HMAC and PBKDF2 are the estate's one,
`codec::digest` (ADR-0044, amendment 2026-11-13).

### JOSE is the library's

`jwt` and `oidc` verify a JWS with the same keys, and the keys are
`xmip-core-library-jose`'s (`jose::jwk`, its `key` feature): HS256, RS256
and ES256 keys, a key set read from a JSON Web Key Set document, and one
rule for choosing a key — the one the token names, which must serve its
algorithm, or every key of the algorithm where it names none. The token they
read is the library's `jose::jwt::Token`, the first gate's read. This crate
keeps what a gate makes of a token — the window, the issuer and the audience
(`claims`, `clock`) — and its error takes the library's failures with
`From` (ADR-0050, amendment 2026-11-16).

### X.509, behind a feature

What `certificate` and `mutual-tls` both need lives here (ADR-0044) and off
by default: the `x509` feature turns on `identity::authenticate::x509` — a chain read
from PEM (`codec::pem`), its names, validity and alternative signature's
extensions read by the estate's one certificate reader
(`tls::certificate`, ADR-0033, amendment 2026-11-13), walked to a held
anchor by webpki over ring, its validity and its CRLs checked offline
(ADR-0045), a CRL past its `nextUpdate` refused as expired rather than read
as clean, and whether a certificate names a claim — by its subject, a DNS
name or a user principal name (`x509::name`) — and whether the sender holds
the leaf's key and signed this arrival with it, `x509::possessed`: the
`certificate.signature` over the `certificate.signed` attributes — a CMS
SignerInfo's signed attributes, read by the estate's X.690 reader — whose
one `messageDigest` must be the `certificate.digest` the transport measured
of this arrival's content, so a signature the holder made over an earlier
arrival is refused, and the proofs carry attributes and a digest, never the
content; a chain alone is anyone's to forward (ADR-0019, amendment
2026-11-11). The leaf's classical key is the one checked, hybrid or not.
The `mint` leaf signs with its own key for a test (`Issued::sign`,
`Issued::possessing`, `signed_attributes`, `content_digest`). The
distinguished name itself, `Name`, compared by its attributes in any order,
and a leaf's fingerprint are `xmip-core-library-tls`'s, read once where a
transport that terminates TLS reads them, and `x509` re-exports `Name`
(ADR-0033, amendment 2026-10-19). No other module carries any of it. The
`mint` feature, for tests only, issues roots, intermediates, leaves and
CRLs with fresh keys so that every verifier tests against a chain minted
the same way; it ships in no build. The crate tests its own module through
a dev-dependency on itself with `mint` on, which is how Cargo turns a
feature on for the tests alone.

`x509-alt` adds the alternative, post-quantum signature a hybrid certificate
carries (ITU-T X.509 (10/2019) clause 9.8): ML-DSA in its three parameter
sets, verified by aws-lc-rs along the very path the classical walk proved,
under a policy of ignored, where present or required. Its own feature
because ring has none, so a package is quantum-ready or not (ADR-0033,
amendment 2026-09-18). Composite signatures are not built.

## Authorize

The last gate: may this true identity do this, here. It is asked before any
actual work at three points, each an `Action` — whether this connection may
post here (`Receive`), whether this Party's work may run in this Work
Process (`Process`), whether Xmip may present this identity to that target
(`Send`) — and answers with a `Decision`. The runtime asks `Receive` as a
Stream arrives and `Send` as a Send Location delivers; no runtime asks
`Process` yet.

Authorization verifies nothing presented; it is handed an authenticated
identity and decides. It is not a role model: a Party is recognized, a role is
granted (ADR-0009).

ADR-0019 orders the gates and ADR-0050 makes each technology under this
repository one mechanism at this gate; `architecture.toml` names them.
`xmip-service` links the `location` policy, behind `identity-location`
([built, in the assembled service](../../../../doc/architecture/estate-map.md#arrival)),
and none of the other technologies here.

### A grant, never a constraint, opens the gate

Every `Attempt` carries the time it is attempted, given to `Attempt::new`.
`Freshness` refuses an identity proven too long before that time, one that
does not say when it was proven, and one proven after it; a fresh identity
gets no opinion from it. A constraint never counts as a permit, so
`Freshness` beside policies that all abstain is a denial: the gate opens
only where a policy grants.

### One admission for every plane

`identity::authorize::plane::admit` is the admission every plane Xmip serves its own
parts asks after its handshake and before it reads a call: from who the
connection proved and its standing, ranked least first, against the plane's
`Rule`s — the least standing that may ask an action and an operation, `*`
the action's every other. Nothing proved asks nothing, an operation no rule
names is refused. The Storage wire and a node's operate listener ask it
(ADR-0009, amendment 2026-10-29).

### One subject, one evidence walk

`identity::authorize::subject::Subject` is whom a rule is about in every technology —
anyone, a Party, or a recorded value under one mechanism or any — matched
one way and said one way in a denial: `anyone`, `Party <id>`, `'<value>'`,
`<mechanism>='<value>'`. `acl`, `artifact` and `contract` name it as it is;
`role` extends it with a claim and an organizational unit (`Assignee`). A
policy that reads evidence reads it through `identity::authorize::record::evidence`,
or an engine the record written there: one entry per value, never split and
none left out, so `abac`, `policy`, `rbac`, `role`, `cedar` and `opa` all
read every one of a caller's groups. `claim` judges the message identity
only, as its layer says (ADR-0050 section 5); the transport-layer policies
that read evidence read both layers. The gate asks a message-layer policy
where there is a message identity or the attempt names a Contract, so
content bound to a Contract is judged even where the content proved no
identity of its own (`contract` then judges the transport's; ADR-0019,
amendment 2026-11-11).
