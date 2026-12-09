//! The mechanisms more than one module reads, declared here, the lowest
//! capability they share (ADR-0068, amendment 2026-12-04): each that an
//! identify technology reads and its authenticate sibling checks — api-key,
//! certificate, jwt, kerberos, ntlm, oidc, saml, ssh-key — and the ones
//! several technologies name: a bare username, a bearer token, the sender a
//! broker delivered as, and a TLS client certificate's handshake.
//!
//! A mechanism one module implements is declared by that module, as
//! `xmip-core-identify-ip`'s `ip` is; one each authenticate module answers
//! for alone, by it, as `basic`. Every name is the last segment of the
//! repository that implements it, so a configuration's word and the module
//! cannot drift apart.

use xcore::Assurance::{Authenticates, Identifies};
use xcore::IdentityClass::{Federated, HighAssurance, SharedSecret};
use xcore::Layer::Transport;
use xcore::Mechanism;

/// The module these are declared by.
const MODULE: &str = env!("CARGO_PKG_NAME");

/// RFC 8446. The channel proves the client.
#[must_use]
pub fn mutual_tls() -> Mechanism {
    Mechanism::declare(
        MODULE,
        "mutual-tls",
        HighAssurance,
        Transport,
        Authenticates,
    )
}

/// RFC 4559 Negotiate/SPNEGO, and GSSAPI over SFTP, NFS, Kafka and
/// PostgreSQL. One mechanism, many carriers.
#[must_use]
pub fn kerberos() -> Mechanism {
    Mechanism::declare(MODULE, "kerberos", HighAssurance, Transport, Authenticates)
}

/// An X.509 certificate outside a TLS handshake — S/MIME in AS2, an OPC UA
/// application instance certificate.
#[must_use]
pub fn certificate() -> Mechanism {
    Mechanism::declare(
        MODULE,
        "certificate",
        HighAssurance,
        Transport,
        Authenticates,
    )
}

/// SSH-2 public key. RFC 4252.
#[must_use]
pub fn ssh_key() -> Mechanism {
    Mechanism::declare(MODULE, "ssh-key", HighAssurance, Transport, Authenticates)
}

/// OIDC Core 1.0.
#[must_use]
pub fn oidc() -> Mechanism {
    Mechanism::declare(MODULE, "oidc", Federated, Transport, Authenticates)
}

/// The sender a message broker delivered a message as — AMQP's `user-id`,
/// IBM MQ's `UserIdentifier`, SQS's `SenderId` — which the broker checked
/// against the connection it authenticated. Vouched where Xmip's own
/// connection proved the broker, claimed otherwise (ADR-0019, amendment
/// 2026-10-31).
#[must_use]
pub fn broker() -> Mechanism {
    Mechanism::declare(MODULE, "broker", Federated, Transport, Authenticates)
}

/// RFC 6750 — carriage, not issuance.
///
/// `sharedSecret` rather than `federated` on purpose. A bearer token by
/// itself proves possession and nothing else; whether an issuer stands
/// behind it is a fact about `oauth2` or [`oidc`], which are separate
/// mechanisms for exactly that reason.
#[must_use]
pub fn bearer() -> Mechanism {
    Mechanism::declare(MODULE, "bearer", SharedSecret, Transport, Authenticates)
}

/// No standard. Vendor convention, universally.
#[must_use]
pub fn api_key() -> Mechanism {
    Mechanism::declare(MODULE, "api-key", SharedSecret, Transport, Authenticates)
}

/// The name [`username`] is declared under: what a verifier of a user's
/// password compares a bare user name's mechanism with, without declaring it.
pub const USERNAME: &str = "username";

/// A username presented without a proof — an FTP `USER`, a SASL name, the
/// user half of a Basic credential. The proof, where one follows, is
/// `password`'s.
#[must_use]
pub fn username() -> Mechanism {
    Mechanism::declare(MODULE, USERNAME, SharedSecret, Transport, Identifies)
}

/// RFC 7519 as a transport credential — a `Bearer` token with a signature
/// the node can check.
#[must_use]
pub fn jwt() -> Mechanism {
    Mechanism::declare(MODULE, "jwt", Federated, Transport, Authenticates)
}

/// SAML 2.0, an assertion signed by an identity provider.
#[must_use]
pub fn saml() -> Mechanism {
    Mechanism::declare(MODULE, "saml", Federated, Transport, Authenticates)
}

/// `NTLMv2`. A challenge and a response over the stored NT hash.
#[must_use]
pub fn ntlm() -> Mechanism {
    Mechanism::declare(MODULE, "ntlm", SharedSecret, Transport, Authenticates)
}

/// Every mechanism declared here, each once: what the program collects
/// beside the ones its other modules declare.
#[must_use]
pub fn declared() -> Vec<Mechanism> {
    vec![
        mutual_tls(),
        kerberos(),
        certificate(),
        ssh_key(),
        oidc(),
        broker(),
        bearer(),
        api_key(),
        username(),
        jwt(),
        saml(),
        ntlm(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_and_layer_come_from_the_mechanism_not_from_configuration() {
        assert_eq!(mutual_tls().class(), HighAssurance);
        // An API key is a shared secret however anyone would prefer to
        // describe it, and there is no setter to argue with.
        assert_eq!(api_key().class(), SharedSecret);
    }

    #[test]
    fn a_bearer_token_proves_possession_and_not_an_issuer() {
        assert_eq!(bearer().class(), SharedSecret);
        assert_eq!(oidc().class(), Federated);
    }

    #[test]
    fn each_is_declared_once_by_this_module() {
        let declared = declared();
        assert!(xcore::mechanism::Declared::collect(declared.clone()).is_ok());
        assert!(
            declared
                .iter()
                .all(|mechanism| mechanism.module() == "xmip-core-identify")
        );
    }
}
