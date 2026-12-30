//! The bytes a KDC and a client make, for the tests of whoever reads them:
//! public because both gates' tests need the same token and a fixture
//! copied twice drifts. They build bytes and verify nothing.
//!
//! Its own file since 2026-12-06, when `kerberos.rs` reached the estate's
//! size gate; its path, `crate::identify::kerberos::fixture`, is unchanged.

use asn1::{GENERAL_STRING, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE};
use asn1::{application, context, tlv};

use super::{AP_REQ, KERBEROS, SPNEGO, TICKET, TOKEN_AP_REQ};

/// `[number]` around `inner`.
#[must_use]
pub fn field(number: u8, inner: &[u8]) -> Vec<u8> {
    tlv(context(number, true), inner)
}

/// A `PrincipalName` of these components.
#[must_use]
pub fn principal_name(components: &[&str]) -> Vec<u8> {
    let strings: Vec<u8> = components
        .iter()
        .flat_map(|component| tlv(GENERAL_STRING, component.as_bytes()))
        .collect();
    let mut fields = field(0, &tlv(INTEGER, &[1]));
    fields.extend(field(1, &tlv(SEQUENCE, &strings)));
    tlv(SEQUENCE, &fields)
}

/// A bare AP-REQ whose ticket is for `service` in `realm`, sealed as
/// `aes256-cts-hmac-sha1-96` at key version 3 into `cipher`, with an
/// empty authenticator.
#[must_use]
pub fn ap_req(service: &[&str], realm: &str, cipher: &[u8]) -> Vec<u8> {
    ap_req_with(service, realm, cipher, &[])
}

/// The same, the authenticator sealed as `aes256-cts-hmac-sha1-96` into
/// `authenticator`.
#[must_use]
pub fn ap_req_with(service: &[&str], realm: &str, cipher: &[u8], authenticator: &[u8]) -> Vec<u8> {
    let sealed = |kvno: Option<u8>, cipher: &[u8]| {
        let mut sealed = field(0, &tlv(INTEGER, &[18]));
        if let Some(kvno) = kvno {
            sealed.extend(field(1, &tlv(INTEGER, &[kvno])));
        }
        sealed.extend(field(2, &tlv(OCTET_STRING, cipher)));
        tlv(SEQUENCE, &sealed)
    };
    let mut ticket = field(0, &tlv(INTEGER, &[5]));
    ticket.extend(field(1, &tlv(GENERAL_STRING, realm.as_bytes())));
    ticket.extend(field(2, &principal_name(service)));
    ticket.extend(field(3, &sealed(Some(3), cipher)));
    let ticket = tlv(application(TICKET), &tlv(SEQUENCE, &ticket));
    let mut request = field(0, &tlv(INTEGER, &[5]));
    request.extend(field(1, &tlv(INTEGER, &[AP_REQ])));
    request.extend(field(2, &tlv(0x03, &[0, 0, 0, 0, 0])));
    request.extend(field(3, &ticket));
    request.extend(field(4, &sealed(None, authenticator)));
    tlv(application(AP_REQ), &tlv(SEQUENCE, &request))
}

/// RFC 2743 framing around a mechanism's token.
#[must_use]
pub fn gss(mechanism: &[u8], inner: &[u8]) -> Vec<u8> {
    let mut token = tlv(OBJECT_IDENTIFIER, mechanism);
    token.extend_from_slice(inner);
    tlv(application(0), &token)
}

/// An AP-REQ as Kerberos's own GSS-API token.
#[must_use]
pub fn kerberos(ap_req: &[u8]) -> Vec<u8> {
    gss(KERBEROS, &[TOKEN_AP_REQ.as_slice(), ap_req].concat())
}

/// What a browser sends: SPNEGO offering Kerberos, `mechanism_token`
/// inside.
#[must_use]
pub fn spnego(mechanism_token: &[u8]) -> Vec<u8> {
    let init = tlv(
        SEQUENCE,
        &[
            field(0, &tlv(SEQUENCE, &tlv(OBJECT_IDENTIFIER, KERBEROS))),
            field(2, &tlv(OCTET_STRING, mechanism_token)),
        ]
        .concat(),
    );
    gss(SPNEGO, &tlv(context(0, true), &init))
}
