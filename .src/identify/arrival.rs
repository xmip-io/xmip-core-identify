//! A Stream arriving, as the transport gates see it: before a Message exists.

use crate::identify::Names;
use context::property::HTTP_URI;
use std::fmt;
use xcore::{Arriving, ScalarValue, Word};

/// A Stream arriving, and everything readable about it before a Message exists.
///
/// How it got here, where it came from, and whatever the transport can say
/// about the connection — header values, a certificate subject, a peer
/// address, the path a file was dropped on. **Not its content**: the
/// transport gates run before anything of it is read or kept, so an
/// identifier cannot parse what an unauthorized sender sent
/// (`runtime-model.md` section 5), and the type holds that. A mechanism that
/// needs the content is a message mechanism
/// ([`XmipStreamIdentifier`](crate::identify::XmipStreamIdentifier)).
///
/// Deliberately untyped beyond that. Each transport has its own vocabulary and
/// each [`TransportIdentifier`](crate::identify::TransportIdentifier) knows which names
/// its mechanism cares about; enumerating them centrally would mean every new
/// transport editing this crate.
pub struct StreamArrival<'a> {
    arriving: Arriving,
    source_uri: &'a str,
    properties: &'a [(String, String)],
    headers: &'a [(Word, ScalarValue)],
}

/// The arrival's kind and the names of its properties, never their values
/// nor its source: an `Authorization` header, an API key in a header or in
/// the source's query is a secret.
impl fmt::Debug for StreamArrival<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamArrival")
            .field("arriving", &self.arriving)
            .field("properties", &Names(self.properties))
            .field("headers", &Names(self.headers))
            .finish_non_exhaustive()
    }
}

impl<'a> StreamArrival<'a> {
    #[must_use]
    pub const fn new(
        arriving: Arriving,
        source_uri: &'a str,
        properties: &'a [(String, String)],
    ) -> Self {
        Self {
            arriving,
            source_uri,
            properties,
            headers: &[],
        }
    }

    /// The same arrival, with the headers its protocol delivered, each under
    /// the name it travels by: read where they lie, after what the transport
    /// observed. One whose value is no text is no claim, and is not read.
    #[must_use]
    pub const fn with_headers(mut self, headers: &'a [(Word, ScalarValue)]) -> Self {
        self.headers = headers;
        self
    }

    /// Pushed, detected or scheduled.
    ///
    /// An identifier reads this rather than assuming a caller. There is nobody
    /// on the other end of a scheduled pickup, so a mechanism that expects a
    /// presented credential has nothing to say about one.
    #[must_use]
    pub const fn arriving(&self) -> Arriving {
        self.arriving
    }

    /// The property `name` of a Stream pushed here; `None` of one Xmip
    /// fetched, whose token or key in play was Xmip's own.
    #[must_use]
    pub fn pushed(&self, name: &str) -> Option<&str> {
        (self.arriving == Arriving::Pushed)
            .then(|| self.property(name))
            .flatten()
    }

    /// Where it came from. The identity of a drop folder is its path, so this
    /// is a claim on its own for the `circumstance` mechanism. Whole, an API
    /// key in its query included: what a record keeps of it is
    /// [`StreamArrival::recorded_source`].
    #[must_use]
    pub const fn source_uri(&self) -> &str {
        self.source_uri
    }

    /// Where it came from, as the Xmip Stream made of it keeps it: the
    /// address without its user information. A transport writes the rest
    /// itself, the offset of a record or the row of a table in its query, and
    /// it stays; the query of a request is its sender's, and each parameter of
    /// it is a property of its own, so it is left out here.
    #[must_use]
    pub fn kept_source(&self) -> String {
        let source = if self.property(HTTP_URI).is_some() {
            self.source_uri
                .split_once('?')
                .map_or(self.source_uri, |(address, _)| address)
        } else {
            self.source_uri
        };
        let (scheme, rest) = without_user(source);
        [scheme, rest].concat()
    }

    /// Where it came from, as a record keeps it: the address without its
    /// user information and its fragment, and of its query each parameter's
    /// name with `…` for its value, since any of them may be a secret and
    /// none says that it is.
    #[must_use]
    pub fn recorded_source(&self) -> String {
        let whole = self
            .source_uri
            .split_once('#')
            .map_or(self.source_uri, |(before, _)| before);
        let (address, query) = whole
            .split_once('?')
            .map_or((whole, None), |(address, query)| (address, Some(query)));
        let mut recorded = String::with_capacity(whole.len());
        let (scheme, rest) = without_user(address);
        recorded.push_str(scheme);
        recorded.push_str(rest);
        for (at, pair) in query.into_iter().flat_map(|it| it.split('&')).enumerate() {
            recorded.push(if at == 0 { '?' } else { '&' });
            if let Some((name, _)) = pair.split_once('=') {
                recorded.push_str(name);
                recorded.push('=');
            }
            recorded.push('…');
        }
        recorded
    }

    #[must_use]
    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties()
            .find(|(candidate, _)| *candidate == name)
            .map(|(_, value)| value)
    }

    /// What the transport observed, then every header whose value is text.
    pub fn properties(&self) -> impl Iterator<Item = (&str, &str)> {
        let observed = self.properties.iter();
        let headers = self.headers.iter();
        observed
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .chain(headers.filter_map(|(name, value)| match value {
                ScalarValue::Text(text) => Some((&**name, &**text)),
                _ => None,
            }))
    }
}

/// `address` in two: its scheme with what follows it, and the rest without
/// its user information.
fn without_user(address: &str) -> (&str, &str) {
    let Some(at) = address.find("://").and_then(|at| at.checked_add(3)) else {
        return ("", address);
    };
    let (scheme, rest) = address.split_at(at);
    let authority = rest
        .split_once('/')
        .map_or(rest, |(authority, _)| authority);
    let user = authority.rfind('@').and_then(|at| at.checked_add(1));
    (
        scheme,
        user.and_then(|after| rest.get(after..)).unwrap_or(rest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_source_keeps_what_its_transport_wrote_and_no_query_of_a_request() {
        let request = [(HTTP_URI.to_string(), "/in?code=s3cret".to_string())];
        for (source, properties, kept) in [
            (
                "kafka://b:9092/orders/3?offset=41",
                &[][..],
                "kafka://b:9092/orders/3?offset=41",
            ),
            ("sftp://party:p@ss@host/out/a", &[], "sftp://host/out/a"),
            ("https://xmip/in?code=s3cret", &request, "https://xmip/in"),
            ("/in/a@b", &[], "/in/a@b"),
        ] {
            let arrival = StreamArrival::new(Arriving::Pushed, source, properties);
            assert_eq!(arrival.kept_source(), kept);
        }
    }

    #[test]
    fn a_recorded_source_keeps_no_user_information_and_no_value_of_its_query() {
        for (source, recorded) in [
            ("file:///in/a@b/c.edi", "file:///in/a@b/c.edi"),
            ("https://xmip/in", "https://xmip/in"),
            (
                "https://xmip/in?code=s3cret&to=a&s3cret#s3cret",
                "https://xmip/in?code=…&to=…&…",
            ),
            ("sftp://party:p@ss@host:22/out", "sftp://host:22/out"),
            ("ftp://s3cret@host", "ftp://host"),
            ("/in?s3cret", "/in?…"),
        ] {
            let arrival = StreamArrival::new(Arriving::Pushed, source, &[]);
            assert_eq!(arrival.recorded_source(), recorded);
            assert_eq!(arrival.source_uri(), source, "a gate reads it whole");
        }
    }
}
