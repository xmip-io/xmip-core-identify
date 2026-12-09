//! A Stream arriving, as the transport gates see it: before a Message exists.

use std::fmt;
use xcore::Arriving;

/// A Stream arriving, and everything readable about it before a Message exists.
///
/// How it got here, where it came from, and whatever the transport can say
/// about the connection — header values, a certificate subject, a peer
/// address, the path a file was dropped on. **Not its content**: the
/// transport gates run before anything of it is read or kept, so an
/// identifier cannot parse what an unauthorized sender sent
/// (`runtime-model.md` section 5), and the type holds that. A mechanism that
/// needs the content is a message mechanism
/// ([`MessageIdentifier`](crate::MessageIdentifier)).
///
/// Deliberately untyped beyond that. Each transport has its own vocabulary and
/// each [`TransportIdentifier`](crate::TransportIdentifier) knows which names
/// its mechanism cares about; enumerating them centrally would mean every new
/// transport editing this crate.
pub struct StreamArrival<'a> {
    arriving: Arriving,
    source_uri: &'a str,
    properties: &'a [(String, String)],
}

/// The arrival's kind and the names of its properties, never their values
/// nor its source: an `Authorization` header, an API key in a header or in
/// the source's query is a secret.
impl fmt::Debug for StreamArrival<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamArrival")
            .field("arriving", &self.arriving)
            .field(
                "properties",
                &self
                    .properties
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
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
        }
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

    /// Where it came from. The identity of a drop folder is its path, so this
    /// is a claim on its own for the `circumstance` mechanism.
    #[must_use]
    pub const fn source_uri(&self) -> &str {
        self.source_uri
    }

    #[must_use]
    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn properties(&self) -> impl Iterator<Item = (&str, &str)> {
        self.properties
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}
