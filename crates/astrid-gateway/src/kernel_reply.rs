//! Bind gateway management replies to their native publisher and request.
use vstd::prelude::*;

verus! {

pub(super) fn transport_matches(
    native: bool, expected: (u128, &str), actual: (u128, &str),
) -> (matched: bool)
    ensures matched == (native && expected.0 == actual.0 && expected.1@ == actual.1@),
{
    native && expected.0 == actual.0 && expected.1 == actual.1
}

pub(super) struct ExpectedReply<'a> {
    pub(super) source: u128,
    pub(super) topic: &'a str,
    pub(super) request_id: &'a str,
}

impl ExpectedReply<'_> {
    pub(super) fn select<V, T, R, D>(
        &self, native: bool, source: u128, topic: &str, payload: &V, request_id: R, decode: D,
    ) -> (out: Option<T>)
        where R: FnOnce(&V) -> Option<&str>, D: FnOnce(&V) -> Option<T>,
        requires
            (native && source == self.source && topic@ == self.topic@) ==> request_id.requires((payload,)),
            forall |id: Option<&str>| request_id.ensures((payload,), id)
                && (id matches Some(value) && value@ == self.request_id@)
                && native && source == self.source && topic@ == self.topic@
                ==> decode.requires((payload,)),
        ensures
            !native || source != self.source || topic@ != self.topic@ ==> out.is_none(),
            native && source == self.source && topic@ == self.topic@ ==> exists |id: Option<&str>|
                #[trigger] request_id.ensures((payload,), id)
                && (if id matches Some(value) && value@ == self.request_id@ {
                    decode.ensures((payload,), out)
                } else {
                    out.is_none()
                }),
    {
        if !transport_matches(native, (self.source, self.topic), (source, topic)) {
            return None;
        }
        let id = request_id(payload);
        match id {
            Some(value) if value == self.request_id => decode(payload),
            _ => None,
        }
    }
}

}
