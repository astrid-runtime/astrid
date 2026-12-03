//! Bind a reply to the kernel session, operation topic and individual request.
use vstd::prelude::*;

verus! {

pub(super) struct ExpectedReply<'a> {
    pub(super) source: u128,
    pub(super) topic: &'a str,
    pub(super) request_id: &'a str,
}

impl ExpectedReply<'_> {
    pub(super) fn select<V, T, R, D>(
        &self, source: u128, topic: &str, payload: &V, request_id: R, decode: D,
    ) -> (out: Option<T>)
        where R: FnOnce(&V) -> Option<&str>, D: FnOnce(&V) -> Option<T>,
        requires
            (source == self.source && topic@ == self.topic@) ==> request_id.requires((payload,)),
            forall |id: Option<&str>| request_id.ensures((payload,), id)
                && (id matches Some(value) && value@ == self.request_id@)
                && source == self.source && topic@ == self.topic@
                ==> decode.requires((payload,)),
        ensures
            source != self.source || topic@ != self.topic@ ==> out.is_none(),
            source == self.source && topic@ == self.topic@ ==> exists |id: Option<&str>|
                #[trigger] request_id.ensures((payload,), id)
                && (if id matches Some(value) && value@ == self.request_id@ {
                    decode.ensures((payload,), out)
                } else {
                    out.is_none()
                }),
    {
        if source != self.source || topic != self.topic {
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
