//! The state protected by the native audit admission ticket mutex.
use vstd::prelude::*;

verus! {

#[derive(Clone)]
pub(super) enum AdmitState {
    Pending,
    Durable,
    Failed(String),
    Abandoned,
}

impl AdmitState {
    /// Only the first settlement may replace the pending state.
    pub(super) fn settle(&self, result: Result<(), String>) -> (next: Option<Self>)
        ensures next == if self is Pending {
            Some(match result { Ok(()) => Self::Durable, Err(error) => Self::Failed(error) })
        } else { None },
    {
        match self {
            Self::Pending => Some(match result {
                Ok(()) => Self::Durable,
                Err(error) => Self::Failed(error),
            }),
            _ => None,
        }
    }

    /// A timeout races the writer under the same mutex.
    pub(super) fn abandon(&self) -> (next: Option<Self>)
        ensures next == if self is Pending { Some(Self::Abandoned) } else { None },
    {
        match self {
            Self::Pending => Some(Self::Abandoned),
            _ => None,
        }
    }
}

}
