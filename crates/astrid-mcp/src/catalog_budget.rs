//! Charge catalog bytes before retaining a page or asking for another.

pub(super) struct CatalogBudget {
    remaining: usize,
}

impl CatalogBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    pub(super) fn remaining(&self) -> usize {
        self.remaining
    }

    pub(super) fn charge(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return false;
        }
        let Some(remaining) = self.remaining.checked_sub(bytes) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}
