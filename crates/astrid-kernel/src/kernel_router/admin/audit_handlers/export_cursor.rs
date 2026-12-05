//! Authenticate a continuation's position and retained-chain identity.

use astrid_core::{PrincipalId, SessionId};
use astrid_crypto::{ContentHash, KeyPair, Signature};

const DOMAIN: &[u8] = b"astrid/native-audit-export-cursor/v1\0";
const INVALID_CURSOR: &str = "invalid audit export cursor; restart from an index";

pub(super) struct CursorScope<'a> {
    pub(super) session: &'a SessionId,
    pub(super) principal: Option<&'a PrincipalId>,
    pub(super) prune_hash: Option<&'a ContentHash>,
}

impl CursorScope<'_> {
    pub(super) fn issue(&self, key: &KeyPair, next: u64, anchor: &str) -> String {
        let signature = key.sign(&self.transcript(next, anchor));
        format!("{next}:{anchor}:{}", signature.to_hex())
    }

    pub(super) fn open<'a>(
        &self,
        key: &KeyPair,
        cursor: &'a str,
    ) -> Result<(u64, &'a str), String> {
        let invalid = || INVALID_CURSOR.to_owned();
        let (position, signed_anchor) = cursor.split_once(':').ok_or_else(invalid)?;
        let (anchor, signature) = signed_anchor.rsplit_once(':').ok_or_else(invalid)?;
        let next = position.parse::<u64>().map_err(|_| invalid())?;
        let signature = Signature::from_hex(signature).map_err(|_| invalid())?;
        key.verify(&self.transcript(next, anchor), &signature)
            .map_err(|_| invalid())?;
        Ok((next, anchor))
    }

    fn transcript(&self, next: u64, anchor: &str) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(self.session.0.as_bytes());
        // Principal aliases are nonempty and contain no NUL.
        if let Some(principal) = self.principal {
            bytes.extend_from_slice(principal.as_str().as_bytes());
        }
        bytes.push(0);
        match self.prune_hash {
            Some(hash) => {
                bytes.push(1);
                bytes.extend_from_slice(hash.as_bytes());
            },
            None => bytes.push(0),
        }
        bytes.extend_from_slice(&next.to_le_bytes());
        bytes.extend_from_slice(anchor.as_bytes());
        bytes
    }
}
