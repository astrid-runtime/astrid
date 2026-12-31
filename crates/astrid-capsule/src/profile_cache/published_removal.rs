//! Carry the file named by a successful profile write through device-session drain.
use vstd::prelude::*;

verus! {

/// A device removal published at a specific profile path.
#[derive(Debug, Eq, PartialEq)]
pub struct PublishedRemoval<P,K> {
    target:P,
    key:K,
}

/// Why a published removal could not be acknowledged.
#[derive(Debug, Eq, PartialEq)]
pub enum RemovalConfirmationError<E> {
    /// The drain receipt belongs to a different subject.
    ReceiptMismatch,
    /// The exact published path failed its durability barrier.
    Barrier(E),
}

impl<P,K> PublishedRemoval<P,K> {
    pub closed spec fn publication(&self) -> (P,K) { (self.target,self.key) }

    pub(super) fn publish<R,E,W>(target:P, key:K, profile:&R, write:W)
        -> (out:Result<Self,E>)
        where W:FnOnce(&P,&R)->Result<(),E>,
        requires write.requires((&target,profile)),
        ensures match out {
            Ok(p)=>p.publication()==(target,key) && write.ensures((&target,profile),Ok(())),
            Err(e)=>write.ensures((&target,profile),Err(e)),
        },
    {
        write(&target,profile)?;
        Ok(Self {target,key})
    }

    /// Principal and fingerprint selected for retirement.
    pub fn subject(&self) -> (key:&K)
        ensures *key==self.publication().1,
    { &self.key }

    /// Confirm the exact published path only for a drain receipt for its subject.
    ///
    /// # Errors
    /// Rejects an unrelated receipt before invoking the barrier. Otherwise,
    /// returns an error from the barrier on the published path.
    pub fn confirm_matching<R, E, M, F>(&self, receipt: R, matches: M, barrier: F)
        -> (out: Result<R, RemovalConfirmationError<E>>)
        where M: FnOnce(&K,&R)->bool, F: FnOnce(&P)->Result<(),E>,
        requires matches.requires((&self.publication().1,&receipt)),
            matches.ensures((&self.publication().1,&receipt),true)
                ==> barrier.requires((&self.publication().0,)),
        ensures match out {
            Ok(confirmed) => confirmed == receipt
                && matches.ensures((&self.publication().1,&receipt),true)
                && barrier.ensures((&self.publication().0,),Ok(())),
            Err(RemovalConfirmationError::ReceiptMismatch) =>
                matches.ensures((&self.publication().1,&receipt),false),
            Err(RemovalConfirmationError::Barrier(error)) =>
                matches.ensures((&self.publication().1,&receipt),true)
                && barrier.ensures((&self.publication().0,),Err(error)),
        },
    {
        let matched = matches(&self.key,&receipt);
        assert(matches.ensures((&self.publication().1,&receipt),matched));
        if !matched {
            return Err(RemovalConfirmationError::ReceiptMismatch);
        }
        match self.confirm(receipt,barrier) {
            Ok(confirmed) => Ok(confirmed),
            Err(error) => Err(RemovalConfirmationError::Barrier(error)),
        }
    }

    /// Release the supplied retirement receipt after confirming the published path.
    ///
    /// # Errors
    /// Returns the barrier error for that path.
    pub fn confirm<T,E,F>(&self,receipt:T,barrier:F) -> (out:Result<T,E>)
        where F:FnOnce(&P)->Result<(),E>,
        requires barrier.requires((&self.publication().0,)),
        ensures match out {
            Ok(r)=>r==receipt && barrier.ensures((&self.publication().0,),Ok(())),
            Err(e)=>barrier.ensures((&self.publication().0,),Err(e)),
        },
    {
        barrier(&self.target)?;
        Ok(receipt)
    }
}

}

#[cfg(test)]
mod tests {
    use super::{PublishedRemoval, RemovalConfirmationError};
    use astrid_core::PrincipalId;
    use astrid_core::profile::device_sessions::DeviceSessions;
    use astrid_core::profile::{AuthConfig, DeviceKey, DeviceKeyId, DeviceScope};

    #[tokio::test]
    async fn a_foreign_retirement_receipt_cannot_confirm_the_profile_path() {
        let owner = PrincipalId::new("owner").unwrap();
        let other = PrincipalId::new("other").unwrap();
        let device = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
        let fingerprint = DeviceKeyId::new(device.key_id.clone()).unwrap();
        let replacement = DeviceKey::new("a".repeat(64), DeviceScope::Full, None, 0);
        let original = AuthConfig {
            public_keys: vec![device],
            ..Default::default()
        }
        .revocation_target(fingerprint.clone())
        .unwrap();
        let replacement = AuthConfig {
            public_keys: vec![replacement],
            ..Default::default()
        }
        .revocation_target(fingerprint)
        .unwrap();
        let device_sessions = DeviceSessions::default();
        let wrong_owner = device_sessions
            .retire_registration(&other, &original)
            .await
            .unwrap();
        let wrong_registration = device_sessions
            .retire_registration(&owner, &replacement)
            .await
            .unwrap();
        let exact = device_sessions
            .retire_registration(&owner, &original)
            .await
            .unwrap();
        let generation = original
            .registration()
            .map(|id| uuid::Uuid::from(id).as_u128());
        let profile_path = std::path::PathBuf::from("owner.toml");
        let published = PublishedRemoval::publish(
            profile_path.clone(),
            (owner.as_str(), original.key().as_str(), generation),
            &(),
            |path, _| {
                assert_eq!(path, &profile_path);
                Ok::<_, ()>(())
            },
        )
        .unwrap();

        for receipt in [wrong_owner, wrong_registration] {
            let result = published.confirm_matching(
                receipt,
                |&(owner, key, generation), receipt| {
                    receipt.certifies_subject(owner, key, generation)
                },
                |_| -> Result<(), ()> { panic!("unrelated receipt must not invoke the barrier") },
            );
            assert!(matches!(
                result,
                Err(RemovalConfirmationError::ReceiptMismatch)
            ));
        }
        let confirmed = published
            .confirm_matching(
                exact,
                |&(owner, key, generation), receipt| {
                    receipt.certifies_subject(owner, key, generation)
                },
                |path| {
                    assert_eq!(path, &profile_path);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
        assert!(confirmed.certifies_subject(owner.as_str(), original.key().as_str(), generation));
    }
}
