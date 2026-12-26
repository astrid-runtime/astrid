use super::*;

fn permits(
    fences: &NativeDeviceFences,
    owner: PrincipalUid,
    fingerprint: &DeviceKeyId,
    registration: Option<Uuid>,
) -> bool {
    let mut released = false;
    fences.with_unfenced(
        owner,
        DeviceStamp {
            fingerprint: Some(fingerprint.as_str()),
            registration,
        },
        &mut || released = true,
    );
    released
}

#[tokio::test]
async fn a_recovered_tombstone_denies_only_its_exact_owner_and_registration() {
    let store = astrid_storage::MemoryKvStore::new();
    let owner = PrincipalUid::from_bytes([1; 32]);
    let other = PrincipalUid::from_bytes([2; 32]);
    let fingerprint = DeviceKeyId::new("a".repeat(16)).unwrap();
    let retired = Some(Uuid::from_u128(1));
    let later = Some(Uuid::from_u128(2));
    let live = NativeDeviceFences::default();
    assert!(permits(&live, owner, &fingerprint, retired));
    let published = live.publish(owner, &fingerprint, retired).unwrap();
    assert!(!permits(&live, owner, &fingerprint, retired));
    assert!(permits(
        &NativeDeviceFences::recover(&store).await.unwrap(),
        owner,
        &fingerprint,
        retired
    ));
    published.persist(&store).await.unwrap();
    let recovered = NativeDeviceFences::recover(&store).await.unwrap();
    assert!(!permits(&recovered, owner, &fingerprint, retired));
    assert!(permits(&recovered, owner, &fingerprint, later));
    assert!(permits(&recovered, other, &fingerprint, retired));
    assert!(permits(&recovered, owner, &fingerprint, None));
}

#[test]
fn polling_the_unfenced_registration_holds_the_same_read_view() {
    let fences = NativeDeviceFences::default();
    let owner = PrincipalUid::from_bytes([1; 32]);
    let retired = DeviceKeyId::new("a".repeat(16)).unwrap();
    let live = DeviceKeyId::new("b".repeat(16)).unwrap();
    let registration = Some(Uuid::from_u128(1));
    let _published = fences.publish(owner, &retired, registration).unwrap();

    let mut polled = false;
    fences.with_unfenced(
        owner,
        DeviceStamp {
            fingerprint: Some(live.as_str()),
            registration,
        },
        &mut || {
            assert!(fences.0.try_write().is_err());
            polled = true;
        },
    );
    assert!(polled);
    assert!(fences.0.try_write().is_ok());
    assert!(!permits(&fences, owner, &retired, registration));
}

#[tokio::test]
async fn recovery_refuses_malformed_tombstone_values() {
    let store = astrid_storage::MemoryKvStore::new();
    let uid = PrincipalUid::from_bytes([1; 32]);
    let key = address::key(&uid.to_string(), "aaaaaaaaaaaaaaaa", None);
    store.set(address::NAMESPACE, &key, vec![0]).await.unwrap();
    assert!(NativeDeviceFences::recover(&store).await.is_err());
}
