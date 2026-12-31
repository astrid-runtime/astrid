use super::*;

#[tokio::test]
async fn retiring_principal_cannot_admit_management_with_a_live_profile() {
    let (_dir, kernel) = kernel_with_inventory_capsules().await;
    let caller = PrincipalId::new("retiring-admin").unwrap();
    seed_profile(
        &kernel,
        &caller,
        &PrincipalProfile {
            grants: vec!["system:status".to_owned()],
            ..Default::default()
        },
    );
    assert!(
        super::super::admit_management_request(
            &kernel,
            &caller,
            None,
            astrid_events::ipc::DeviceStamp::default(),
            "system:status"
        )
        .await
        .is_ok()
    );
    kernel
        .capabilities
        .begin_principal_retirement(caller.clone())
        .await;
    assert!(matches!(
        super::super::admit_management_request(&kernel, &caller, None, astrid_events::ipc::DeviceStamp::default(), "system:status").await,
        Err(super::super::ManagementAdmissionError::Retiring(principal)) if principal == caller,
    ));
}
