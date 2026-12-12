//! Install CAS expectation derived from an observed generation.

use astrid_storage::{
    CapsuleInstallExpectation, CapsulePackageGeneration, CapsulePackageSnapshot,
    CapsuleRegistryError,
};

pub(crate) fn install_expectation(
    id: &str,
    snapshot: Option<&CapsulePackageSnapshot>,
    expected_generation: Option<CapsulePackageGeneration>,
) -> Result<CapsuleInstallExpectation, CapsuleRegistryError> {
    match (snapshot, expected_generation) {
        (Some(snapshot), None) => Ok(snapshot.publication_expectation()),
        (None, None) => Ok(CapsuleInstallExpectation::Absent),
        (Some(snapshot), Some(generation)) => snapshot
            .publication_expectation_for(generation)
            .ok_or_else(|| CapsuleRegistryError::Conflict { id: id.to_owned() }),
        (None, Some(_)) => Err(CapsuleRegistryError::Conflict { id: id.to_owned() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use astrid_storage::storage_model::ObjectId;

    fn generation(seed: u8) -> CapsulePackageGeneration {
        CapsulePackageGeneration::new(
            ObjectId::new([seed; 32]),
            ObjectId::new([seed.wrapping_add(1); 32]),
            ObjectId::new([seed.wrapping_add(2); 32]),
        )
    }

    #[test]
    fn observed_generation_fail_closes_when_absent() {
        let expected = generation(1);
        assert_eq!(
            install_expectation("fixture", None, Some(expected))
                .unwrap_err()
                .to_string(),
            "capsule package conflict for fixture"
        );
    }

    #[test]
    fn unconstrained_absent_snapshot_installs_from_scratch() {
        assert_eq!(
            install_expectation("fixture", None, None).unwrap(),
            CapsuleInstallExpectation::Absent
        );
    }
}
