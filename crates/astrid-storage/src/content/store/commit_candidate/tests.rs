use super::*;

#[test]
fn metadata_sort_matches_derived_reference_order() {
    let labels: [&[u8]; 7] = [b"", b"parent", b"state", b"sta", b"state\0", &[0], &[255]];
    for left in labels {
        for right in labels {
            for (left_id, right_id) in [(0, 1), (1, 0), (1, 1)] {
                for kind in [ReferenceKind::Owns, ReferenceKind::Lineage] {
                    let refs = vec![
                        ObjectReference::new(
                            ReferenceLabel::new(left.to_vec()),
                            ObjectId::new([left_id; 32]),
                            kind,
                        ),
                        ObjectReference::owns(
                            ReferenceLabel::new(right.to_vec()),
                            ObjectId::new([right_id; 32]),
                        ),
                    ];
                    let mut expected = refs.clone();
                    expected.sort();
                    assert_eq!(sort_metadata_references(refs), expected);
                }
            }
        }
    }
}
