use ark_bn254::Fr;
use ark_ff::PrimeField;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef};
use dataset::{Constants, RangeCheckBits};
use groth16::{commitment_of, fingerprint_of, grand_product_of, DataQualityCircuit, PreparedRow};

fn constants() -> Constants {
    Constants {
        time_minimum: 0,
        time_maximum: 2_000_000_000,
        allowed_hubs: vec![1, 7, 13, 42, 99, 128, 256, 500],
        positive_load_ratio_numerator: 9,
        positive_load_ratio_denominator: 10,
        count_bits: 40,
        range_check_bits: RangeCheckBits {
            record_id: 32,
            vehicle_id: 32,
            start: 32,
            end: 32,
            origin_hub: 16,
            destination_hub: 16,
            load_kg: 16,
        },
    }
}

fn row() -> PreparedRow {
    PreparedRow {
        record_id: Fr::from(5u64),
        active: true,
        vehicle_id: 3,
        start: 1_000,
        end: 4_600,
        origin_hub: 7,
        destination_hub: 42,
        load_kg: 12_000,
    }
}

fn challenge() -> Fr {
    Fr::from(0x5eedu64)
}

fn blinding_element() -> Fr {
    Fr::from(0xBEEFu64)
}

fn grand_product_challenge() -> Fr {
    Fr::from(0xfeedu64)
}

fn sorted_by_key1(rows: &[PreparedRow]) -> Vec<PreparedRow> {
    let mut view = rows.to_vec();
    view.sort_by_key(|row| (!row.active, row.vehicle_id, row.start));
    view
}

fn sorted_by_key2(rows: &[PreparedRow]) -> Vec<PreparedRow> {
    let mut view = rows.to_vec();
    view.sort_by_key(|row| (!row.active, row.record_id.into_bigint()));
    view
}

fn synthesize(
    rows: Vec<PreparedRow>,
    published_commitment: Fr,
    expected_fingerprint: Fr,
) -> ConstraintSystemRef<Fr> {
    let by_key1 = sorted_by_key1(&rows);
    let by_key2 = sorted_by_key2(&rows);
    synthesize_with_views(rows, published_commitment, expected_fingerprint, by_key1, by_key2)
}

fn commitment_of_honest(rows: &[PreparedRow]) -> Fr {
    commitment_of(&[rows.to_vec(), sorted_by_key1(rows), sorted_by_key2(rows)])
}

fn commitment_of_claimed(rows: &[PreparedRow], claimed_key1: &[PreparedRow]) -> Fr {
    commitment_of(&[rows.to_vec(), claimed_key1.to_vec(), sorted_by_key2(rows)])
}

fn synthesize_with_view(
    rows: Vec<PreparedRow>,
    published_commitment: Fr,
    expected_fingerprint: Fr,
    sorted_by_vehicle_and_start: Vec<PreparedRow>,
) -> ConstraintSystemRef<Fr> {
    let by_key2 = sorted_by_key2(&rows);
    synthesize_with_views(
        rows,
        published_commitment,
        expected_fingerprint,
        sorted_by_vehicle_and_start,
        by_key2,
    )
}

fn synthesize_with_views(
    rows: Vec<PreparedRow>,
    published_commitment: Fr,
    expected_fingerprint: Fr,
    sorted_by_vehicle_and_start: Vec<PreparedRow>,
    sorted_by_record_id: Vec<PreparedRow>,
) -> ConstraintSystemRef<Fr> {
    let constraint_system = ConstraintSystem::<Fr>::new_ref();
    DataQualityCircuit {
        rows,
        constants: constants(),
        published_commitment,
        fingerprint_challenge: challenge(),
        expected_fingerprint,
        sorted_by_vehicle_and_start,
        sorted_by_record_id,
        grand_product_challenge: grand_product_challenge(),
        grand_product_blinding_element: blinding_element(),
        all_pairs: false,

        enabled: dataset::Enabled::all(),
    }
    .generate_constraints(constraint_system.clone())
    .expect("synthesis");
    constraint_system
}

fn valid_rows(count: usize) -> Vec<PreparedRow> {
    (0..count)
        .map(|index| {
            let start = 1_000 + index as u64 * 10_000;
            PreparedRow {
                record_id: Fr::from(index as u64 + 1),
                start,
                end: start + 3_600,
                ..row()
            }
        })
        .collect()
}

fn one_field_changed(original: &PreparedRow) -> Vec<PreparedRow> {
    vec![
        PreparedRow { record_id: original.record_id + Fr::from(100u64), ..original.clone() },
        PreparedRow { active: !original.active, ..original.clone() },
        PreparedRow { vehicle_id: original.vehicle_id + 1, ..original.clone() },
        PreparedRow { start: original.start + 1, ..original.clone() },
        PreparedRow { end: original.end + 1, ..original.clone() },
        PreparedRow { origin_hub: 13, ..original.clone() },
        PreparedRow { destination_hub: 13, ..original.clone() },
        PreparedRow { load_kg: original.load_kg + 1, ..original.clone() },
    ]
}

fn satisfied_with(rows: Vec<PreparedRow>) -> bool {
    let published_commitment = commitment_of_honest(&rows);
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    synthesize(rows, published_commitment, expected_fingerprint)
        .is_satisfied()
        .expect("satisfiability")
}

fn satisfied(row: PreparedRow) -> bool {
    satisfied_with(vec![row])
}

#[test]
fn an_honest_row_is_satisfied() {
    assert!(satisfied(row()));
}

#[test]
fn the_constraint_count_grows_linearly_in_the_row_count() {

    let count = |row_count: usize| {
        let rows = valid_rows(row_count);
        let published_commitment = commitment_of_honest(&rows);
        let expected_fingerprint = fingerprint_of(&rows, challenge());
        synthesize(rows, published_commitment, expected_fingerprint).num_constraints()
    };
    let one = count(1);
    let per_row = count(2) - one;
    assert_eq!(count(3) - count(2), per_row, "each row costs the same");
    assert_eq!(count(11) - count(1), per_row * 10);
}

#[test]
fn a_zero_record_id_is_unsatisfiable() {
    assert!(!satisfied(PreparedRow { record_id: Fr::from(0u64), ..row() }));
}

#[test]
fn a_zero_vehicle_id_is_unsatisfiable() {
    assert!(!satisfied(PreparedRow { vehicle_id: 0, ..row() }));
}

#[test]
fn a_one_unit_interval_is_satisfied() {
    assert!(satisfied(PreparedRow { start: 1_000, end: 1_001, ..row() }));
}

#[test]
fn an_empty_interval_is_unsatisfiable() {
    assert!(!satisfied(PreparedRow { start: 1_000, end: 1_000, ..row() }));
}

#[test]
fn an_inverted_interval_is_unsatisfiable() {
    assert!(!satisfied(PreparedRow { start: 4_600, end: 1_000, ..row() }));
}

#[test]
fn an_end_at_the_window_boundary_is_satisfied() {
    assert!(satisfied(PreparedRow { start: 1_000, end: 2_000_000_000, ..row() }));
}

#[test]
fn an_end_past_the_window_is_unsatisfiable() {
    assert!(!satisfied(PreparedRow { start: 1_000, end: 2_000_000_001, ..row() }));
}

#[test]
fn a_start_at_the_window_floor_is_satisfied() {
    assert!(satisfied(PreparedRow { start: 0, end: 1_000, ..row() }));
}

#[test]
fn every_whitelisted_hub_is_satisfied() {
    for hub in constants().allowed_hubs {
        assert!(
            satisfied(PreparedRow { origin_hub: hub, destination_hub: hub, ..row() }),
            "hub {hub} is whitelisted"
        );
    }
}

#[test]
fn a_non_whitelisted_hub_is_unsatisfiable_on_either_endpoint() {
    assert!(!satisfied(PreparedRow { origin_hub: 999, ..row() }));
    assert!(!satisfied(PreparedRow { destination_hub: 999, ..row() }));
}

#[test]
fn an_inactive_row_is_vacuously_valid() {
    assert!(satisfied(PreparedRow {
        record_id: Fr::from(0u64),
        active: false,
        vehicle_id: 0,
        start: 9,
        end: 1,
        origin_hub: 999,
        destination_hub: 999,
        load_kg: 0,
    }));
}

#[test]
fn the_blinder_rows_unbounded_identifier_is_accepted() {
    let mut enormous = Fr::from(1u64);
    for _ in 0..200 {
        enormous += enormous;
    }
    assert!(satisfied(PreparedRow {
        record_id: enormous,
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    }));
}

#[test]
fn one_bad_row_among_many_good_ones_is_unsatisfiable() {
    let mut rows = valid_rows(10);
    rows[7] = PreparedRow { origin_hub: 999, ..rows[7].clone() };
    assert!(!satisfied_with(rows));
}

#[test]
fn the_native_and_in_circuit_commitments_agree() {

    assert!(satisfied_with(valid_rows(5)));
}

#[test]
fn a_wrong_published_commitment_is_unsatisfiable() {

    let rows = valid_rows(5);
    let wrong = commitment_of_honest(&rows) + Fr::from(1u64);
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    assert!(!synthesize(rows, wrong, expected_fingerprint)
        .is_satisfied()
        .expect("satisfiability"));
}

#[test]
fn a_modified_row_changes_the_commitment() {
    let rows = valid_rows(5);
    let baseline = commitment_of_honest(&rows);
    let original = rows[2].clone();
    for modified in one_field_changed(&original) {
        let mut changed = rows.clone();
        changed[2] = modified;
        assert_ne!(commitment_of_honest(&changed), baseline, "every field must be bound");
    }
}

#[test]
fn the_commitment_binds_the_order_of_the_rows() {
    let first = PreparedRow { record_id: Fr::from(1u64), ..row() };
    let second = PreparedRow { record_id: Fr::from(2u64), ..row() };
    assert_ne!(
        commitment_of_honest(&[first.clone(), second.clone()]),
        commitment_of_honest(&[second, first])
    );
}

#[test]
fn the_commitment_binds_inactive_rows_too() {

    let blinder = PreparedRow {
        record_id: Fr::from(7u64),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let other_blinder = PreparedRow { record_id: Fr::from(8u64), ..blinder.clone() };
    assert_ne!(
        commitment_of_honest(&[row(), blinder]),
        commitment_of_honest(&[row(), other_blinder])
    );
}

#[test]
fn a_wrong_expected_fingerprint_is_unsatisfiable() {
    let rows = vec![row(); 5];
    let published_commitment = commitment_of_honest(&rows);
    let wrong = fingerprint_of(&rows, challenge()) + Fr::from(1u64);
    assert!(!synthesize(rows, published_commitment, wrong)
        .is_satisfied()
        .expect("satisfiability"));
}

#[test]
fn the_horner_fold_equals_the_continuous_combination() {

    let rows: Vec<PreparedRow> = (1..=5)
        .map(|identifier| PreparedRow { record_id: Fr::from(identifier), ..row() })
        .collect();

    let mut continuous = Fr::from(0u64);
    let mut power = Fr::from(1u64);
    for prepared in &rows {
        for field in prepared.field_elements() {
            continuous += power * field;
            power *= challenge();
        }
    }
    assert_eq!(fingerprint_of(&rows, challenge()), continuous);
}

#[test]
fn a_modified_row_changes_the_fingerprint() {
    let rows = valid_rows(5);
    let baseline = fingerprint_of(&rows, challenge());
    let original = rows[2].clone();
    for modified in one_field_changed(&original) {
        let mut changed = rows.clone();
        changed[2] = modified;
        assert_ne!(
            fingerprint_of(&changed, challenge()),
            baseline,
            "every field must be bound"
        );
    }
}

#[test]
fn the_fingerprint_binds_the_order_of_the_rows() {
    let first = PreparedRow { record_id: Fr::from(1u64), ..row() };
    let second = PreparedRow { record_id: Fr::from(2u64), ..row() };
    assert_ne!(
        fingerprint_of(&[first.clone(), second.clone()], challenge()),
        fingerprint_of(&[second, first], challenge())
    );
}

#[test]
fn the_blinder_contributes_exactly_its_identifier_to_the_fingerprint() {

    let mut enormous = Fr::from(1u64);
    for _ in 0..200 {
        enormous += enormous;
    }
    let blinder = PreparedRow {
        record_id: enormous,
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    assert_eq!(fingerprint_of(&[blinder], challenge()), enormous);
}

#[test]
fn a_dataset_differing_only_in_its_blinder_is_still_satisfiable() {

    let make = |identifier: u64| PreparedRow {
        record_id: Fr::from(identifier),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let mut first = valid_rows(2);
    first.push(make(11));
    let mut second = valid_rows(2);
    second.push(make(12));
    assert!(satisfied_with(first.clone()));
    assert!(satisfied_with(second.clone()));
    assert_ne!(commitment_of_honest(&first), commitment_of_honest(&second));
    assert_ne!(
        fingerprint_of(&first, challenge()),
        fingerprint_of(&second, challenge())
    );
}

#[test]
fn a_dataset_at_the_ratio_boundary_is_satisfied() {

    let mut rows = valid_rows(10);
    rows[9] = PreparedRow { load_kg: 0, ..rows[9].clone() };
    assert!(satisfied_with(rows));
}

#[test]
fn a_dataset_one_row_below_the_ratio_is_unsatisfiable() {
    let mut rows = valid_rows(10);
    rows[8] = PreparedRow { load_kg: 0, ..rows[8].clone() };
    rows[9] = PreparedRow { load_kg: 0, ..rows[9].clone() };
    assert!(!satisfied_with(rows));
}

#[test]
fn inactive_rows_do_not_count_towards_the_ratio() {

    let blinder = PreparedRow {
        record_id: Fr::from(7u64),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let mut rows = valid_rows(5);
    rows.extend(vec![blinder; 20]);
    assert!(satisfied_with(rows));
}

fn three_rows() -> Vec<PreparedRow> {
    vec![
        PreparedRow { record_id: Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() },
        PreparedRow { record_id: Fr::from(2u64), vehicle_id: 1, start: 11_000, end: 14_600, ..row() },
        PreparedRow { record_id: Fr::from(3u64), vehicle_id: 2, start: 2_000, end: 5_600, ..row() },
    ]
}

fn satisfied_with_view(rows: Vec<PreparedRow>, view: Vec<PreparedRow>) -> bool {
    let published_commitment = commitment_of_claimed(&rows, &view);
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    synthesize_with_view(rows, published_commitment, expected_fingerprint, view)
        .is_satisfied()
        .expect("satisfiability")
}

#[test]
fn a_truthfully_sorted_view_is_accepted() {
    let rows = three_rows();
    assert!(satisfied_with_view(rows.clone(), sorted_by_key1(&rows)));
}

#[test]
fn an_interleaved_view_is_rejected() {

    let rows = three_rows();
    let interleaved = vec![rows[0].clone(), rows[2].clone(), rows[1].clone()];
    assert!(!satisfied_with_view(rows, interleaved));
}

#[test]
fn a_descending_view_is_rejected() {
    let rows = three_rows();
    let mut descending = sorted_by_key1(&rows);
    descending.reverse();
    assert!(!satisfied_with_view(rows, descending));
}

#[test]
fn equal_k1_keys_are_reachable_only_among_padding() {

    let padding = |identifier: u64| PreparedRow {
        record_id: Fr::from(identifier),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let rows = vec![row(), padding(7), padding(8)];
    assert!(satisfied_with(rows));

    let first = PreparedRow { record_id: Fr::from(1u64), vehicle_id: 1, start: 1_000, ..row() };
    let second = PreparedRow { record_id: Fr::from(2u64), vehicle_id: 1, start: 1_000, ..row() };
    assert!(!satisfied_with(vec![first, second]));
}

#[test]
fn the_vehicle_component_dominates_the_start_component() {

    let widest = PreparedRow { record_id: Fr::from(1u64), vehicle_id: 1, start: 1_999_999_999, end: 2_000_000_000, ..row() };
    let next_vehicle = PreparedRow { record_id: Fr::from(2u64), vehicle_id: 2, start: 0, end: 1, ..row() };
    let rows = vec![widest.clone(), next_vehicle.clone()];
    assert!(satisfied_with_view(rows.clone(), vec![widest.clone(), next_vehicle.clone()]));
    assert!(!satisfied_with_view(rows, vec![next_vehicle, widest]));
}

#[test]
fn padding_may_follow_an_active_row_but_not_precede_one() {
    let active = valid_rows(1).remove(0);
    let padding = PreparedRow {
        record_id: Fr::from(7u64),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let rows = vec![active.clone(), padding.clone()];
    assert!(satisfied_with_view(rows.clone(), vec![active.clone(), padding.clone()]));
    assert!(!satisfied_with_view(rows, vec![padding, active]));
}

#[test]
fn the_blinders_unbounded_identifier_survives_the_sort_proof() {

    let mut enormous = Fr::from(1u64);
    for _ in 0..200 {
        enormous += enormous;
    }
    let blinder = PreparedRow {
        record_id: enormous,
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let mut rows = valid_rows(1);
    rows.push(blinder);
    assert!(satisfied_with_view(rows.clone(), sorted_by_key1(&rows)));
}

#[test]
fn a_view_that_is_not_a_permutation_is_unsatisfiable() {

    let rows = valid_rows(4);
    let mut not_a_permutation = sorted_by_key1(&rows);
    not_a_permutation[3] = not_a_permutation[2].clone();
    assert!(!satisfied_with_view(rows, not_a_permutation));
}

#[test]
fn a_view_with_a_substituted_row_is_unsatisfiable() {
    let rows = valid_rows(4);
    let mut substituted = sorted_by_key1(&rows);
    substituted[1] = PreparedRow {
        record_id: Fr::from(99u64),
        start: 5_000,
        end: 8_600,
        ..row()
    };
    assert!(!satisfied_with_view(rows, substituted));
}

#[test]
fn the_grand_product_is_invariant_under_reordering() {

    let rows = valid_rows(4);
    let anchor = grand_product_of(&rows, challenge(), grand_product_challenge(), blinding_element());
    let mut reordered = rows.clone();
    reordered.reverse();
    assert_eq!(
        grand_product_of(&reordered, challenge(), grand_product_challenge(), blinding_element()),
        anchor
    );

    let mut replaced = rows;
    replaced[2] = PreparedRow { record_id: Fr::from(99u64), ..replaced[2].clone() };
    assert_ne!(
        grand_product_of(&replaced, challenge(), grand_product_challenge(), blinding_element()),
        anchor
    );
}

#[test]
fn the_grand_product_stays_internal() {

    let rows = valid_rows(4);
    let published_commitment = commitment_of_honest(&rows);
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    let system = synthesize(rows, published_commitment, expected_fingerprint);
    assert_eq!(system.num_instance_variables(), 5, "one is the constant one");
}

fn synthesize_all_pairs(rows: Vec<PreparedRow>) -> ConstraintSystemRef<Fr> {
    let constraint_system = ConstraintSystem::<Fr>::new_ref();

    let published_commitment = commitment_of(std::slice::from_ref(&rows));
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    DataQualityCircuit {
        rows,
        constants: constants(),
        published_commitment,
        fingerprint_challenge: challenge(),
        expected_fingerprint,

        sorted_by_vehicle_and_start: Vec::new(),
        sorted_by_record_id: Vec::new(),
        grand_product_challenge: grand_product_challenge(),
        grand_product_blinding_element: blinding_element(),
        all_pairs: true,

        enabled: dataset::Enabled::all(),
    }
    .generate_constraints(constraint_system.clone())
    .expect("synthesis");
    constraint_system
}

fn all_pairs_accepts(rows: Vec<PreparedRow>) -> bool {
    synthesize_all_pairs(rows).is_satisfied().expect("satisfiability")
}

#[test]
fn all_pairs_accepts_an_honest_dataset() {
    assert!(all_pairs_accepts(valid_rows(6)));
}

#[test]
fn all_pairs_accepts_the_touching_boundary() {

    let first = PreparedRow { record_id: Fr::from(1u64), start: 1_000, end: 4_600, ..row() };
    let abutting = PreparedRow { record_id: Fr::from(2u64), start: 4_600, end: 8_000, ..row() };
    assert!(all_pairs_accepts(vec![first.clone(), abutting.clone()]));
    assert!(all_pairs_accepts(vec![abutting, first]));
}

#[test]
fn all_pairs_catches_an_overlap_at_any_distance() {

    for distance in 1..5 {
        let mut rows = valid_rows(distance + 1);
        rows[0] = PreparedRow { record_id: Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 500_000, ..row() };
        for (index, filler) in rows.iter_mut().enumerate().skip(1).take(distance - 1) {
            *filler = PreparedRow {
                record_id: Fr::from(index as u64 + 1),
                vehicle_id: index as u64 + 10,
                start: 1_000,
                end: 4_600,
                ..row()
            };
        }
        let last = rows.len() - 1;
        rows[last] = PreparedRow {
            record_id: Fr::from(last as u64 + 1),
            vehicle_id: 1,
            start: 400_000,
            end: 600_000,
            ..row()
        };
        assert!(!all_pairs_accepts(rows), "distance {distance}");
    }
}

#[test]
fn all_pairs_ignores_a_different_vehicle() {
    let first = PreparedRow { record_id: Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() };
    let other = PreparedRow { record_id: Fr::from(2u64), vehicle_id: 2, start: 1_000, end: 4_600, ..row() };
    assert!(all_pairs_accepts(vec![first, other]));
}

#[test]
fn all_pairs_grows_quadratically_and_the_sorted_form_does_not() {

    let count = |rows: usize| synthesize_all_pairs(valid_rows(rows)).num_constraints();
    let sorted = |rows: usize| {
        let rows = valid_rows(rows);
        let published_commitment = commitment_of_honest(&rows);
        let expected_fingerprint = fingerprint_of(&rows, challenge());
        synthesize(rows, published_commitment, expected_fingerprint).num_constraints()
    };

    let sorted_growth = (sorted(40) - sorted(20)) as f64 / (sorted(20) - sorted(10)) as f64;
    assert!((sorted_growth - 2.0).abs() < 0.3, "sorted grew by {sorted_growth}");

    let all_pairs_growth = (count(40) - count(20)) as f64 / (count(20) - count(10)) as f64;
    assert!(all_pairs_growth > 3.0, "all-pairs grew by {all_pairs_growth}");
}

#[test]
fn a_zero_pad_is_unsatisfiable() {

    let rows = vec![row(); 5];
    let published_commitment = commitment_of_honest(&rows);
    let expected_fingerprint = fingerprint_of(&rows, challenge());
    let constraint_system = ConstraintSystem::<Fr>::new_ref();
    DataQualityCircuit {
        rows: rows.clone(),
        constants: constants(),
        published_commitment,
        fingerprint_challenge: challenge(),
        expected_fingerprint,
        sorted_by_vehicle_and_start: sorted_by_key1(&rows),
        sorted_by_record_id: sorted_by_key2(&rows),
        grand_product_challenge: grand_product_challenge(),
        grand_product_blinding_element: Fr::from(0u64),
        all_pairs: false,

        enabled: dataset::Enabled::all(),
    }
    .generate_constraints(constraint_system.clone())
    .expect("synthesis");
    assert!(!constraint_system.is_satisfied().expect("satisfiability"));
}

#[test]
fn the_pad_scales_the_product_without_changing_what_it_distinguishes() {

    let rows: Vec<PreparedRow> = (1..=5)
        .map(|identifier| PreparedRow { record_id: Fr::from(identifier), ..row() })
        .collect();
    let mut reordered = rows.clone();
    reordered.reverse();
    assert_eq!(
        grand_product_of(&rows, challenge(), grand_product_challenge(), blinding_element()),
        grand_product_of(&reordered, challenge(), grand_product_challenge(), blinding_element())
    );

    let mut replaced = rows.clone();
    replaced[2] = PreparedRow { record_id: Fr::from(99u64), ..row() };
    assert_ne!(
        grand_product_of(&rows, challenge(), grand_product_challenge(), blinding_element()),
        grand_product_of(&replaced, challenge(), grand_product_challenge(), blinding_element())
    );
}

#[test]
fn a_different_pad_moves_the_product() {

    let rows = vec![row(); 5];
    assert_ne!(
        grand_product_of(&rows, challenge(), grand_product_challenge(), Fr::from(2u64)),
        grand_product_of(&rows, challenge(), grand_product_challenge(), Fr::from(3u64))
    );
}
