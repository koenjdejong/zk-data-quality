use dataset::{Constants, RangeCheckBits};
use nova::{simulate, step_constraint_count};
use nova::step::PreparedRow;
use nova::step::{
    initial_state, steps_from_views, MergedConstants, MergedStep, STATE_LENGTH,
};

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

fn merged_constants() -> MergedConstants {
    MergedConstants::from_dataset(&constants())
}

fn row() -> PreparedRow {
    PreparedRow {
        record_id: nova::Fr::from(5u64),
        active: true,
        vehicle_id: 3,
        start: 1_000,
        end: 4_600,
        origin_hub: 7,
        destination_hub: 42,
        load_kg: 12_000,
    }
}

fn three_rows() -> Vec<PreparedRow> {
    vec![
        PreparedRow { record_id: nova::Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() },
        PreparedRow { record_id: nova::Fr::from(2u64), vehicle_id: 1, start: 11_000, end: 14_600, ..row() },
        PreparedRow { record_id: nova::Fr::from(3u64), vehicle_id: 2, start: 2_000, end: 5_600, ..row() },
    ]
}

fn challenge() -> nova::Fr {
    nova::Fr::from(0x5eedu64)
}

fn grand_product_challenge() -> nova::Fr {
    nova::Fr::from(0xfeedu64)
}

fn pad() -> nova::Fr {
    nova::Fr::from(0xBEEFu64)
}

fn state_for(row_count: usize) -> Vec<nova::Fr> {
    initial_state(
        challenge(),
        nova::rlc::record_stride(challenge()),
        grand_product_challenge(),
        row_count,
    )
}

fn steps(
    anchor: &[PreparedRow],
    key1: &[PreparedRow],
    key2: &[PreparedRow],
) -> Vec<MergedStep> {
    steps_from_views(
        anchor.to_vec(),
        key1.to_vec(),
        key2.to_vec(),
        pad(),
        &merged_constants(),
    )
    .expect("equal-length traversals")
}

fn rejection(
    anchor: &[PreparedRow],
    key1: &[PreparedRow],
    key2: &[PreparedRow],
) -> Option<String> {
    let steps = steps(anchor, key1, key2);
    let state = state_for(steps.len());
    simulate(&steps, &state).err().map(|unsatisfied| unsatisfied.constraint)
}

fn accepts(anchor: &[PreparedRow], key1: &[PreparedRow], key2: &[PreparedRow]) -> bool {
    rejection(anchor, key1, key2).is_none()
}

#[test]
fn the_step_circuit_is_flat_in_the_rows() {

    let state = state_for(1_000);
    let baseline = step_constraint_count(&steps(&[row()], &[row()], &[row()])[0], &state);
    for variation in [
        PreparedRow { active: false, ..row() },
        PreparedRow { vehicle_id: 4_000_000, ..row() },
        PreparedRow { start: 1_999_999_999, end: 2_000_000_000, ..row() },
        PreparedRow { record_id: nova::Fr::from(u64::MAX), ..row() },
    ] {
        for lane in 0..3 {
            let mut rows = [row(), row(), row()];
            rows[lane] = variation.clone();
            assert_eq!(
                step_constraint_count(
                    &steps(&[rows[0].clone()], &[rows[1].clone()], &[rows[2].clone()])[0],
                    &state
                ),
                baseline,
                "lane {lane} changed the step size"
            );
        }
    }
}

#[test]
fn the_step_circuit_is_flat_in_the_record_count() {

    let step = &steps(&[row()], &[row()], &[row()])[0];
    let baseline = step_constraint_count(step, &state_for(10));
    for row_count in [100, 10_000, 1_000_000] {
        let state = state_for(row_count);
        assert_eq!(state.len(), STATE_LENGTH);
        assert_eq!(step_constraint_count(step, &state), baseline);
    }
}

#[test]
fn the_traversals_must_have_equal_length() {
    let error = steps_from_views(
        vec![row(), row()],
        vec![row()],
        vec![row(), row()],
        pad(),
        &merged_constants(),
    )
    .err()
    .expect("unequal traversals cannot be folded in lockstep");
    assert!(error.contains("one row of each per step"), "{error}");
}

#[test]
fn three_truthfully_ordered_traversals_are_accepted() {
    let rows = three_rows();

    assert!(accepts(&rows, &rows, &rows));
}

#[test]
fn a_permuted_presentation_is_accepted() {

    let sorted = three_rows();
    let presented = vec![sorted[2].clone(), sorted[0].clone(), sorted[1].clone()];
    assert!(accepts(&presented, &sorted, &sorted));
}

#[test]
fn the_blinder_rows_unbounded_identifier_is_accepted() {

    let blinder = PreparedRow {
        record_id: nova::Fr::from(u64::MAX) * nova::Fr::from(u64::MAX),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let rows = vec![row(), blinder];
    assert!(accepts(&rows, &rows, &rows));
}

#[test]
fn the_anchor_lane_still_enforces_the_row_local_predicates() {

    for (bad, expected) in [
        (PreparedRow { origin_hub: 5, ..row() }, "origin_hub_whitelisted"),
        (PreparedRow { destination_hub: 5, ..row() }, "destination_hub_whitelisted"),
        (PreparedRow { start: 4_600, end: 1_000, ..row() }, "start < end"),
        (PreparedRow { end: 2_000_000_001, ..row() }, "end <= time_maximum"),
    ] {
        let constraint = rejection(&[bad], &[row()], &[row()])
            .unwrap_or_else(|| panic!("{expected} should have rejected"));
        assert!(constraint.contains(expected), "expected {expected}, got {constraint}");
    }

    for bad in [
        PreparedRow { record_id: nova::Fr::from(0u64), ..row() },
        PreparedRow { vehicle_id: 0, ..row() },
    ] {
        assert_eq!(
            rejection(&[bad], &[row()], &[row()]).as_deref(),
            Some("synthesis failed")
        );
    }
}

#[test]
fn an_interleaved_key1_view_is_rejected() {

    let sorted = three_rows();
    let interleaved = vec![sorted[0].clone(), sorted[2].clone(), sorted[1].clone()];
    let constraint = rejection(&sorted, &interleaved, &sorted).expect("rejected");
    assert!(constraint.starts_with("key1/"), "{constraint}");
}

#[test]
fn a_same_vehicle_overlap_is_rejected_in_the_key1_lane() {
    let first =
        PreparedRow { record_id: nova::Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() };
    let overlapping =
        PreparedRow { record_id: nova::Fr::from(2u64), vehicle_id: 1, start: 4_000, end: 8_000, ..row() };
    let rows = vec![first.clone(), overlapping];
    let constraint = rejection(&rows, &rows, &rows).expect("rejected");
    assert!(constraint.contains("key1/no_same_vehicle_overlap"), "{constraint}");

    let abutting =
        PreparedRow { record_id: nova::Fr::from(2u64), vehicle_id: 1, start: 4_600, end: 8_000, ..row() };
    let rows = vec![first, abutting];
    assert!(accepts(&rows, &rows, &rows));
}

#[test]
fn a_repeated_identifier_is_rejected_in_the_key2_lane() {

    let first = PreparedRow { record_id: nova::Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() };
    let duplicate = PreparedRow { vehicle_id: 2, start: 11_000, end: 14_600, ..first.clone() };
    let rows = vec![first, duplicate];
    let constraint = rejection(&rows, &rows, &rows).expect("rejected");
    assert!(constraint.contains("key2/record_ids_strictly_increasing"), "{constraint}");
}

#[test]
fn the_lanes_are_localised_by_name() {

    let sorted = three_rows();
    let interleaved = vec![sorted[0].clone(), sorted[2].clone(), sorted[1].clone()];
    assert!(rejection(&sorted, &interleaved, &sorted).expect("rejected").starts_with("key1/"));

    let descending: Vec<PreparedRow> = sorted.iter().rev().cloned().collect();
    assert!(rejection(&sorted, &sorted, &descending).expect("rejected").starts_with("key2/"));
}

#[test]
fn a_view_that_is_not_a_permutation_has_no_witness() {

    let first =
        PreparedRow { record_id: nova::Fr::from(1u64), vehicle_id: 1, start: 1_000, end: 4_600, ..row() };
    let second =
        PreparedRow { record_id: nova::Fr::from(2u64), vehicle_id: 2, start: 1_000, end: 4_600, ..row() };
    let blinder = PreparedRow {
        record_id: nova::Fr::from(7u64),
        active: false,
        vehicle_id: 0,
        start: 0,
        end: 0,
        origin_hub: 0,
        destination_hub: 0,
        load_kg: 0,
    };
    let anchor = vec![first.clone(), second.clone(), blinder.clone()];

    let key1 = vec![first, blinder.clone(), blinder];

    let constraint = rejection(&anchor, &key1, &anchor)
        .expect("a view that is not a permutation must have no witness");
    assert_eq!(constraint, "key1_grand_product_matches");
}

#[test]
fn a_substituted_row_has_no_witness() {

    let anchor = three_rows();
    let mut substituted = three_rows();
    substituted[1] = PreparedRow { load_kg: 999, ..substituted[1].clone() };
    let constraint = rejection(&anchor, &anchor, &substituted).expect("rejected");
    assert_eq!(constraint, "key2_grand_product_matches");
}

#[test]
fn a_zero_pad_is_unsatisfiable() {

    let rows = three_rows();
    let steps: Vec<MergedStep> = steps(&rows, &rows, &rows)
        .into_iter()
        .map(|step| MergedStep { pad: nova::Fr::from(0u64), ..step })
        .collect();
    let state = state_for(steps.len());

    let constraint = simulate(&steps, &state).expect_err("a zero pad is rejected").constraint;
    assert_eq!(constraint, "synthesis failed");
}

#[test]
fn the_public_final_state_carries_neither_the_counters_nor_the_products() {

    use nova_snark::frontend::num::AllocatedNum;
    use nova_snark::frontend::test_cs::TestConstraintSystem;
    use nova_snark::frontend::ConstraintSystem;
    use nova_snark::traits::circuit::StepCircuit;

    let rows = three_rows();
    let steps = steps(&rows, &rows, &rows);
    let mut constraint_system = TestConstraintSystem::<nova::Fr>::new();
    let mut state = state_for(steps.len())
        .iter()
        .enumerate()
        .map(|(slot, value)| {
            AllocatedNum::alloc(constraint_system.namespace(|| format!("state_{slot}")), || {
                Ok(*value)
            })
            .expect("state allocation")
        })
        .collect::<Vec<_>>();
    for (index, step) in steps.iter().enumerate() {
        let mut namespace = constraint_system.namespace(|| format!("step_{index}"));
        state = step.synthesize(&mut namespace, &state).expect("step synthesis");
    }
    assert!(constraint_system.is_satisfied());

    let final_state: Vec<nova::Fr> =
        state.iter().map(|slot| slot.get_value().expect("value")).collect();
    for slot in nova::PRIVATE_SLOTS {
        assert_eq!(final_state[slot], nova::Fr::from(0u64), "slot {slot} is public");
    }
    assert!(!nova::public_state_carries_counters(&final_state));
    assert!(!nova::public_state_carries_the_grand_product(&final_state));
}
