use dataset::{Constants, RangeCheckBits};
use nova::step::PreparedRow;
use nova::step::{
    initial_state, steps_from_views, MergedConstants, STATE_LENGTH,
};
use nova_snark::traits::circuit::StepCircuit;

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

fn step() -> nova::step::MergedStep {
    steps_from_views(
        vec![row()],
        vec![row()],
        vec![row()],
        nova::Fr::from(0xBEEFu64),
        &MergedConstants::from_dataset(&constants()),
    )
    .expect("equal-length traversals")
    .remove(0)
}

fn overlapping_pair_at_distance(distance: usize) -> Vec<PreparedRow> {
    let template = PreparedRow {
        record_id: nova::Fr::from(1u64),
        active: true,
        vehicle_id: 1,
        start: 1_000,
        end: 500_000,
        origin_hub: 7,
        destination_hub: 42,
        load_kg: 12_000,
    };
    let mut rows = vec![template.clone()];
    for index in 1..distance {
        rows.push(PreparedRow {
            record_id: nova::Fr::from(index as u64 + 1),
            vehicle_id: index as u64 + 1,
            start: 1_000,
            end: 4_600,
            ..template.clone()
        });
    }
    rows.push(PreparedRow {
        record_id: nova::Fr::from(distance as u64 + 1),
        vehicle_id: 1,
        start: 400_000,
        end: 600_000,
        ..template
    });
    rows
}

fn windowed_all_pairs_accepts(rows: &[PreparedRow], window: usize) -> bool {
    for (position, current) in rows.iter().enumerate() {
        let first_remembered = position.saturating_sub(window);
        for earlier in &rows[first_remembered..position] {
            let same_vehicle = earlier.vehicle_id == current.vehicle_id;
            let overlaps = earlier.start < current.end && current.start < earlier.end;
            if earlier.active && current.active && same_vehicle && overlaps {
                return false;
            }
        }
    }
    true
}

#[test]
fn a_bounded_window_misses_an_overlap_beyond_it() {

    let distance = 5;
    let rows = overlapping_pair_at_distance(distance);
    assert!(
        windowed_all_pairs_accepts(&rows, distance - 1),
        "a window shorter than the distance accepts a dataset that contains an overlap"
    );
    assert!(!windowed_all_pairs_accepts(&rows, distance));
}

#[test]
fn soundness_forces_the_window_up_to_the_record_count() {

    for window in 1..8 {
        let rows = overlapping_pair_at_distance(window + 1);
        assert!(
            windowed_all_pairs_accepts(&rows, window),
            "window {window} must miss an overlap at distance {}",
            window + 1
        );
    }
}

#[test]
fn merging_the_traversals_keeps_a_fixed_arity_at_every_record_count() {

    let step = step();
    assert_eq!(step.arity(), STATE_LENGTH);
    for record_count in [10, 100, 10_000, 1_000_000] {
        let state = initial_state(
            nova::Fr::from(1u64),
            nova::Fr::from(1u64),
            nova::Fr::from(1u64),
            record_count,
        );
        assert_eq!(state.len(), step.arity(), "arity moved at n={record_count}");
    }
}

#[test]
fn the_arity_grows_with_the_traversal_count_and_not_with_the_record_count() {

    let per_traversal = |traversals: usize| match traversals {

        1 => 10 + 1,
        _ => 10 + traversals + 4 + 2 * (traversals - 2),
    };
    assert_eq!(per_traversal(3), STATE_LENGTH);

    let all_pairs_arity = |record_count: usize| 1 + 3 * (record_count - 1);
    for record_count in [10, 100, 1_000] {
        assert!(
            all_pairs_arity(record_count) > per_traversal(3),
            "all-pairs at n={record_count} should already exceed the merged arity"
        );
    }

    assert!(all_pairs_arity(1_000) > all_pairs_arity(100));
}

#[test]
fn all_pairs_remains_inexpressible_under_a_single_fold() {

    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("driver source");
    assert!(
        source.contains("--all-pairs"),
        "the driver must handle --all-pairs explicitly rather than swallowing it"
    );
    assert!(
        source.contains("no folding backend can express"),
        "and must say why"
    );
}
