use dataset::{Constants, Enabled, RangeCheckBits};
use nova::{simulate, step_constraint_count};
use nova::step::PreparedRow;
use nova::step::{
    initial_state, steps_from_views, steps_from_views_enforcing, MergedConstants, STATE_LENGTH,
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

fn state_for(row_count: usize) -> Vec<nova::Fr> {
    initial_state(
        challenge(),
        nova::rlc::record_stride(challenge()),
        nova::Fr::from(0xfeedu64),
        row_count,
    )
}

const CONFIGURATIONS: [(&str, &str); 30] = [
    ("bare", ""),
    ("commitment_only", "commitment"),
    ("fingerprint_only", "fingerprint"),
    ("baseline", "commitment,fingerprint"),
    ("p1_completeness", "commitment,fingerprint,p1"),
    ("p2_currentness", "commitment,fingerprint,p2"),
    ("p3_compliance", "commitment,fingerprint,p3"),
    ("p4_load_ratio", "commitment,fingerprint,p4"),
    ("order1_sortedness", "commitment,fingerprint,order1"),
    ("product1_permutation", "commitment,fingerprint,product1"),
    ("order2_sortedness", "commitment,fingerprint,order2"),
    ("product2_permutation", "commitment,fingerprint,product2"),
    ("sigma1_machinery", "commitment,fingerprint,order1,product1"),
    ("sigma2_machinery", "commitment,fingerprint,order2,product2"),
    ("p5_no_overlap", "commitment,fingerprint,order1,p5"),
    ("p6_uniqueness", "commitment,fingerprint,order2,p6"),
    ("both_sigma_machinery", "commitment,fingerprint,order1,product1,order2,product2"),
    ("full_without_commitment", "fingerprint,p1,p2,p3,p4,order1,product1,p5,order2,product2,p6"),
    ("full_without_fingerprint", "commitment,p1,p2,p3,p4,order1,product1,p5,order2,product2,p6"),
    ("full_without_p1", "commitment,fingerprint,p2,p3,p4,order1,product1,p5,order2,product2,p6"),
    ("full_without_p2", "commitment,fingerprint,p1,p3,p4,order1,product1,p5,order2,product2,p6"),
    ("full_without_p3", "commitment,fingerprint,p1,p2,p4,order1,product1,p5,order2,product2,p6"),
    ("full_without_p4", "commitment,fingerprint,p1,p2,p3,order1,product1,p5,order2,product2,p6"),
    ("full_without_order1", "commitment,fingerprint,p1,p2,p3,p4,product1,order2,product2,p6"),
    ("full_without_product1", "commitment,fingerprint,p1,p2,p3,p4,order1,p5,order2,product2,p6"),
    ("full_without_p5", "commitment,fingerprint,p1,p2,p3,p4,order1,product1,order2,product2,p6"),
    ("full_without_order2", "commitment,fingerprint,p1,p2,p3,p4,order1,product1,p5,product2"),
    ("full_without_product2", "commitment,fingerprint,p1,p2,p3,p4,order1,product1,p5,order2,p6"),
    ("full_without_p6", "commitment,fingerprint,p1,p2,p3,p4,order1,product1,p5,order2,product2"),
    ("full", "commitment,fingerprint,p1,p2,p3,p4,order1,product1,p5,order2,product2,p6"),
];

fn constraints_under(enabled: Enabled) -> usize {
    let rows = three_rows();
    let steps = steps_from_views_enforcing(
        rows.clone(),
        rows.clone(),
        rows,
        nova::Fr::from(0xBEEFu64),
        &MergedConstants::from_dataset(&constants()),
        enabled,
    )
    .expect("equal-length traversals");
    let state = state_for(steps.len());
    step_constraint_count(&steps[0], &state)
}

#[test]
fn every_configuration_keeps_the_arity_at_nineteen() {

    let rows = three_rows();
    for (name, switches) in CONFIGURATIONS {
        let enabled = Enabled::parse(switches).unwrap_or_else(|error| panic!("{name}: {error}"));
        let steps = steps_from_views_enforcing(
            rows.clone(),
            rows.clone(),
            rows.clone(),
            nova::Fr::from(0xBEEFu64),
            &MergedConstants::from_dataset(&constants()),
            enabled,
        )
        .expect("equal-length traversals");
        let state = state_for(steps.len());
        assert_eq!(state.len(), STATE_LENGTH, "{name} changed the initial state length");
        for step in &steps {
            assert_eq!(
                nova_snark::traits::circuit::StepCircuit::arity(step),
                STATE_LENGTH,
                "{name} changed the arity"
            );
        }
    }
}

#[test]
fn the_full_configuration_is_the_circuit_the_switches_were_added_to() {

    let rows = three_rows();
    let unswitched = steps_from_views(
        rows.clone(),
        rows.clone(),
        rows,
        nova::Fr::from(0xBEEFu64),
        &MergedConstants::from_dataset(&constants()),
    )
    .expect("equal-length traversals");
    let state = state_for(unswitched.len());
    assert_eq!(
        step_constraint_count(&unswitched[0], &state),
        constraints_under(Enabled::all()),
    );
}

#[test]
fn every_configuration_has_a_witness_on_honest_data() {

    let rows = three_rows();
    for (name, switches) in CONFIGURATIONS {
        let enabled = Enabled::parse(switches).unwrap_or_else(|error| panic!("{name}: {error}"));
        let steps = steps_from_views_enforcing(
            rows.clone(),
            rows.clone(),
            rows.clone(),
            nova::Fr::from(0xBEEFu64),
            &MergedConstants::from_dataset(&constants()),
            enabled,
        )
        .expect("equal-length traversals");
        let state = state_for(steps.len());
        assert!(
            simulate(&steps, &state).is_ok(),
            "{name} rejected honest data"
        );
    }
}

#[test]
fn enabling_more_never_costs_less() {

    let bare = constraints_under(Enabled::none());
    let full = constraints_under(Enabled::all());
    assert!(bare < full, "bare {bare} is not below full {full}");
    for (name, switches) in CONFIGURATIONS {
        let enabled = Enabled::parse(switches).unwrap_or_else(|error| panic!("{name}: {error}"));
        let cost = constraints_under(enabled);
        assert!(bare <= cost, "{name} costs {cost}, below bare {bare}");
        assert!(cost <= full, "{name} costs {cost}, above full {full}");
    }
}

#[test]
fn the_bare_configuration_is_the_scaffold_and_nothing_else() {

    let bare = constraints_under(Enabled::none());
    let baseline = constraints_under(Enabled::parse("commitment,fingerprint").expect("valid"));
    let full = constraints_under(Enabled::all());
    assert!(
        bare * 4 < baseline,
        "bare {bare} is not far below baseline {baseline}; the commitment switch is not gating"
    );
    assert!(bare * 10 < full, "bare {bare} is not far below full {full}");
}

#[test]
fn the_two_halves_of_a_lane_are_independently_switchable() {

    let baseline = constraints_under(Enabled::parse("commitment,fingerprint").expect("valid"));
    for (order, product, both) in [
        ("commitment,fingerprint,order1", "commitment,fingerprint,product1",
         "commitment,fingerprint,order1,product1"),
        ("commitment,fingerprint,order2", "commitment,fingerprint,product2",
         "commitment,fingerprint,order2,product2"),
    ] {
        let ordering = constraints_under(Enabled::parse(order).expect("valid"));
        let permutation = constraints_under(Enabled::parse(product).expect("valid"));
        let together = constraints_under(Enabled::parse(both).expect("valid"));
        assert!(baseline < ordering && ordering < together, "{order}: {ordering}");
        assert!(baseline < permutation && permutation < together, "{product}: {permutation}");
    }
}

#[test]
fn a_lane_carried_for_its_product_alone_takes_no_pad_from_the_other() {

    let orderings = constraints_under(Enabled::parse("commitment,order1,order2").expect("valid"));
    let bare_with_commitment = constraints_under(Enabled::parse("commitment").expect("valid"));
    let with_a_product =
        constraints_under(Enabled::parse("commitment,product1").expect("valid"));
    assert!(bare_with_commitment < orderings, "the ordering proofs must cost something");
    assert!(bare_with_commitment < with_a_product, "a grand product must cost something");
}

#[test]
fn a_disabled_lane_publishes_no_grand_product() {

    let rows = three_rows();
    for switches in ["", "order1", "product1", "order2", "product2", "order1,product1,order2,product2"] {
        let enabled = Enabled::parse(switches).expect("valid");
        let steps = steps_from_views_enforcing(
            rows.clone(),
            rows.clone(),
            rows.clone(),
            nova::Fr::from(0xBEEFu64),
            &MergedConstants::from_dataset(&constants()),
            enabled,
        )
        .expect("equal-length traversals");
        let state = state_for(steps.len());
        let final_state = simulate(&steps, &state).expect("honest data");
        assert!(
            nova::check_private_accumulators(&final_state).is_ok(),
            "a product or an accumulator survived with --enable={switches:?}"
        );
    }
}

#[test]
fn p6_is_the_strictness_of_the_k2_comparison_and_nothing_else() {

    let machinery = constraints_under(Enabled::parse("order2").expect("valid"));
    let with_p6 = constraints_under(Enabled::parse("order2,p6").expect("valid"));
    assert!(with_p6 > machinery, "P6 must cost something");
    assert!(
        with_p6 - machinery < 10,
        "P6 cost {} constraints, which is too many to be a comparison's strictness",
        with_p6 - machinery
    );
}

#[test]
fn every_step_shares_one_copy_of_the_tuple_constants() {

    let rows = three_rows();
    let steps = steps_from_views(
        rows.clone(),
        rows.clone(),
        rows,
        nova::Fr::from(0xBEEFu64),
        &MergedConstants::from_dataset(&constants()),
    )
    .expect("equal-length traversals");
    assert!(steps.len() >= 2, "the invariant needs at least two steps to be about anything");
    for (index, step) in steps.iter().enumerate().skip(1) {
        assert!(
            std::sync::Arc::ptr_eq(
                &steps[0].constants.tuple_constants,
                &step.constants.tuple_constants,
            ),
            "step {index} carries its own copy of the tuple constants rather than sharing step 0's; \
             that is 313 KB per row and the folding backend's memory is no longer flat",
        );
    }
}
