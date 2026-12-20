import pytest

from shared import generator, reference
from shared.schema import BN254_SCALAR_FIELD_MODULUS, FIELDS_PER_RECORD, Record


def test_the_record_stride_makes_the_folded_fingerprint_equal_the_continuous_one():
    dataset = generator.build("honest", 40)
    fingerprint_challenge, _ = reference.challenges_for(dataset)
    stride = reference.record_stride(fingerprint_challenge)

    folded = 0
    power = 1
    for record in dataset.presented_records:
        folded = (
            folded + power * reference.record_fingerprint(record, fingerprint_challenge)
        ) % BN254_SCALAR_FIELD_MODULUS
        power = power * stride % BN254_SCALAR_FIELD_MODULUS

    assert folded == reference.fingerprint(dataset.presented_records, fingerprint_challenge)


def test_the_record_stride_is_the_challenge_raised_to_the_record_width():
    challenge = 0x5EED
    expected = pow(challenge, FIELDS_PER_RECORD, BN254_SCALAR_FIELD_MODULUS)
    assert reference.record_stride(challenge) == expected


def test_the_fingerprint_detects_a_single_changed_field():
    dataset = generator.build("honest", 40)
    fingerprint_challenge, _ = reference.challenges_for(dataset)
    original = reference.fingerprint(dataset.presented_records, fingerprint_challenge)

    tampered = list(dataset.presented_records)
    tampered[7] = tampered[7].with_changes(load_kg=tampered[7].load_kg + 1)
    assert reference.fingerprint(tampered, fingerprint_challenge) != original


def test_the_grand_product_is_invariant_under_reordering():
    dataset = generator.build("honest", 40)
    fingerprint_challenge, grand_product_challenge = reference.challenges_for(dataset)
    anchor = reference.grand_product(
        dataset.presented_records,
        fingerprint_challenge,
        grand_product_challenge,
        dataset.grand_product_blinding_element,
    )
    for sort_key_name in ("key1", "key2"):
        assert (
            reference.grand_product(
                dataset.view(sort_key_name),
                fingerprint_challenge,
                grand_product_challenge,
                dataset.grand_product_blinding_element,
            )
            == anchor
        )


def test_the_grand_product_detects_a_replaced_row():
    dataset = generator.build("honest", 40)
    fingerprint_challenge, grand_product_challenge = reference.challenges_for(dataset)
    anchor = reference.grand_product(
        dataset.presented_records,
        fingerprint_challenge,
        grand_product_challenge,
        dataset.grand_product_blinding_element,
    )
    swapped = list(dataset.presented_records)
    swapped[3] = swapped[4]
    assert (
        reference.grand_product(
            swapped,
            fingerprint_challenge,
            grand_product_challenge,
            dataset.grand_product_blinding_element,
        )
        != anchor
    )


def test_challenges_are_deterministic_and_data_dependent():
    dataset = generator.build("honest", 40)
    assert reference.challenges_for(dataset) == reference.challenges_for(dataset)

    tampered = list(dataset.presented_records)
    tampered[0] = tampered[0].with_changes(load_kg=tampered[0].load_kg + 1)
    assert reference.derive_challenges(
        [reference.transcript_commitment([tampered])]
    ) != reference.challenges_for(dataset)


def test_the_two_challenges_differ():
    fingerprint_challenge, grand_product_challenge = reference.challenges_for(generator.build("honest", 40))
    assert fingerprint_challenge != grand_product_challenge


def active_record(**overrides) -> Record:
    fields = {
        "record_id": 5,
        "active": True,
        "vehicle_id": 3,
        "start": 1_000,
        "end": 4_600,
        "origin_hub": 7,
        "destination_hub": 42,
        "load_kg": 12_000,
    }
    return Record(**{**fields, **overrides})


@pytest.mark.parametrize(
    "overrides",
    [
        {"record_id": 0},
        {"vehicle_id": 0},
    ],
)
def test_identifiers_present_rejects_zero_identifiers(overrides):
    assert not reference.identifiers_present([active_record(**overrides)])


@pytest.mark.parametrize(
    "overrides",
    [
        {"end": 3_000_000_000},
        {"start": 5_000, "end": 4_600},
        {"start": 4_600, "end": 4_600},
    ],
)
def test_time_window_rejects_bad_intervals(overrides):
    assert not reference.time_window([active_record(**overrides)])


def test_hubs_whitelisted_rejects_either_endpoint():
    assert not reference.hubs_whitelisted([active_record(origin_hub=999)])
    assert not reference.hubs_whitelisted([active_record(destination_hub=999)])


def test_every_row_local_predicate_is_vacuous_on_an_inactive_row():
    padding = active_record(
        active=False, record_id=0, vehicle_id=0, start=9, end=1, origin_hub=999, load_kg=0
    )
    assert reference.identifiers_present([padding])
    assert reference.time_window([padding])
    assert reference.hubs_whitelisted([padding])


def test_positive_load_ratio_at_the_boundary():
    exactly_ninety_percent = [active_record(load_kg=1) for _ in range(9)] + [
        active_record(load_kg=0)
    ]
    assert reference.positive_load_ratio(exactly_ninety_percent)

    one_short = [active_record(load_kg=1) for _ in range(8)] + [
        active_record(load_kg=0) for _ in range(2)
    ]
    assert not reference.positive_load_ratio(one_short)


def test_positive_load_ratio_counts_only_active_rows():
    rows = [active_record(load_kg=1)] + [active_record(active=False, load_kg=0) for _ in range(9)]
    assert reference.positive_load_ratio(rows)


def test_naive_adjacency_accepts_the_touching_boundary_and_rejects_one_unit_of_overlap():
    first = active_record(vehicle_id=1, start=1_000, end=4_600)
    touching = active_record(vehicle_id=1, start=4_600, end=8_000)
    overlapping = active_record(vehicle_id=1, start=4_599, end=8_000)
    assert reference.satisfies_naive_adjacency([first, touching])
    assert not reference.satisfies_naive_adjacency([first, overlapping])


def test_naive_adjacency_ignores_different_vehicles():
    first = active_record(vehicle_id=1, start=1_000, end=4_600)
    other_vehicle = active_record(vehicle_id=2, start=1_000, end=4_600)
    assert reference.satisfies_naive_adjacency([first, other_vehicle])


def test_record_ids_strictly_increasing_rejects_a_repeat():
    assert reference.record_ids_strictly_increasing(
        [active_record(record_id=1), active_record(record_id=2)]
    )
    assert not reference.record_ids_strictly_increasing(
        [active_record(record_id=2), active_record(record_id=2)]
    )


def test_sortedness_accepts_equal_keys():
    first = active_record(vehicle_id=1, start=1_000)
    same_key = active_record(vehicle_id=1, start=1_000, record_id=99)
    assert reference.satisfies_sortedness([first, same_key], "key1")


def test_sortedness_requires_active_rows_to_form_a_prefix():
    active = active_record()
    padding = active_record(active=False)
    assert reference.satisfies_sortedness([active, padding], "key1")
    assert not reference.satisfies_sortedness([padding, active], "key1")
