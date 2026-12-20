import pytest

from shared import generator, reference
from shared.schema import (
    BN254_SCALAR_FIELD_MODULUS,
    RECORD_ID_BITS,
    SORT_KEYS,
    Record,
)

RECORD_COUNT = 40
SEEDS = list(range(1, 101))


def blinder_of(dataset) -> Record:
    inactive = [record for record in dataset.presented_records if not record.active]
    assert len(inactive) == 1, "an honest dataset has exactly one inactive row"
    return inactive[0]


def test_the_blinder_is_inactive_with_every_other_field_zero():
    blinder = generator.generate_blinder_record(blinding_seed=7)
    assert not blinder.active
    assert (
        blinder.vehicle_id
        == blinder.start
        == blinder.end
        == blinder.origin_hub
        == blinder.destination_hub
        == blinder.load_kg
        == 0
    )


def test_the_identifier_is_drawn_from_the_whole_field():
    identifiers = [generator.generate_blinder_record(seed).record_id for seed in SEEDS]
    assert all(0 < identifier < BN254_SCALAR_FIELD_MODULUS for identifier in identifiers)
    assert len(set(identifiers)) == len(SEEDS), "a fresh seed must give a fresh blinder"


def test_the_identifier_never_fits_the_declared_range_check_width():
    for seed in SEEDS:
        identifier = generator.generate_blinder_record(seed).record_id
        assert identifier >= 2**RECORD_ID_BITS
        assert identifier.bit_length() > 200, (
            "a small identifier would not blind the fingerprint, and would also let an "
            "unconditional range check pass unnoticed"
        )


def test_changing_only_the_blinder_shifts_the_fingerprint_by_a_known_multiple():
    challenge = 0x5EED
    stride = reference.record_stride(challenge)

    first = generator.build("honest", RECORD_COUNT, blinding_seed=1)
    second = generator.build("honest", RECORD_COUNT, blinding_seed=2)

    position = next(
        index for index, record in enumerate(first.presented_records) if not record.active
    )
    assert not second.presented_records[position].active
    assert [
        record for index, record in enumerate(first.presented_records) if index != position
    ] == [record for index, record in enumerate(second.presented_records) if index != position]

    difference = (
        reference.fingerprint(second.presented_records, challenge)
        - reference.fingerprint(first.presented_records, challenge)
    ) % BN254_SCALAR_FIELD_MODULUS
    expected = (
        pow(stride, position, BN254_SCALAR_FIELD_MODULUS)
        * (blinder_of(second).record_id - blinder_of(first).record_id)
    ) % BN254_SCALAR_FIELD_MODULUS
    assert difference == expected


def test_two_rounds_over_identical_data_give_different_fingerprints():
    challenge = 0x5EED
    fingerprints = {
        reference.fingerprint(
            generator.build("honest", RECORD_COUNT, blinding_seed=seed).presented_records,
            challenge,
        )
        for seed in SEEDS
    }
    assert len(fingerprints) == len(SEEDS)


def test_two_rounds_over_identical_data_give_different_grand_products():
    challenge, grand_product_challenge = 0x5EED, 0xFEED
    products = {
        reference.grand_product(
            (dataset := generator.build("honest", RECORD_COUNT, blinding_seed=seed)).presented_records,
            challenge,
            grand_product_challenge,
            dataset.grand_product_blinding_element,
        )
        for seed in SEEDS
    }
    assert len(products) == len(SEEDS)


@pytest.mark.parametrize("sort_key_name", list(SORT_KEYS))
def test_the_blinder_appears_in_every_view(sort_key_name):
    dataset = generator.build("honest", RECORD_COUNT)
    blinder = blinder_of(dataset)
    assert blinder in dataset.view(sort_key_name)


def test_the_grand_product_equalities_hold_with_the_blinder_present():
    dataset = generator.build("honest", RECORD_COUNT)
    checks = reference.evaluate(dataset)
    assert checks["key1_grand_product_matches"]
    assert checks["key2_grand_product_matches"]


@pytest.mark.parametrize("sort_key_name", list(SORT_KEYS))
@pytest.mark.parametrize("records_per_vehicle", [1, 5, 20, 100])
def test_the_blinder_sorts_to_the_tail(sort_key_name, records_per_vehicle):
    dataset = generator.build("honest", RECORD_COUNT, records_per_vehicle)
    view = dataset.view(sort_key_name)
    assert not view[-1].active
    assert all(record.active for record in view[:-1]), "active rows form a prefix"


def test_every_row_local_predicate_is_vacuous_on_the_blinder():
    blinder = generator.generate_blinder_record(blinding_seed=7)
    assert reference.identifiers_present([blinder])
    assert reference.time_window([blinder])
    assert reference.hubs_whitelisted([blinder])


def test_the_blinder_does_not_count_towards_the_load_ratio():
    dataset = generator.build("honest", RECORD_COUNT)
    with_blinder = reference.positive_load_ratio(dataset.presented_records)
    without = reference.positive_load_ratio(
        [record for record in dataset.presented_records if record.active]
    )
    assert with_blinder == without


def test_an_active_blinder_would_be_rejected():
    blinder = generator.generate_blinder_record(blinding_seed=7)
    assert not reference.identifiers_present([blinder.with_changes(active=True)])
