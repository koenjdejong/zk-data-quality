import pytest

from shared import generator, reference
from shared.schema import sorted_permutation
from shared.schema import (
    ALLOWED_HUBS,
    LOAD_KG_BITS,
    SORT_KEYS,
    TIME_MAXIMUM,
    TIME_MINIMUM,
)

RECORD_COUNTS = [1, 2, 5, 19, 20, 21, 100, 401]


@pytest.mark.parametrize("record_count", RECORD_COUNTS)
def test_presented_order_differs_from_both_sorted_orders(record_count):
    dataset = generator.build("honest", record_count)
    identity = tuple(range(dataset.row_count))
    for sort_key_name in SORT_KEYS:
        assert dataset.permutation(sort_key_name) != identity, (
            f"presented order coincides with the {sort_key_name} order, so the claimed "
            f"permutation would be the identity"
        )


@pytest.mark.parametrize("record_count", RECORD_COUNTS)
def test_the_two_sorted_views_differ_from_each_other(record_count):
    if record_count < 2:
        pytest.skip("a single active record admits only one ordering")
    dataset = generator.build("honest", record_count)
    assert dataset.permutation_to_key1 != dataset.permutation_to_key2


@pytest.mark.parametrize("record_count", RECORD_COUNTS)
def test_honest_data_satisfies_every_check(record_count):
    assert reference.failing_checks(generator.build("honest", record_count)) == set()


@pytest.mark.parametrize("record_count", RECORD_COUNTS)
def test_honest_data_contains_no_same_vehicle_overlap(record_count):
    dataset = generator.build("honest", record_count)
    assert not reference.has_same_vehicle_overlap(dataset.presented_records)


def test_vehicles_repeat_adjacently():
    records = generator.generate_active_records(40, records_per_vehicle=20)
    assert [record.vehicle_id for record in records[:20]] == [1] * 20
    assert [record.vehicle_id for record in records[20:]] == [2] * 20


def test_records_per_vehicle_of_one_makes_the_adjacency_predicate_vacuous():
    dataset = generator.build("honest", 40, records_per_vehicle=1)
    view = dataset.view("key1")
    assert not any(
        previous.active and current.active and previous.vehicle_id == current.vehicle_id
        for previous, current in zip(view, view[1:])
    ), "no same-vehicle pair is ever adjacent, so P5 constrains nothing"
    assert reference.failing_checks(dataset) == set()


@pytest.mark.parametrize("records_per_vehicle", [1, 5, 20, 100])
@pytest.mark.parametrize("record_count", [100, 401])
def test_field_widths_hold_across_the_sensitivity_sweep(records_per_vehicle, record_count):
    for record in generator.generate_active_records(record_count, records_per_vehicle):
        assert TIME_MINIMUM <= record.start < record.end <= TIME_MAXIMUM
        assert 0 <= record.load_kg < 2 ** LOAD_KG_BITS
        assert record.origin_hub in ALLOWED_HUBS
        assert record.destination_hub in ALLOWED_HUBS


@pytest.mark.parametrize("record_count", RECORD_COUNTS)
def test_record_ids_are_a_permutation_of_one_through_record_count(record_count):
    records = generator.generate_active_records(record_count)
    assert sorted(record.record_id for record in records) == list(range(1, record_count + 1))


def test_generation_is_deterministic_in_its_seeds():
    first = generator.build("honest", 40, seed=11, blinding_seed=5)
    second = generator.build("honest", 40, seed=11, blinding_seed=5)
    assert first == second


def test_sorted_permutation_is_stable():
    dataset = generator.build("honest", 40)
    equal_key = lambda record: (0,)
    assert sorted_permutation(dataset.presented_records, equal_key) == tuple(
        range(dataset.row_count)
    )
