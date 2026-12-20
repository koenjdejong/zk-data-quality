import pytest

from shared import reference, generator
from shared.schema import (
    COMPOSITE_SORT_KEY_BITS,
    COMPOSITE_SORT_KEYS,
    SORT_KEYS,
    TIME_BITS,
    Record,
)

RECORD_COUNT = 40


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


@pytest.mark.parametrize("sort_key_name", list(SORT_KEYS))
def test_the_packed_key_orders_active_rows_exactly_as_the_tuple_does(sort_key_name):
    tuple_key = SORT_KEYS[sort_key_name]
    composite = COMPOSITE_SORT_KEYS[sort_key_name]
    rows = [
        active_record(vehicle_id=vehicle_id, start=start, record_id=record_id)
        for vehicle_id in (1, 2, 300)
        for start in (0, 1, 999, 2_000_000_000)
        for record_id in (1, 7, 4_294_967_295)
    ]
    for first in rows:
        for second in rows:
            assert (tuple_key(first) <= tuple_key(second)) == (
                composite(first) <= composite(second)
            ), (first, second)


def test_the_vehicle_component_dominates_the_start_component():
    composite = COMPOSITE_SORT_KEYS["key1"]
    widest_start = active_record(vehicle_id=1, start=2**TIME_BITS - 1)
    next_vehicle = active_record(vehicle_id=2, start=0)
    assert composite(widest_start) < composite(next_vehicle)


@pytest.mark.parametrize("sort_key_name", list(SORT_KEYS))
def test_an_active_rows_packed_key_fits_the_declared_width(sort_key_name):
    composite = COMPOSITE_SORT_KEYS[sort_key_name]
    dataset = generator.build("honest", RECORD_COUNT)
    for record in dataset.presented_records:
        if record.active:
            assert composite(record) < 2 ** COMPOSITE_SORT_KEY_BITS[sort_key_name]


@pytest.mark.parametrize("sort_key_name", list(SORT_KEYS))
@pytest.mark.parametrize("variant_name", list(generator.VARIANTS))
def test_the_two_sortedness_definitions_agree_on_every_variant(sort_key_name, variant_name):
    try:
        dataset = generator.build(variant_name, RECORD_COUNT, records_per_vehicle=2)
    except ValueError:
        pytest.skip(f"{variant_name} is not constructible at this shape")
    view = dataset.view(sort_key_name)
    assert reference.satisfies_sortedness(view, sort_key_name) == (
        reference.satisfies_composite_sortedness(view, sort_key_name)
    )


def test_the_active_prefix_check_is_what_rejects_a_reordered_blinder():
    active = active_record()
    padding = active_record(active=False)
    assert reference.satisfies_active_prefix([active, padding])
    assert not reference.satisfies_active_prefix([padding, active])
