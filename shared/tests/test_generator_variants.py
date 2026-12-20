import pytest

from shared import reference, generator

RECORD_COUNT = 40
RECORDS_PER_VEHICLE = 2

VARIANT_NAMES = list(generator.VARIANTS)


def build(variant_name, **overrides):
    settings = {
        "record_count": RECORD_COUNT,
        "records_per_vehicle": RECORDS_PER_VEHICLE,
        **overrides,
    }
    return generator.build(variant_name, **settings)


@pytest.mark.parametrize("variant_name", VARIANT_NAMES)
def test_each_variant_fails_exactly_its_target_and_nothing_else(variant_name):
    variant = generator.VARIANTS[variant_name]
    expected = {variant.target_check} if variant.target_check else set()
    assert reference.failing_checks(build(variant_name)) == expected, variant.note


@pytest.mark.parametrize("variant_name", VARIANT_NAMES)
@pytest.mark.parametrize("record_count", [20, 60, 200])
def test_targeting_holds_across_record_counts(variant_name, record_count):
    variant = generator.VARIANTS[variant_name]
    expected = {variant.target_check} if variant.target_check else set()
    assert reference.failing_checks(build(variant_name, record_count=record_count)) == expected


@pytest.mark.parametrize("variant_name", VARIANT_NAMES)
def test_targeting_holds_at_the_default_records_per_vehicle(variant_name):
    variant = generator.VARIANTS[variant_name]
    expected = {variant.target_check} if variant.target_check else set()
    dataset = build(variant_name, record_count=60, records_per_vehicle=20)
    assert reference.failing_checks(dataset) == expected


def test_every_target_check_is_a_known_check_name():
    known = set(reference.evaluate(build("honest")))
    for variant in generator.VARIANTS.values():
        assert variant.target_check is None or variant.target_check in known


def test_laundered_passes_everything_which_is_the_finding():
    dataset = build("laundered")
    assert reference.failing_checks(dataset) == set()
    laundered = [
        record
        for record in dataset.presented_records
        if not record.active and record.origin_hub == generator.NON_WHITELISTED_HUB
    ]
    assert len(laundered) == 1, "a violating row marked inactive evades every predicate"


def test_every_variant_works_at_one_record_per_vehicle():
    for variant_name in generator.VARIANTS:
        variant = generator.VARIANTS[variant_name]
        expected = {variant.target_check} if variant.target_check else set()
        dataset = generator.build(variant_name, record_count=40, records_per_vehicle=1)
        assert reference.failing_checks(dataset) == expected, variant_name
