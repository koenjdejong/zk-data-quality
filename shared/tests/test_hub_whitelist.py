import pytest

from shared import dataset_file, reference, generator
from shared.schema import ALLOWED_HUBS, HUB_BITS, scattered_hub_whitelist

SWEEP_SIZES = [8, 64, 512, 4096, 8192, 16384]

COLLAPSING_SIZE = 10922


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_the_whitelist_has_the_requested_size(size):
    assert len(scattered_hub_whitelist(size)) == size


def test_the_default_size_returns_the_default_set():
    assert scattered_hub_whitelist(len(ALLOWED_HUBS)) == ALLOWED_HUBS


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_every_identifier_fits_the_range_check_width(size):
    for hub in scattered_hub_whitelist(size):
        assert 0 < hub < 2**HUB_BITS


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_the_identifiers_are_distinct_and_not_contiguous(size):
    hubs = scattered_hub_whitelist(size)
    assert len(set(hubs)) == size
    if size > 8:
        gaps = {later - earlier for earlier, later in zip(hubs, hubs[1:])}
        assert gaps != {1}, "a contiguous whitelist is a range, not a set"


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_an_honest_dataset_over_a_larger_whitelist_still_passes(size):
    dataset = generator.build(
        "honest", 40, records_per_vehicle=2, allowed_hubs=scattered_hub_whitelist(size)
    )
    assert reference.failing_checks(dataset) == set()


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_a_dataset_carries_its_whitelist_through_the_file(size, tmp_path):
    hubs = scattered_hub_whitelist(size)
    dataset = generator.build("honest", 40, records_per_vehicle=2, allowed_hubs=hubs)
    path = dataset_file.write(dataset, tmp_path)
    assert dataset_file.read(path).allowed_hubs == hubs


@pytest.mark.parametrize("size", SWEEP_SIZES)
def test_the_variants_still_target_exactly_their_predicate(size):
    hubs = scattered_hub_whitelist(size)
    for variant_name, variant in generator.VARIANTS.items():
        dataset = generator.build(variant_name, 40, 2, allowed_hubs=hubs)
        target = {variant.target_check} if variant.target_check else set()
        assert reference.failing_checks(dataset) == target, (variant_name, size)


def test_the_filename_distinguishes_a_non_default_whitelist(tmp_path):
    default = generator.build("honest", 40, records_per_vehicle=2)
    larger = generator.build(
        "honest", 40, records_per_vehicle=2, allowed_hubs=scattered_hub_whitelist(64)
    )
    assert dataset_file.filename(default) != dataset_file.filename(larger)
    assert "hubs" not in dataset_file.filename(default)
    assert "hubs64" in dataset_file.filename(larger)


def test_a_non_whitelisted_hub_is_still_caught_at_every_size():
    for size in SWEEP_SIZES:
        hubs = scattered_hub_whitelist(size)
        dataset = generator.build("bad_hub", 40, 2, allowed_hubs=hubs)
        assert reference.failing_checks(dataset) == {"hubs_whitelisted"}


def test_a_size_whose_stride_collapses_is_refused_rather_than_shortened():
    with pytest.raises(ValueError, match="collapses"):
        scattered_hub_whitelist(COLLAPSING_SIZE)
