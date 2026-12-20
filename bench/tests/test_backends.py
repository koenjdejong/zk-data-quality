import pytest

from bench.backends import (
    BACKEND_NAMES,
    RUST_BACKENDS,
    BackendError,
    build_rust_backends,
    command_for,
    gadget_for,
    run_backend,
)
from shared import dataset_file, reference, generator

RECORD_COUNT = 20
RECORDS_PER_VEHICLE = 2

_REPORTS: dict[tuple[str, str], dict] = {}


def report_for(backend: str, dataset_path) -> dict:
    key = (backend, str(dataset_path))
    if key not in _REPORTS:
        _REPORTS[key] = run_backend(backend, dataset_path)
    return _REPORTS[key]


VARIANTS_UNDER_TEST = ["honest", "laundered", "bad_hub"]


@pytest.fixture(scope="session")
def rust_backends_built():
    build_rust_backends()


@pytest.fixture(scope="session")
def dataset_paths():
    paths = {}
    for variant_name in VARIANTS_UNDER_TEST:
        dataset = generator.build(variant_name, RECORD_COUNT, RECORDS_PER_VEHICLE)
        paths[variant_name] = (dataset, dataset_file.write(dataset))
    return paths


def test_the_folded_step_circuit_is_flat_in_the_record_count(rust_backends_built):
    small = dataset_file.write(generator.build("honest", 10, RECORDS_PER_VEHICLE))
    large = dataset_file.write(generator.build("honest", 200, RECORDS_PER_VEHICLE))
    assert (
        report_for("nova", small)["step_constraints"]
        == report_for("nova", large)["step_constraints"]
    )


def test_the_monolithic_backends_grow_with_the_record_count(rust_backends_built):
    small = dataset_file.write(generator.build("honest", 10, RECORDS_PER_VEHICLE))
    large = dataset_file.write(generator.build("honest", 200, RECORDS_PER_VEHICLE))
    assert report_for("groth16", large)["constraints"] > report_for("groth16", small)[
        "constraints"
    ]
    assert report_for("noir", large)["ultrahonk_gates"] > report_for("noir", small)[
        "ultrahonk_gates"
    ]


def test_every_backend_opens_a_commitment_matching_what_it_published(
    dataset_paths, rust_backends_built
):
    _, path = dataset_paths["honest"]
    for backend in BACKEND_NAMES:
        report = report_for(backend, path)
        assert int(report["commitment"], 16) != 0, backend
        assert report["commitment"] == report["published_commitment"], backend


def test_the_three_parameter_sets_give_three_commitments(dataset_paths, rust_backends_built):
    _, path = dataset_paths["honest"]
    commitments = {
        backend: report_for(backend, path)["commitment"] for backend in BACKEND_NAMES
    }
    assert len(set(commitments.values())) == len(BACKEND_NAMES), commitments


def test_a_modified_row_changes_every_backends_commitment(rust_backends_built):
    honest = dataset_file.write(generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE))
    modified = dataset_file.write(generator.build("bad_hub", RECORD_COUNT, RECORDS_PER_VEHICLE))
    for backend in BACKEND_NAMES:
        assert (
            report_for(backend, honest)["commitment"]
            != report_for(backend, modified)["commitment"]
        ), backend


def test_a_fresh_blinder_changes_every_backends_commitment(rust_backends_built):
    first = dataset_file.write(
        generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE, blinding_seed=1)
    )
    second = dataset_file.write(
        generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE, blinding_seed=2)
    )
    for backend in BACKEND_NAMES:
        assert (
            report_for(backend, first)["commitment"]
            != report_for(backend, second)["commitment"]
        ), backend


@pytest.mark.parametrize("backend", list(RUST_BACKENDS))
def test_a_wrong_published_commitment_does_not_verify(backend, dataset_paths, rust_backends_built):
    _, path = dataset_paths["honest"]
    report = run_backend(backend, path, claimed_commitment="12345")
    assert report["verified"] is False


def test_every_backend_folds_the_same_fingerprint(dataset_paths, rust_backends_built):
    dataset, path = dataset_paths["honest"]
    fingerprints = {
        backend: report_for(backend, path)["fingerprint"] for backend in BACKEND_NAMES
    }
    assert len({int(value, 16) for value in fingerprints.values()}) == 1, fingerprints


def test_the_folded_fingerprint_equals_the_native_reference(dataset_paths, rust_backends_built):
    dataset, path = dataset_paths["honest"]
    fingerprint_challenge, _ = reference.challenges_for(dataset)
    expected = reference.fingerprint(dataset.presented_records, fingerprint_challenge)
    for backend in BACKEND_NAMES:
        report = report_for(backend, path)
        assert int(report["fingerprint"], 16) == expected, backend


def test_a_modified_row_changes_every_backends_fingerprint(rust_backends_built):
    honest = dataset_file.write(generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE))
    modified = dataset_file.write(generator.build("bad_hub", RECORD_COUNT, RECORDS_PER_VEHICLE))
    for backend in BACKEND_NAMES:
        assert (
            report_for(backend, honest)["fingerprint"]
            != report_for(backend, modified)["fingerprint"]
        ), backend


def test_a_fresh_blinder_changes_every_backends_fingerprint(rust_backends_built):
    first = dataset_file.write(
        generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE, blinding_seed=1)
    )
    second = dataset_file.write(
        generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE, blinding_seed=2)
    )
    for backend in BACKEND_NAMES:
        assert (
            report_for(backend, first)["fingerprint"]
            != report_for(backend, second)["fingerprint"]
        ), backend


def test_padding_does_not_move_the_load_ratio(rust_backends_built):
    dataset = generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE)
    active_only = [record for record in dataset.presented_records if record.active]
    assert reference.positive_load_ratio(dataset.presented_records) == (
        reference.positive_load_ratio(active_only)
    )
    assert report_for("nova", dataset_file.write(dataset))["satisfied"] is True


def test_the_folding_backend_keeps_the_counters_out_of_public_output(rust_backends_built):
    dataset = generator.build("honest", RECORD_COUNT, RECORDS_PER_VEHICLE)
    report = report_for("nova", dataset_file.write(dataset))
    assert report["verified"] is True
    assert report["public_state_carries_counters"] is False


SMALL, LARGE = 10, 200


@pytest.fixture(scope="session")
def small_and_large():
    return (
        dataset_file.write(generator.build("honest", SMALL, RECORDS_PER_VEHICLE)),
        dataset_file.write(generator.build("honest", LARGE, RECORDS_PER_VEHICLE)),
    )


@pytest.mark.parametrize("backend", list(BACKEND_NAMES))
def test_the_proof_a_verifier_receives_is_flat_in_the_record_count(
    backend, small_and_large, rust_backends_built
):
    small, large = small_and_large
    assert report_for(backend, small)["proof_bytes"] == report_for(backend, large)["proof_bytes"]


@pytest.mark.parametrize("backend", list(BACKEND_NAMES))
def test_the_verifier_reads_a_fixed_number_of_field_elements(
    backend, small_and_large, rust_backends_built
):
    small, large = small_and_large
    counts = {
        report_for(backend, small)["public_input_count"],
        report_for(backend, large)["public_input_count"],
    }
    assert len(counts) == 1, f"{backend} reads {counts} field elements depending on n"


@pytest.mark.parametrize("backend", list(BACKEND_NAMES))
def test_verification_does_not_scale_with_the_record_count(
    backend, small_and_large, rust_backends_built
):
    small, large = small_and_large
    quickest_small = min(run_backend(backend, small)["phases"]["verify"] for _ in range(3))
    quickest_large = min(run_backend(backend, large)["phases"]["verify"] for _ in range(3))
    assert quickest_large < quickest_small * 4, (
        f"{backend}: verification went from {quickest_small:.4f}s to {quickest_large:.4f}s "
        f"for {LARGE // SMALL}x the records"
    )


def test_proving_does_scale_with_the_record_count(small_and_large, rust_backends_built):
    small, large = small_and_large
    for backend in BACKEND_NAMES:
        proving = lambda report: sum(
            seconds for phase, seconds in report["phases"].items()
            if phase not in ("verify", "synthesis")
        )
        assert proving(run_backend(backend, large)) > proving(run_backend(backend, small)), backend


def test_the_merged_step_consumes_three_rows_and_stays_flat(small_and_large, rust_backends_built):
    small, large = small_and_large
    smaller = report_for("nova", small)
    larger = report_for("nova", large)
    assert smaller["rows_per_step"] == 3
    assert smaller["step_constraints"] == larger["step_constraints"]
    assert smaller["public_input_count"] == larger["public_input_count"]


def test_no_measured_backend_publishes_the_grand_product(dataset_paths, rust_backends_built):
    _, path = dataset_paths["honest"]
    for backend in BACKEND_NAMES:
        assert report_for(backend, path)["grand_product"] is None, backend

    single = report_for("nova", path)
    assert single["public_state_carries_the_grand_product"] is False
    assert single["public_state_carries_counters"] is False


@pytest.mark.parametrize("backend", list(BACKEND_NAMES))
def test_every_run_records_a_peak_resident_set(backend, dataset_paths, rust_backends_built):
    _, path = dataset_paths["honest"]
    report = report_for(backend, path)
    assert report["peak_rss_bytes"] > 0
    assert report["killed"] is None
    assert report["guard_samples"] >= 1


@pytest.mark.parametrize("backend", list(BACKEND_NAMES))
def test_every_run_labels_its_constraint_unit(backend, dataset_paths, rust_backends_built):
    _, path = dataset_paths["honest"]
    unit = report_for(backend, path)["constraint_unit"]
    assert unit in {
        "acir_opcodes_and_ultrahonk_gates",
        "r1cs_constraints_whole_circuit",
        "r1cs_constraints_step_circuit",
    }


def test_a_run_past_its_budget_is_reported_as_infeasible_rather_than_raising(
    dataset_paths, rust_backends_built
):
    from bench.backends import probe_backend

    _, path = dataset_paths["honest"]
    outcome = probe_backend("groth16", path, memory_budget_bytes=8 * 1024**2)
    assert outcome["killed"] == "memory"
    assert "report" not in outcome
    assert outcome["peak_rss_bytes"] > 0


def test_the_folding_backend_uses_less_memory_than_the_monolithic_one(rust_backends_built):
    large = dataset_file.write(generator.build("honest", 200, RECORDS_PER_VEHICLE))
    folding = report_for("nova", large)["peak_rss_bytes"]
    monolithic = report_for("groth16", large)["peak_rss_bytes"]
    assert folding < monolithic, (
        f"nova {folding / 1024**2:.0f} MB vs groth16 {monolithic / 1024**2:.0f} MB"
    )


def test_the_membership_gadget_only_reaches_the_backend_that_has_one():
    from pathlib import Path

    dataset = Path("d.json")
    assert "--membership-gadget=lookup" in command_for("noir", dataset, membership_gadget="lookup")
    assert not any("membership-gadget" in part for part in command_for("noir", dataset))
    for backend in RUST_BACKENDS:
        with pytest.raises(BackendError, match="product-of-differences"):
            command_for(backend, dataset, membership_gadget="lookup")
        assert gadget_for(backend, "lookup") is None
    assert gadget_for("noir", "lookup") == "lookup"
    assert gadget_for("noir", None) is None
