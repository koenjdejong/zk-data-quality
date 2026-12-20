import json

import pytest

from shared import dataset_file, reference, generator
from shared.schema import FIELD_NAMES


@pytest.mark.parametrize("variant_name", list(generator.VARIANTS))
def test_round_trip_preserves_the_dataset(variant_name, tmp_path):
    dataset = generator.build(variant_name, record_count=40, records_per_vehicle=2)
    assert dataset_file.read(dataset_file.write(dataset, tmp_path)) == dataset


def test_the_blinder_row_survives_the_round_trip(tmp_path):
    dataset = generator.build("honest", record_count=40)
    restored = dataset_file.read(dataset_file.write(dataset, tmp_path))
    original_blinder = next(record for record in dataset.presented_records if not record.active)
    restored_blinder = next(record for record in restored.presented_records if not record.active)
    assert restored_blinder.record_id == original_blinder.record_id
    assert original_blinder.record_id.bit_length() > 128


def test_the_document_publishes_the_challenges_and_expected_values(tmp_path):
    dataset = generator.build("honest", record_count=40)
    document = json.loads(dataset_file.write(dataset, tmp_path).read_text())

    fingerprint_challenge, grand_product_challenge = reference.challenges_for(dataset)
    assert int(document["transcript_commitment"], 16) == reference.transcript_commitment(
        reference.traversals_of(dataset)
    )
    assert int(document["challenges"]["fingerprint_challenge"], 16) == fingerprint_challenge
    assert int(document["challenges"]["grand_product_challenge"], 16) == grand_product_challenge
    assert int(document["expected"]["fingerprint"], 16) == reference.fingerprint(
        dataset.presented_records, fingerprint_challenge
    )
    assert (
        document["expected"]["grand_product_key1"]
        == document["expected"]["grand_product_presented"]
    )


def test_a_hand_edited_row_is_rejected(tmp_path):
    path = dataset_file.write(generator.build("honest", record_count=40), tmp_path)
    document = json.loads(path.read_text())
    document["presented_records"][3][7] = str(int(document["presented_records"][3][7]) + 1)
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="does not match the rows"):
        dataset_file.read(path)


def test_a_changed_field_order_is_rejected(tmp_path):
    path = dataset_file.write(generator.build("honest", record_count=40), tmp_path)
    document = json.loads(path.read_text())
    document["field_names"] = list(reversed(FIELD_NAMES))
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="field order changed"):
        dataset_file.read(path)


def test_an_unknown_schema_version_is_rejected(tmp_path):
    path = dataset_file.write(generator.build("honest", record_count=40), tmp_path)
    document = json.loads(path.read_text())
    document["schema_version"] = dataset_file.SCHEMA_VERSION + 1
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="unsupported schema_version"):
        dataset_file.read(path)


def test_filenames_distinguish_every_generator_input(tmp_path):
    names = {
        dataset_file.filename(
            generator.build(
                "honest",
                record_count=record_count,
                records_per_vehicle=records_per_vehicle,
                seed=seed,
                blinding_seed=blinding_seed,
            )
        )
        for record_count in (40, 80)
        for records_per_vehicle in (2, 20)
        for seed in (1, 2)
        for blinding_seed in (1, 2)
    }
    assert len(names) == 16
