import random

import pytest

from shared import generator, reference
from shared.schema import BN254_SCALAR_FIELD_MODULUS as MODULUS
from shared.schema import Record

RECORD_COUNT = 20
BLANK = Record(0, False, 0, 0, 0, 0, 0, 0)


def published(dataset, challenge: int, grand_product_challenge: int) -> tuple[int, int]:
    return (
        reference.fingerprint(dataset.presented_records, challenge),
        reference.grand_product(
            dataset.presented_records,
            challenge,
            grand_product_challenge,
            dataset.grand_product_blinding_element,
        ),
    )


def unblinded_product(records, challenge: int, grand_product_challenge: int) -> int:
    product = 1
    for record in records:
        difference = (
            grand_product_challenge - reference.record_fingerprint(record, challenge)
        ) % MODULUS
        product = product * difference % MODULUS
    return product


def blinder_position(records) -> int:
    return next(index for index, record in enumerate(records) if not record.active)


def solve_for_row_blinder(guess, challenge: int, published_fingerprint: int) -> int:
    position = blinder_position(guess)
    without = list(guess)
    without[position] = BLANK
    coefficient = pow(reference.record_stride(challenge), position, MODULUS)
    remainder = reference.fingerprint(without, challenge)
    return (published_fingerprint - remainder) * pow(coefficient, -1, MODULUS) % MODULUS


@pytest.mark.parametrize("variant_name", ["honest", "bad_hub", "laundered"])
def test_every_guess_is_consistent_so_the_pair_leaks_nothing(variant_name):
    dataset = generator.build(variant_name, RECORD_COUNT, 2)
    challenge, grand_product_challenge = reference.challenges_for(dataset)
    published_fingerprint, published_product = published(dataset, challenge, grand_product_challenge)

    guesses = [dataset.presented_records]
    for position, record in enumerate(dataset.presented_records):
        if record.active:
            wrong = list(dataset.presented_records)
            wrong[position] = Record(
                record.record_id, True, record.vehicle_id, record.start, record.end,
                record.origin_hub, record.destination_hub, record.load_kg + 1,
            )
            guesses.append(tuple(wrong))
        if len(guesses) > 6:
            break

    for guess in guesses:
        solve_for_row_blinder(guess, challenge, published_fingerprint)
        product = unblinded_product(guess, challenge, grand_product_challenge)
        assert product != 0
        candidate = published_product * pow(product, -1, MODULUS) % MODULUS
        assert candidate != 0, "a consistent non-zero pad exists for this guess"


def test_a_shared_blinder_is_an_exact_confirmation_oracle():
    dataset = generator.build("honest", RECORD_COUNT, 2)
    records = dataset.presented_records
    challenge, grand_product_challenge = reference.derive_challenges([reference.transcript_commitment([records])])
    position = blinder_position(records)

    published_fingerprint = reference.fingerprint(records, challenge)
    shared_pad_product = unblinded_product(records, challenge, grand_product_challenge)

    def confirms(guess) -> bool:
        pad = solve_for_row_blinder(guess, challenge, published_fingerprint)
        reconstructed = list(guess)
        reconstructed[position] = Record(pad, False, 0, 0, 0, 0, 0, 0)
        return (
            unblinded_product(reconstructed, challenge, grand_product_challenge)
            == shared_pad_product
        )

    assert confirms(records), "the true dataset is confirmed"
    wrong = list(records)
    active = next(index for index, record in enumerate(records) if record.active)
    original = records[active]
    wrong[active] = Record(
        original.record_id, True, original.vehicle_id, original.start, original.end,
        original.origin_hub, original.destination_hub, original.load_kg + 1,
    )
    assert not confirms(tuple(wrong)), "a wrong dataset is refuted — an exact oracle"


def test_the_two_pads_are_independent():
    for seed in range(1, 60):
        row_pad = generator.generate_blinder_record(seed).record_id
        product_pad = generator.generate_grand_product_blinding(seed)
        assert row_pad != product_pad


def test_the_multiplicative_pad_is_uniform_over_the_nonzero_elements():
    pads = [generator.generate_grand_product_blinding(seed) for seed in range(1, 400)]
    assert all(0 < pad < MODULUS for pad in pads)
    assert len(set(pads)) == len(pads)
    assert min(pad.bit_length() for pad in pads) > 200


def test_the_grand_product_is_uniform_across_sessions():
    challenge, grand_product_challenge = 0x5EED, 0xFEED
    products = set()
    for seed in range(1, 200):
        dataset = generator.build("honest", RECORD_COUNT, 2, blinding_seed=seed)
        products.add(
            reference.grand_product(
                dataset.presented_records,
                challenge,
                grand_product_challenge,
                dataset.grand_product_blinding_element,
            )
        )
    assert len(products) == 199
    assert 0 not in products


def test_the_vanishing_product_collapses_the_grand_product_regardless_of_the_pad():
    dataset = generator.build("honest", 4, 2)
    records = dataset.presented_records
    challenge, _ = reference.derive_challenges([reference.transcript_commitment([records])])
    colliding = reference.record_fingerprint(records[0], challenge)
    assert (
        reference.grand_product(records, challenge, colliding, dataset.grand_product_blinding_element)
        == 0
    )


def test_trap_a_pad_derived_from_the_data_restores_the_oracle():
    dataset = generator.build("honest", RECORD_COUNT, 2)
    records = dataset.presented_records
    challenge, grand_product_challenge = reference.derive_challenges([reference.transcript_commitment([records])])

    def derived_pad(rows) -> int:
        return reference.fingerprint(rows, challenge) % (MODULUS - 1) + 1

    published_product = (
        derived_pad(records) * unblinded_product(records, challenge, grand_product_challenge)
    ) % MODULUS

    def confirms(guess) -> bool:
        return (
            derived_pad(guess) * unblinded_product(guess, challenge, grand_product_challenge)
        ) % MODULUS == published_product

    assert confirms(records)
    wrong = list(records)
    active = next(index for index, record in enumerate(records) if record.active)
    original = records[active]
    wrong[active] = Record(
        original.record_id, True, original.vehicle_id, original.start, original.end,
        original.origin_hub, original.destination_hub, original.load_kg + 1,
    )
    assert not confirms(tuple(wrong)), "deriving the pad from the data is not blinding at all"


@pytest.mark.parametrize("pad_bits", [64, 128])
def test_trap_a_short_pad_is_refutable_by_domain_size(pad_bits):
    dataset = generator.build("honest", RECORD_COUNT, 2)
    records = dataset.presented_records
    challenge, grand_product_challenge = reference.derive_challenges([reference.transcript_commitment([records])])
    draws = random.Random(pad_bits)

    refuted = 0
    trials = 200
    for _ in range(trials):
        short_pad = draws.randrange(1, 2**pad_bits)
        published_product = (
            short_pad * unblinded_product(records, challenge, grand_product_challenge)
        ) % MODULUS
        wrong_product = draws.randrange(1, MODULUS)
        candidate = published_product * pow(wrong_product, -1, MODULUS) % MODULUS
        if candidate >= 2**pad_bits:
            refuted += 1
    assert refuted / trials > 0.99, (
        "a short pad leaves almost every wrong guess refutable, so the pad must be drawn from the "
        "whole of F*"
    )


def test_trap_reuse_across_sessions_leaks_a_function_of_the_data():
    dataset = generator.build("honest", RECORD_COUNT, 2)
    records = dataset.presented_records
    first_challenge, second_challenge = 0x5EED, 0xC0FFEE
    position = blinder_position(records)
    without = list(records)
    without[position] = BLANK

    pad = records[position].record_id
    coefficient_first = pow(reference.record_stride(first_challenge), position, MODULUS)
    coefficient_second = pow(reference.record_stride(second_challenge), position, MODULUS)

    first = (reference.fingerprint(without, first_challenge) + coefficient_first * pad) % MODULUS
    second = (reference.fingerprint(without, second_challenge) + coefficient_second * pad) % MODULUS

    recovered = (
        (first - second)
        - (
            reference.fingerprint(without, first_challenge)
            - reference.fingerprint(without, second_challenge)
        )
    ) * pow((coefficient_first - coefficient_second) % MODULUS, -1, MODULUS) % MODULUS
    assert recovered == pad % MODULUS, "reuse over two sessions recovers the pad exactly"
