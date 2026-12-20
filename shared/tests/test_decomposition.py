import pytest

from shared import decomposition


def test_the_default_is_the_whole_statement():
    assert decomposition.CONFIGURATIONS["full"] == decomposition.SWITCHES
    assert decomposition.parse(",".join(decomposition.SWITCHES)) == decomposition.SWITCHES


def test_the_bare_configuration_enforces_nothing_at_all():
    assert decomposition.CONFIGURATIONS["bare"] == ()
    for text in ("", "none", "  "):
        assert decomposition.parse(text) == ()


def test_the_baseline_is_the_bare_configuration_plus_both_binding_quantities():
    assert set(decomposition.CONFIGURATIONS["baseline"]) == set(decomposition.BINDING)
    assert set(decomposition.CONFIGURATIONS["bare"]) < set(decomposition.CONFIGURATIONS["baseline"])


def test_every_configuration_is_distinct_and_valid():
    contents = [frozenset(switches) for switches in decomposition.CONFIGURATIONS.values()]
    assert len(set(contents)) == len(decomposition.CONFIGURATIONS)
    for name, switches in decomposition.CONFIGURATIONS.items():
        decomposition.validate(switches)


def test_every_switch_is_measured_both_alone_and_in_context():
    for switch in decomposition.SWITCHES:
        leave_one_out = decomposition.LEAVE_ONE_OUT[switch]
        assert leave_one_out in decomposition.CONFIGURATIONS, switch
        assert switch not in decomposition.CONFIGURATIONS[leave_one_out]
        isolating = [
            name
            for name, switches in decomposition.CONFIGURATIONS.items()
            if switch in switches and not name.startswith("full")
        ]
        assert isolating, f"{switch} is never isolated"


def test_each_gadget_is_isolated_by_the_baseline_plus_itself():
    for switch in decomposition.GADGETS:
        isolating = [
            name
            for name, switches in decomposition.CONFIGURATIONS.items()
            if set(switches) == set(decomposition.BINDING) | {switch}
        ]
        assert len(isolating) == 1, f"{switch} is isolated by {isolating}"
        assert isolating[0].startswith(f"{switch}_")


def test_each_sort_key_splits_into_an_ordering_and_a_product():
    for ordering, product, machinery in (
        ("order1", "product1", "sigma1_machinery"),
        ("order2", "product2", "sigma2_machinery"),
    ):
        alone = set(decomposition.BINDING)
        assert set(decomposition.CONFIGURATIONS[f"{ordering}_sortedness"]) == alone | {ordering}
        assert set(decomposition.CONFIGURATIONS[f"{product}_permutation"]) == alone | {product}
        assert set(decomposition.CONFIGURATIONS[machinery]) == alone | {ordering, product}


def test_each_assertion_carries_the_ordering_proof_it_rests_on():
    for assertion, ordering, carrying in (
        ("p5", "order1", "p5_no_overlap"),
        ("p6", "order2", "p6_uniqueness"),
    ):
        alone = set(decomposition.BINDING)
        assert set(decomposition.CONFIGURATIONS[carrying]) == alone | {ordering, assertion}
        assert set(decomposition.CONFIGURATIONS[f"{ordering}_sortedness"]) == alone | {ordering}


def test_both_sort_keys_together_is_measured_rather_than_inferred():
    assert set(decomposition.CONFIGURATIONS["both_sigma_machinery"]) == set(decomposition.BINDING) | {
        "order1", "product1", "order2", "product2"
    }


def test_dropping_an_ordering_proof_drops_the_assertion_resting_on_it():
    without_order1 = decomposition.CONFIGURATIONS[decomposition.LEAVE_ONE_OUT["order1"]]
    assert "p5" not in without_order1
    assert "product1" in without_order1, "only the ordering half is dropped"
    without_order2 = decomposition.CONFIGURATIONS[decomposition.LEAVE_ONE_OUT["order2"]]
    assert "p6" not in without_order2
    assert "product2" in without_order2


def test_dropping_a_grand_product_keeps_the_ordering_proof():
    without_product1 = decomposition.CONFIGURATIONS[decomposition.LEAVE_ONE_OUT["product1"]]
    assert {"order1", "p5"} <= set(without_product1)
    assert "product1" not in without_product1


def test_an_adjacency_check_without_its_ordering_proof_is_rejected():
    for switch in ("p5", "p6"):
        with pytest.raises(decomposition.ConfigurationError):
            decomposition.validate([switch])
        with pytest.raises(decomposition.ConfigurationError):
            decomposition.parse(switch)
    with pytest.raises(decomposition.ConfigurationError):
        decomposition.validate(["product1", "p5"])
    with pytest.raises(decomposition.ConfigurationError):
        decomposition.validate(["product2", "p6"])


def test_an_unknown_switch_is_rejected_rather_than_ignored():
    with pytest.raises(decomposition.ConfigurationError):
        decomposition.parse("p1,precision")
    for retired in ("sigma1", "sigma2"):
        with pytest.raises(decomposition.ConfigurationError):
            decomposition.parse(retired)


def test_validation_normalises_to_report_order():
    assert decomposition.validate(["p6", "order2", "p1"]) == ("p1", "order2", "p6")
    assert decomposition.command_flag(["order2", "p6"]) == "--enable=order2,p6"


def test_the_switch_list_round_trips_through_the_command_flag():
    for switches in decomposition.CONFIGURATIONS.values():
        flag = decomposition.command_flag(switches)
        assert decomposition.parse(flag.removeprefix("--enable=")) == decomposition.validate(switches)


def test_the_full_configuration_contains_every_other_one():
    full = set(decomposition.CONFIGURATIONS["full"])
    for switches in decomposition.CONFIGURATIONS.values():
        assert set(switches) <= full


def test_every_timed_configuration_exists():
    for name in decomposition.TIMED:
        assert name in decomposition.CONFIGURATIONS, name
