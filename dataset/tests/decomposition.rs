use dataset::Enabled;

#[test]
fn the_default_is_the_whole_statement() {
    assert_eq!(Enabled::default(), Enabled::all());
    assert_eq!(Enabled::from_arguments([].iter()).unwrap(), Enabled::all());
}

#[test]
fn an_empty_list_is_the_bare_configuration() {
    for text in ["", "none", "  "] {
        assert_eq!(Enabled::parse(text).unwrap(), Enabled::none());
    }
}

#[test]
fn the_bare_configuration_enforces_nothing_at_all() {

    let bare = Enabled::none();
    assert!(!bare.commitment && !bare.fingerprint);
    assert!(!bare.sigma1() && !bare.sigma2());
    assert!(!bare.any_grand_product());
    assert!(!bare.needs_record_fingerprint());
}

#[test]
fn an_adjacency_check_without_its_ordering_proof_is_rejected() {

    assert!(Enabled::parse("p5").is_err());
    assert!(Enabled::parse("p6").is_err());
    assert!(Enabled::parse("product1,p5").is_err());
    assert!(Enabled::parse("product2,p6").is_err());
    assert!(Enabled::parse("order1,p5").is_ok());
    assert!(Enabled::parse("order2,p6").is_ok());
}

#[test]
fn either_half_of_a_lanes_machinery_brings_the_lane_into_being() {
    assert!(Enabled::parse("order1").unwrap().sigma1());
    assert!(Enabled::parse("product1").unwrap().sigma1());
    assert!(!Enabled::parse("order1").unwrap().any_grand_product());
    assert!(Enabled::parse("product1").unwrap().any_grand_product());
}

#[test]
fn the_record_fingerprint_is_shared_by_the_linear_combination_and_the_products() {
    assert!(Enabled::parse("fingerprint").unwrap().needs_record_fingerprint());
    assert!(Enabled::parse("product2").unwrap().needs_record_fingerprint());
    assert!(!Enabled::parse("order1,order2").unwrap().needs_record_fingerprint());
}

#[test]
fn the_list_round_trips_in_report_order() {
    let enabled = Enabled::parse("p6,order2,p1,commitment").unwrap();
    assert_eq!(enabled.to_list(), "commitment,p1,order2,p6");
    assert_eq!(Enabled::parse(&enabled.to_list()).unwrap(), enabled);
}

#[test]
fn an_unknown_switch_is_rejected_rather_than_ignored() {
    assert!(Enabled::parse("p1,precision").is_err());

    assert!(Enabled::parse("sigma1").is_err());
    assert!(Enabled::parse("sigma2").is_err());
}
