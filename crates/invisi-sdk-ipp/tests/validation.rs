use invisi_sdk_ipp::{
    api_url, assert_request_matches_session, parse_checkout, parse_checkout_input,
    parse_credential, parse_json, parse_payment_request, parse_payment_session,
};
use serde_json::{json, Value};

fn fixture(name: &str) -> Value {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/ipp-wire-vectors.json")).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    parse_json(case["json"].as_str().unwrap().as_bytes()).unwrap()
}

#[test]
fn json_preserves_finite_numbers_and_normalizes_safe_integers() {
    assert_eq!(
        parse_json(b"[-1,1.2,9007199254740993,6.0,6e0]").unwrap(),
        json!([-1, 1.2, 9007199254740993_u64, 6, 6])
    );
}
#[test]
fn strict_json_rejects_duplicate_keys_and_numeric_overflow() {
    for input in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":{"b":1,"b":2}}"#,
        r#"{"a":1e400}"#,
    ] {
        assert!(parse_json(input.as_bytes()).is_err(), "{input}");
    }
}
#[test]
fn session_numbers_still_enforce_field_limits() {
    let session = fixture("payment-open");
    for (path, value) in [
        ("/ippVersion", json!(1.5)),
        ("/options/0/asset/decimals", json!(1.2)),
        ("/options/0/asset/decimals", json!(256)),
        ("/exceptionSummary/count", json!(-1)),
        ("/exceptionSummary/count", json!(9007199254740992_u64)),
        ("/exceptionSummary/unresolvedCount", json!(1)),
    ] {
        let mut invalid = session.clone();
        *invalid.pointer_mut(path).unwrap() = value;
        assert!(parse_payment_session(invalid, None).is_err(), "{path}");
    }
}
#[test]
fn exact_https_links_reject_normalization_and_secrets() {
    for input in [
        "http://example.com/",
        "https://EXAMPLE.com/",
        "https://example.com",
        "https://example.com:443/",
        "https://a:b@example.com/",
        "https://example.com/#",
        "https://example.com/?token=a",
        "https://example.com/%zz",
    ] {
        assert!(api_url(input, None).is_err(), "{input}");
    }
    assert!(api_url(
        "https://example.com/custom?q=one",
        Some("https://example.com")
    )
    .is_ok());
    assert!(api_url("https://evil.example/custom", Some("https://example.com")).is_err());
}
#[test]
fn merchant_logo_is_optional_and_does_not_require_the_session_origin() {
    let session = fixture("payment-open");
    let origin = Some("https://connect.invisipay.fi");
    let logo = "https://cdn.example/store.png";
    let mut value = session.clone();
    value["merchant"]["logoUrl"] = json!(logo);
    value["merchant"]["extra"] = json!(true);
    let parsed = parse_payment_session(value.clone(), origin).unwrap();
    assert_eq!(parsed.merchant_logo_url(), Some(logo));
    assert_eq!(parsed.as_value()["merchant"]["logoUrl"], logo);
    assert!(parsed.as_value()["merchant"].get("extra").is_none());

    for bad in [
        Value::Null,
        json!(""),
        json!(42),
        json!({}),
        json!("/logo.png"),
        json!("http://cdn.example/logo.png"),
        json!("https://user:pass@cdn.example/logo.png"),
        json!("https://:8080/logo"),
        json!("https://cdn.example/%ZZ"),
        json!(format!("{logo}?v=1")),
        json!(format!("{logo}#icon")),
        json!(format!("{logo}?")),
        json!(format!("{logo}#")),
    ] {
        value["merchant"]["logoUrl"] = bad;
        let parsed = parse_payment_session(value.clone(), origin).unwrap();
        assert_eq!(parsed.merchant_logo_url(), None);
        assert_eq!(parsed.as_value(), &session);
    }
    value["merchant"] = json!({"logoUrl": logo});
    assert!(parse_payment_session(value, origin).is_err());
}

#[test]
fn checkout_input_enforces_terms_and_allows_expired_replay() {
    let input = json!({"ippVersion":1,"mode":"payment","expiresAt":"2000-01-01T00:00:00Z","options":[{"id":"p","method":"invisi","network":"eip155:1","asset":{"address":format!("0x{}", "01".repeat(20)),"symbol":"USDC","decimals":6},"amount":"1"}]});
    assert!(parse_checkout_input(input.clone()).is_ok());
    let mut invalid = input.clone();
    invalid["options"][0]["amount"] = json!("01");
    assert!(parse_checkout_input(invalid).is_err());
    let mut invalid = input;
    invalid["unexpected"] = json!(true);
    assert!(parse_checkout_input(invalid).is_err());
}

fn add_extensions(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.values_mut().for_each(add_extensions);
            fields.insert(
                "extra".into(),
                json!({"score": -1.5, "id": 9007199254740993_u64}),
            );
        }
        Value::Array(items) => items.iter_mut().for_each(add_extensions),
        _ => {}
    }
}

#[test]
fn responses_discard_extensions_before_matching_and_serializing() {
    let checkout = fixture("checkout");
    let mut extended = checkout.clone();
    add_extensions(&mut extended);
    assert_eq!(parse_checkout(extended).unwrap().into_value(), checkout);

    for (mut session, mut request) in [
        (fixture("succeeded"), fixture("payment-request")),
        (fixture("credit-open"), fixture("credit-request")),
    ] {
        if request["mode"] == "credit" {
            let initial = json!({"amount": "5"});
            session["options"][0]["credit"]["initialPayment"] = initial.clone();
            request["credit"]["initialPayment"] = initial;
        }
        let mut extended_session = session.clone();
        let mut extended_request = request.clone();
        add_extensions(&mut extended_session);
        add_extensions(&mut extended_request);
        extended_session["sessionid"] = json!("ignored");
        let s = parse_payment_session(extended_session, None).unwrap();
        let r = parse_payment_request(extended_request, None).unwrap();
        assert_eq!(s.as_value(), &session);
        assert_eq!(serde_json::to_value(&r).unwrap(), request);
        assert_request_matches_session(&r, &s).unwrap();
    }
}

#[test]
fn forbidden_fields_are_rejected_even_when_null() {
    let mut payment = fixture("payment-request");
    payment["action"] = json!({"type":"invisi_transaction"});
    assert!(parse_payment_request(payment, None).is_err());

    let mut request = fixture("credit-request");
    request["credit"]["initialPayment"] = json!({"amount": "5"});
    for (path, key) in [
        ("", "action"),
        ("", "payment"),
        ("/links", "authorizeInitialPayment"),
        ("/credit/initialPayment", "recipient"),
        ("/credit/initialPayment", "maxFeeAmount"),
    ] {
        let mut invalid = request.clone();
        invalid.pointer_mut(path).unwrap()[key] = Value::Null;
        assert!(parse_payment_request(invalid, None).is_err(), "{key}");
    }
    for key in [
        "receiptId",
        "revocationShard",
        "revocationSlot",
        "grantId",
        "initialPayment",
    ] {
        let mut invalid = fixture("succeeded");
        invalid["receipt"][key] = Value::Null;
        assert!(parse_payment_session(invalid, None).is_err(), "{key}");
    }
    for (name, key) in [("payment-open", "credit"), ("credit-open", "amount")] {
        let mut invalid = fixture(name);
        invalid["options"][0][key] = Value::Null;
        assert!(parse_payment_session(invalid, None).is_err(), "{key}");
    }
}

#[test]
fn input_extensions_are_rejected_at_every_level() {
    let mut input = fixture("create-credit");
    input["options"][0]["credit"]["initialPayment"] = json!({"amount": "5"});
    assert!(parse_checkout_input(input.clone()).is_ok());
    for path in [
        "/options/0",
        "/options/0/asset",
        "/options/0/credit",
        "/options/0/credit/initialPayment",
    ] {
        let mut invalid = input.clone();
        invalid.pointer_mut(path).unwrap()["extra"] = Value::Null;
        assert!(parse_checkout_input(invalid).is_err(), "{path}");
    }
    for path in ["", "/proof"] {
        let mut invalid = fixture("credit-credential");
        invalid.pointer_mut(path).unwrap()["extra"] = Value::Null;
        assert!(parse_credential(invalid, None).is_err(), "{path}");
    }
}
