use invisi_sdk_ipp::{api_url, parse_checkout_input, parse_json, parse_payment_session};
use serde_json::json;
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
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/ipp-wire-vectors.json")).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "payment-open")
        .unwrap();
    let session = parse_json(case["json"].as_str().unwrap().as_bytes()).unwrap();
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

#[test]
fn invisi_request_uses_method_and_terms_without_action() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/ipp-wire-vectors.json")).unwrap();
    let case = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| {
            let raw = case["json"].as_str().unwrap_or("");
            raw.contains("payment_request") && case["valid"].as_bool().unwrap_or(false)
        })
        .unwrap_or(&vectors["cases"][1]);
    let mut request: serde_json::Value =
        serde_json::from_str(case["json"].as_str().unwrap()).unwrap();
    request.as_object_mut().unwrap().remove("action");
    assert!(invisi_sdk_ipp::parse_payment_request(request.clone(), None).is_ok());
    request["action"] = json!({"type":"invisi_transaction"});
    assert!(invisi_sdk_ipp::parse_payment_request(request, None).is_err());
}
