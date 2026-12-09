use invisi_sdk_ipp::*;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<HttpRequest>>,
    replies: Mutex<VecDeque<HttpResponse>>,
}
impl Transport for Fake {
    fn send<'a>(&'a self, r: HttpRequest) -> TransportFuture<'a> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(r);
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(Error::Transport)
        })
    }
}
fn fixture(kind: &str) -> Value {
    let c: Value = serde_json::from_str(include_str!("fixtures/ipp-wire-vectors.json")).unwrap();
    let case = c["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == kind && c["valid"] == true)
        .unwrap();
    serde_json::from_str(case["json"].as_str().unwrap()).unwrap()
}
fn reply(v: Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
        body: serde_json::to_vec(&v).unwrap(),
    }
}
#[tokio::test]
async fn session_changes_are_rejected_and_transport_uses_exact_get_url() {
    let fake = Arc::new(Fake::default());
    let session = fixture("session");
    let url = "https://connect.invisipay.fi/custom/session?view=1";
    fake.replies
        .lock()
        .unwrap()
        .push_back(reply(session.clone()));
    let mut client =
        IppClient::with_transport(url, "opaque-secret", fake.clone(), Duration::from_secs(1))
            .unwrap();
    client.read_session(None).await.unwrap();
    let mut changed = session;
    changed["merchant"]["name"] = json!("Changed");
    fake.replies.lock().unwrap().push_back(reply(changed));
    assert!(client.read_session(None).await.is_err());
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls[0].url, url);
    assert_eq!(calls[0].method, "GET");
    assert_eq!(calls[0].headers["authorization"], "Bearer opaque-secret");
}
#[tokio::test]
async fn cancellation_redirects_and_body_limits_are_enforced() {
    let fake = Arc::new(Fake::default());
    let mut client = IppClient::with_transport(
        "https://pay.example.test/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    let cancel = Cancellation::default();
    cancel.cancel();
    assert!(matches!(
        client.read_session(Some(&cancel)).await,
        Err(Error::Cancelled)
    ));
    for response in [
        HttpResponse {
            status: 302,
            headers: BTreeMap::new(),
            body: vec![],
        },
        HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: vec![b'a'; MAX_BODY_BYTES + 1],
        },
    ] {
        fake.replies.lock().unwrap().push_back(response);
        assert!(client.read_session(None).await.is_err());
    }
    assert!(!format!("{client:?}").contains("opaque"));
}
#[test]
fn checkout_entry_roundtrips_and_402_is_no_store() {
    let session = fixture("session");
    let checkout_url = create_checkout_url(
        "https://connect.invisipay.fi/session",
        "opaque+token/==",
        "https://wallet.example.test/checkout",
    )
    .unwrap();
    let (url, token) = parse_checkout_entry(&checkout_url).unwrap();
    assert_eq!(token, "opaque+token/==");
    let checkout=parse_checkout(json!({"ippVersion":1,"type":"checkout","sessionUrl":url,"checkoutUrl":checkout_url,"expiresAt":session["expiresAt"]})).unwrap();
    let session = parse_payment_session(session, None).unwrap();
    let response = payment_required_response(&session, &checkout).unwrap();
    assert_eq!(response.status, 402);
    assert_eq!(response.headers["cache-control"], "no-store");
}

#[test]
fn description_validation_distinguishes_session_and_checkout_input() {
    let mut described_session = fixture("session");
    let mut session = described_session.clone();
    session.as_object_mut().unwrap().remove("description");
    let input = fixture("input");
    assert_eq!(
        parse_payment_session(session.clone(), None)
            .unwrap()
            .as_value(),
        &session
    );
    assert_eq!(
        parse_checkout_input(input.clone()).unwrap().as_value(),
        &input
    );

    let mut null_description = session.clone();
    null_description["description"] = Value::Null;
    assert_eq!(
        parse_payment_session(null_description, None)
            .unwrap()
            .as_value(),
        &session
    );

    let mut described_input = input.clone();
    described_input["description"] = json!("A report");
    assert_eq!(
        parse_payment_session(described_session.clone(), None)
            .unwrap()
            .as_value(),
        &described_session
    );
    assert_eq!(
        parse_checkout_input(described_input.clone())
            .unwrap()
            .as_value(),
        &described_input
    );

    for invalid in [json!(""), json!(1)] {
        described_session["description"] = invalid.clone();
        assert!(parse_payment_session(described_session.clone(), None).is_err());
    }
    for invalid in [Value::Null, json!(""), json!(1)] {
        described_input["description"] = invalid;
        assert!(parse_checkout_input(described_input.clone()).is_err());
    }
}

#[tokio::test]
async fn session_refresh_treats_null_description_as_omitted() {
    let described_session = fixture("session");
    let mut session = described_session.clone();
    session.as_object_mut().unwrap().remove("description");
    let mut null_description = session.clone();
    null_description["description"] = Value::Null;
    let fake = Arc::new(Fake::default());
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    fake.replies.lock().unwrap().extend([
        reply(null_description.clone()),
        reply(session.clone()),
        reply(null_description),
        reply(described_session),
    ]);
    for _ in 0..3 {
        assert_eq!(
            client.read_session(None).await.unwrap().as_value(),
            &session
        );
    }
    assert!(client.read_session(None).await.is_err());
}

#[test]
fn return_url_validation_matches_checkout_input_and_session() {
    let max_length = format!("http://merchant.example/{}", "é".repeat(1012));
    let mut input = fixture("input");
    let mut session = fixture("session");
    assert_eq!(
        parse_checkout_input(input.clone()).unwrap().return_url(),
        None
    );
    assert_eq!(
        parse_payment_session(session.clone(), None)
            .unwrap()
            .return_url(),
        None
    );
    for address in [
        "merchant-app://orders/1",
        "HTTP://Merchant.Example:80/orders/%FF#details",
        "http://127.0.0.1/orders/1",
        "http://127.0.0.1.:8080/orders/1",
        "http://１２７.０.０.１/orders/1",
        "http://127。0。0。1/orders/1",
        "http://[::1]:65535/orders/1",
        "http://merchant.example:0/orders/1",
        &max_length,
    ] {
        input["returnUrl"] = json!(address);
        session["returnUrl"] = json!(address);
        assert_eq!(
            parse_checkout_input(input.clone()).unwrap().return_url(),
            Some(address)
        );
        assert_eq!(
            parse_payment_session(session.clone(), Some("https://connect.invisipay.fi"))
                .unwrap()
                .return_url(),
            Some(address)
        );
    }
    let too_long = format!("{max_length}a");
    for address in [
        "",
        "/orders/1",
        "//merchant.example/orders/1",
        "merchant-app:",
        "http:merchant.example/orders/1",
        "http:///orders/1",
        "http://[invalid]/orders/1",
        "http://[fe80::1%25en0]/orders/1",
        "http://%65xample.com/orders/1",
        "http://127.0.0.999/orders/1",
        "http://127.1/orders/1",
        "http://0177.0.0.1/orders/1",
        "http://0x7f000001/orders/1",
        "http://merchant.example:65536/orders/1",
        "http://merchant.example/orders/1 2",
        "http://merchant.example/orders/1\u{a0}2",
        "http://merchant.example/orders/1\u{85}2",
        "http://merchant.example/orders/1\u{feff}2",
        "http://merchant.example/orders\\1",
        "http://merchant.example/orders/%2",
        &too_long,
    ] {
        input["returnUrl"] = json!(address);
        session["returnUrl"] = json!(address);
        assert!(parse_checkout_input(input.clone()).is_err(), "{address}");
        assert!(
            parse_payment_session(session.clone(), None).is_err(),
            "{address}"
        );
    }
    input["returnUrl"] = Value::Null;
    session["returnUrl"] = Value::Null;
    assert!(parse_checkout_input(input).is_err());
    assert!(parse_payment_session(session, None).is_err());
}

#[tokio::test]
async fn return_url_survives_402_and_authenticated_reads_without_being_requested() {
    let checkout = parse_checkout(fixture("checkout")).unwrap();
    let address = "HTTP://Merchant.Example:80/orders/%FF#details";
    for (initial, updated) in [
        (Some(address), Some("merchant-app://orders/1")),
        (Some(address), None),
        (None, Some(address)),
    ] {
        let fake = Arc::new(Fake::default());
        let mut session = fixture("session");
        if let Some(address) = initial {
            session["returnUrl"] = json!(address);
        }
        let parsed = parse_payment_session(session.clone(), None).unwrap();
        let response = payment_required_response(&parsed, &checkout).unwrap();
        assert_eq!(parse_json(&response.body).unwrap(), session);
        let mut client = IppClient::from_payment_required_with_transport(
            response,
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(fake.calls.lock().unwrap().is_empty());
        let settled_address = |name| {
            let mut result = named_fixture(name);
            if let Some(address) = initial {
                result["returnUrl"] = json!(address);
            }
            result
        };
        let terminal = settled_address(if updated.is_some() {
            "succeeded"
        } else {
            "expired-with-exception"
        });
        fake.replies
            .lock()
            .unwrap()
            .push_back(reply(terminal.clone()));
        assert_eq!(
            client.read_session(None).await.unwrap().return_url(),
            initial
        );
        let mut changed = terminal;
        if let Some(address) = updated {
            changed["returnUrl"] = json!(address);
        } else {
            changed.as_object_mut().unwrap().remove("returnUrl");
        }
        fake.replies.lock().unwrap().push_back(reply(changed));
        assert!(matches!(
            client.read_session(None).await,
            Err(Error::InvalidMessage)
        ));
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls
            .iter()
            .all(|call| call.method == "GET" && call.url == checkout.session_url()));
    }
}

#[tokio::test]
async fn return_url_rejects_session_token_in_402_and_authenticated_reads() {
    let checkout = parse_checkout(fixture("checkout")).unwrap();
    let (_, token) = parse_checkout_entry(checkout.checkout_url()).unwrap();
    let encoded = format!("%{:02x}{}", token.as_bytes()[0], &token[1..]);
    for secret in [&token, &encoded] {
        let mut session = fixture("session");
        let parsed = parse_payment_session(session.clone(), None).unwrap();
        let mut response = payment_required_response(&parsed, &checkout).unwrap();
        session["returnUrl"] = json!(format!("http://merchant.example/%FF#{secret}"));
        let parsed = parse_payment_session(session.clone(), None).unwrap();
        assert!(matches!(
            payment_required_response(&parsed, &checkout),
            Err(Error::InvalidMessage)
        ));
        response.body = serde_json::to_vec(&session).unwrap();
        let fake = Arc::new(Fake::default());
        assert!(matches!(
            IppClient::from_payment_required_with_transport(
                response,
                fake.clone(),
                Duration::from_secs(1)
            ),
            Err(Error::InvalidMessage)
        ));
        assert!(fake.calls.lock().unwrap().is_empty());
        fake.replies.lock().unwrap().push_back(reply(session));
        let mut client = IppClient::from_checkout_with_transport(
            &checkout,
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client.read_session(None).await,
            Err(Error::InvalidMessage)
        ));
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
    }
}
#[tokio::test]
async fn confirm_credential_and_recovery_keep_original_links_and_terms() {
    let fake = Arc::new(Fake::default());
    let session = fixture("session");
    let request = fixture("request");
    fake.replies.lock().unwrap().push_back(reply(session));
    let mut confirmed = reply(request.clone());
    confirmed.status = 201;
    confirmed.headers.insert(
        "LoCaTiOn".into(),
        "https://connect.invisipay.fi/arbitrary/request?revision=1".into(),
    );
    fake.replies.lock().unwrap().push_back(confirmed);
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    let r = client
        .confirm("base_usdc", "confirm-1", None)
        .await
        .unwrap();
    assert_eq!(r.request_id(), "req_test");
    assert_eq!(r.mode(), Mode::Payment);
    assert!(client
        .confirm("another-option", "confirm-2", None)
        .await
        .is_err());
    let credential = parse_credential(fixture("credential"), Some(&r)).unwrap();
    let mut ack = reply(
        json!({"ippVersion":1,"type":"credential_acknowledgement","status":"accepted","sessionId":"ses_test","requestId":"req_test"}),
    );
    ack.status = 202;
    fake.replies.lock().unwrap().push_back(ack);
    client
        .submit_credential(&credential, Some("credential-1"), None)
        .await
        .unwrap();
    let mut processing = request.clone();
    processing["status"] = json!("processing");
    fake.replies.lock().unwrap().push_back(reply(processing));
    client.read_request(None).await.unwrap();
    let mut changed = request;
    changed["expiresAt"] = json!("2026-11-17T09:00:00Z");
    fake.replies.lock().unwrap().push_back(reply(changed));
    assert!(client.read_request(None).await.is_err());
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 5);
    assert_eq!(calls[1].method, "POST");
    assert_eq!(calls[1].headers["idempotency-key"], "confirm-1");
    assert_eq!(calls[1].url, "https://connect.invisipay.fi/custom/confirm");
    assert_eq!(calls[2].url, "https://connect.invisipay.fi/custom/hints");
    assert_eq!(calls[3].method, "GET");
    assert_eq!(
        calls[3].url,
        "https://connect.invisipay.fi/arbitrary/request?revision=1"
    );
}
#[tokio::test]
async fn polling_honors_success_and_error_retry_after_and_deadline() {
    for error in [false, true] {
        let fake = Arc::new(Fake::default());
        let mut first = if error {
            let mut r = reply(
                json!({"ippVersion":1,"type":"error","error":{"code":"busy","message":"opaque credential must not leak","retryable":true}}),
            );
            r.status = 503;
            r
        } else {
            reply(fixture("session"))
        };
        first.headers.insert("ReTrY-AfTeR".into(), "1".into());
        fake.replies.lock().unwrap().push_back(first);
        let mut client = IppClient::with_transport(
            "https://connect.invisipay.fi/session",
            "opaque",
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client
                .wait_for_result(Duration::from_millis(1), Duration::from_millis(30), None)
                .await,
            Err(Error::Timeout)
        ));
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
    }
}
#[tokio::test]
async fn merchant_creation_replays_expired_input_across_service_origins() {
    let fake = Arc::new(Fake::default());
    let mut input = fixture("input");
    input["expiresAt"] = json!("2000-01-01T00:00:00Z");
    input["returnUrl"] = json!("merchant-app://orders/1");
    let input = parse_checkout_input(input).unwrap();
    let checkout = json!({"ippVersion":1,"type":"checkout","sessionUrl":"https://connect.invisipay.fi/session","checkoutUrl":create_checkout_url("https://connect.invisipay.fi/session","wallet-token","https://wallet.example.test/checkout").unwrap(),"expiresAt":input.expires_at()});
    for _ in 0..2 {
        let mut response = reply(checkout.clone());
        response.status = 201;
        fake.replies.lock().unwrap().push_back(response);
    }
    let merchant = IppMerchantClient::with_transport(
        "https://merchant.example.test/create?version=1",
        "merchant-token",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    for secret in ["merchant-token", "%6derchant-token"] {
        let mut bad_input = fixture("input");
        bad_input["returnUrl"] = json!(format!("merchant-app://orders/%FF#{secret}"));
        let bad_input = parse_checkout_input(bad_input).unwrap();
        assert!(matches!(
            merchant.create_checkout(&bad_input, "same-key", None).await,
            Err(Error::InvalidMessage)
        ));
    }
    assert!(fake.calls.lock().unwrap().is_empty());
    for _ in 0..2 {
        let c = merchant
            .create_checkout(&input, "same-key", None)
            .await
            .unwrap();
        assert_eq!(c.session_url(), "https://connect.invisipay.fi/session");
    }
    let calls = fake.calls.lock().unwrap();
    assert_eq!(
        calls[0].url,
        "https://merchant.example.test/create?version=1"
    );
    assert_eq!(calls[0].body, calls[1].body);
    assert_eq!(
        parse_json(calls[0].body.as_deref().unwrap()).unwrap()["returnUrl"],
        "merchant-app://orders/1"
    );
    assert_eq!(
        calls[0].headers["idempotency-key"],
        calls[1].headers["idempotency-key"]
    );
}
#[tokio::test]
async fn service_errors_are_sanitized_and_cookies_are_not_sent() {
    let fake = Arc::new(Fake::default());
    let mut response = reply(fixture("session"));
    response
        .headers
        .insert("Set-Cookie".into(), "credential=opaque; Secure".into());
    fake.replies.lock().unwrap().push_back(response);
    let mut error = reply(
        json!({"ippVersion":1,"type":"error","error":{"code":"temporarily_unavailable","message":"secret opaque echoed","retryable":true}}),
    );
    error.status = 503;
    error.headers.insert("Retry-After".into(), "5".into());
    fake.replies.lock().unwrap().push_back(error);
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    client.read_session(None).await.unwrap();
    let err = client.read_session(None).await.unwrap_err();
    assert!(!format!("{err:?}").contains("opaque"));
    assert!(!err.to_string().contains("opaque"));
    match err {
        Error::Service {
            code,
            status,
            retryable,
            retry_after,
        } => {
            assert_eq!(code, "temporarily_unavailable");
            assert_eq!(status, 503);
            assert!(retryable);
            assert_eq!(retry_after, Some(Duration::from_secs(5)));
        }
        _ => panic!("unexpected error"),
    };
    assert!(fake
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|r| !r.headers.contains_key("cookie")));
}
#[test]
fn payment_required_accepts_mixed_case_headers() {
    let session = parse_payment_session(fixture("session"), None).unwrap();
    let checkout=parse_checkout(json!({"ippVersion":1,"type":"checkout","sessionUrl":"https://connect.invisipay.fi/session","checkoutUrl":create_checkout_url("https://connect.invisipay.fi/session","wallet-token","https://wallet.example.test/checkout").unwrap(),"expiresAt":session.expires_at()})).unwrap();
    let mut response = payment_required_response(&session, &checkout).unwrap();
    let ct = response.headers.remove("content-type").unwrap();
    let link = response.headers.remove("link").unwrap();
    response.headers.insert("Content-Type".into(), ct);
    response.headers.insert("Link".into(), link);
    IppClient::from_payment_required(response).unwrap();
}
#[test]
fn retry_after_is_bounded_before_constructing_a_timer() {
    assert_eq!(
        retry_after(Some("18446744073709551615")),
        Some(Duration::from_millis(2147483647))
    );
    assert_eq!(
        retry_after(Some("Fri, 01 Jan 9999 00:00:00 GMT")),
        Some(Duration::from_millis(2147483647))
    );
}
struct Never;
impl Transport for Never {
    fn send<'a>(&'a self, _: HttpRequest) -> TransportFuture<'a> {
        Box::pin(std::future::pending())
    }
}
#[tokio::test]
async fn request_timeout_and_poll_deadline_cover_stalled_reads() {
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        Arc::new(Never),
        Duration::from_millis(10),
    )
    .unwrap();
    assert!(matches!(
        client.read_session(None).await,
        Err(Error::Timeout)
    ));
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        Arc::new(Never),
        Duration::from_secs(60),
    )
    .unwrap();
    assert!(matches!(
        client
            .wait_for_result(Duration::from_millis(1), Duration::from_millis(10), None)
            .await,
        Err(Error::Timeout)
    ));
    let cancel = Cancellation::default();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        trigger.cancel();
    });
    assert!(matches!(
        client
            .wait_for_result(
                Duration::from_secs(10),
                Duration::from_secs(60),
                Some(&cancel)
            )
            .await,
        Err(Error::Cancelled)
    ));
}
#[test]
fn payment_required_link_parser_handles_whitespace_and_commas_in_urls() {
    let session = parse_payment_session(fixture("session"), None).unwrap();
    let checkout=parse_checkout(json!({"ippVersion":1,"type":"checkout","sessionUrl":"https://connect.invisipay.fi/session?a=one,two","checkoutUrl":create_checkout_url("https://connect.invisipay.fi/session?a=one,two","wallet-token","https://wallet.example.test/checkout").unwrap(),"expiresAt":session.expires_at()})).unwrap();
    let mut response = payment_required_response(&session, &checkout).unwrap();
    let links = response.headers["link"]
        .replace(">; rel=", "> \t;\t rel=")
        .replace(", <", ",<");
    response.headers.insert("link".into(), links);
    IppClient::from_payment_required(response).unwrap();
}
#[tokio::test]
async fn payment_required_recovery_retains_initial_terms_with_custom_transport() {
    let session = parse_payment_session(fixture("session"), None).unwrap();
    let checkout=parse_checkout(json!({"ippVersion":1,"type":"checkout","sessionUrl":"https://connect.invisipay.fi/session","checkoutUrl":create_checkout_url("https://connect.invisipay.fi/session","wallet-token","https://wallet.example.test/checkout").unwrap(),"expiresAt":session.expires_at()})).unwrap();
    let response = payment_required_response(&session, &checkout).unwrap();
    let fake = Arc::new(Fake::default());
    let mut changed = session.into_value();
    changed["options"][0]["amount"] = json!("2");
    fake.replies.lock().unwrap().push_back(reply(changed));
    let mut client =
        IppClient::from_payment_required_with_transport(response, fake, Duration::from_secs(1))
            .unwrap();
    assert!(matches!(
        client.read_session(None).await,
        Err(Error::InvalidMessage)
    ));
}
#[tokio::test]
async fn malformed_service_codes_and_unexpected_success_statuses_are_rejected() {
    for (status, code) in [(503, "Bad_Code"), (503, "1bad"), (201, "valid_code")] {
        let fake = Arc::new(Fake::default());
        let mut error = reply(
            json!({"ippVersion":1,"type":"error","error":{"code":code,"message":"service error","retryable":true}}),
        );
        error.status = status;
        fake.replies.lock().unwrap().push_back(error);
        let mut client = IppClient::with_transport(
            "https://connect.invisipay.fi/session",
            "opaque",
            fake,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(
            client.read_session(None).await,
            Err(Error::InvalidMessage)
        ));
    }
    assert_eq!(
        retry_after(Some("1000000000000000000000000")),
        Some(Duration::from_millis(2147483647))
    );
}
fn named_fixture(name: &str) -> Value {
    let corpus: Value =
        serde_json::from_str(include_str!("fixtures/ipp-wire-vectors.json")).unwrap();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    serde_json::from_str(case["json"].as_str().unwrap()).unwrap()
}
#[tokio::test]
async fn credit_key_in_confirm_location_is_rejected_before_caching() {
    let fake = Arc::new(Fake::default());
    let request = named_fixture("credit-request");
    let secret = request["credit"]["creditSharedKey"].as_str().unwrap();
    fake.replies
        .lock()
        .unwrap()
        .push_back(reply(named_fixture("credit-open")));
    let mut response = reply(request.clone());
    response.status = 201;
    response.headers.insert(
        "Location".into(),
        format!("https://connect.invisipay.fi/request/{secret}"),
    );
    fake.replies.lock().unwrap().push_back(response);
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(matches!(
        client.confirm("base_usdc", "confirm-1", None).await,
        Err(Error::InvalidMessage)
    ));
    assert!(client.read_request(None).await.is_err());
    assert_eq!(fake.calls.lock().unwrap().len(), 2);
}
#[tokio::test]
async fn credit_key_in_later_session_links_is_rejected_and_original_url_is_retained() {
    for field in ["confirm", "request"] {
        let fake = Arc::new(Fake::default());
        let mut session = named_fixture("credit-open");
        let request = named_fixture("credit-request");
        let secret = request["credit"]["creditSharedKey"].as_str().unwrap();
        fake.replies
            .lock()
            .unwrap()
            .push_back(reply(session.clone()));
        let mut response = reply(request.clone());
        response.status = 201;
        response.headers.insert(
            "Location".into(),
            "https://connect.invisipay.fi/original-request".into(),
        );
        fake.replies.lock().unwrap().push_back(response);
        let mut client = IppClient::with_transport(
            "https://connect.invisipay.fi/session",
            "opaque",
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        client
            .confirm("base_usdc", "confirm-1", None)
            .await
            .unwrap();
        session["status"] = json!("requires_action");
        session["activeRequestId"] = json!("req_test");
        session["links"]["request"] =
            json!({"href":"https://connect.invisipay.fi/original-request","method":"GET"});
        session["links"][field]["href"] =
            json!(format!("https://connect.invisipay.fi/private/{secret}"));
        fake.replies.lock().unwrap().push_back(reply(session));
        assert!(matches!(
            client.read_session(None).await,
            Err(Error::InvalidMessage)
        ));
        fake.replies.lock().unwrap().push_back(reply(request));
        client.read_request(None).await.unwrap();
        assert_eq!(
            fake.calls.lock().unwrap().last().unwrap().url,
            "https://connect.invisipay.fi/original-request"
        );
    }
}

#[tokio::test]
async fn first_credit_request_rechecks_the_cached_return_url() {
    let request = named_fixture("credit-request");
    let secret = request["credit"]["creditSharedKey"].as_str().unwrap();
    let encoded = format!("%{:02x}{}", secret.as_bytes()[0], &secret[1..]);
    for (leak, confirm) in [(secret, true), (encoded.as_str(), false)] {
        let fake = Arc::new(Fake::default());
        let mut session = named_fixture("credit-open");
        session["returnUrl"] = json!(format!("merchant-app://orders/%FF#{leak}"));
        let mut request_response = reply(request.clone());
        let request_url = "https://connect.invisipay.fi/credit-request";
        if confirm {
            request_response.status = 201;
            request_response
                .headers
                .insert("Location".into(), request_url.into());
        } else {
            session["status"] = json!("requires_action");
            session["activeRequestId"] = request["requestId"].clone();
            session["links"]["request"] = json!({"href": request_url, "method": "GET"});
        }
        fake.replies
            .lock()
            .unwrap()
            .extend([reply(session), request_response]);
        let mut client = IppClient::with_transport(
            "https://connect.invisipay.fi/session",
            "opaque",
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(client
            .read_session(None)
            .await
            .unwrap()
            .return_url()
            .is_some());
        let result = if confirm {
            client.confirm("base_usdc", "confirm-1", None).await
        } else {
            client.read_request(None).await
        };
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert_eq!(fake.calls.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn cached_successful_receipt_must_match_a_request_read_after_recovery() {
    let fake = Arc::new(Fake::default());
    fake.replies
        .lock()
        .unwrap()
        .push_back(reply(named_fixture("succeeded")));
    let mut request = fixture("request");
    request["payment"]["protocolAddress"] = json!(format!("0x{}", "44".repeat(20)));
    fake.replies.lock().unwrap().push_back(reply(request));
    let mut client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake,
        Duration::from_secs(1),
    )
    .unwrap();
    client.read_session(None).await.unwrap();
    assert!(matches!(
        client.read_request(None).await,
        Err(Error::InvalidMessage)
    ));
}

fn provisional_session() -> Value {
    let mut session = named_fixture("succeeded");
    session["evidenceStatus"] = json!("provisional");
    session
}

fn withdrawn_session(status: &str) -> Value {
    let mut session = provisional_session();
    session["status"] = json!(status);
    session["receipt"] = Value::Null;
    session["evidenceStatus"] = Value::Null;
    if status == "failed" {
        session["failureReason"] = json!("expired");
    }
    session
}

fn client_with_replies(replies: impl IntoIterator<Item = HttpResponse>) -> (IppClient, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    fake.replies.lock().unwrap().extend(replies);
    let client = IppClient::with_transport(
        "https://connect.invisipay.fi/session",
        "opaque",
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    (client, fake)
}

#[test]
fn provisional_evidence_requires_a_successful_payment_with_a_receipt() {
    let provisional = provisional_session();
    assert_eq!(
        parse_payment_session(provisional.clone(), None)
            .unwrap()
            .into_value(),
        provisional
    );

    let mut invalid_receipt = provisional.clone();
    invalid_receipt["receipt"]["blockNumber"] = json!("invalid");
    let mut missing_receipt = provisional.clone();
    missing_receipt["receipt"] = Value::Null;
    let mut processing = withdrawn_session("processing");
    processing["evidenceStatus"] = json!("provisional");
    let mut credit = named_fixture("credit-open");
    credit["status"] = json!("succeeded");
    credit["activeRequestId"] = provisional["activeRequestId"].clone();
    credit["links"] = provisional["links"].clone();
    let mut receipt = provisional["receipt"].clone();
    receipt["creditId"] = json!("credit_test");
    receipt["creditStatus"] = json!("active");
    receipt["owner"] = receipt["protocolAddress"].clone();
    receipt["grantId"] = json!("1");
    receipt["verificationBlock"] =
        json!({"number": "1", "hash": receipt["blockHash"], "timestamp": receipt["completedAt"]});
    receipt["expiresAt"] = json!("2027-11-17T08:00:00Z");
    credit["receipt"] = receipt;
    credit["evidenceStatus"] = json!("confirmed");
    assert!(parse_payment_session(credit.clone(), None).is_ok());
    credit["evidenceStatus"] = json!("provisional");
    for invalid in [invalid_receipt, missing_receipt, processing, credit] {
        assert!(matches!(
            parse_payment_session(invalid, None),
            Err(Error::InvalidMessage)
        ));
    }
}

#[tokio::test]
async fn only_provisional_session_receipts_can_be_replaced_or_withdrawn() {
    let provisional = provisional_session();
    let confirmed = named_fixture("succeeded");
    let mut reconciling = confirmed.clone();
    reconciling["evidenceStatus"] = json!("reconciling");
    let mut disputed = confirmed.clone();
    disputed["evidenceStatus"] = json!("disputed");
    let mut replacement = provisional.clone();
    replacement["receipt"]["blockHash"] = json!(format!("0x{}", "02".repeat(32)));
    let mut final_replacement = replacement.clone();
    final_replacement["evidenceStatus"] = json!("confirmed");
    let mut disputed_replacement = replacement.clone();
    disputed_replacement["evidenceStatus"] = json!("disputed");
    let mut different_request = replacement.clone();
    different_request["activeRequestId"] = json!("req_other");
    let mut different_terms = replacement.clone();
    different_terms["merchant"]["name"] = json!("Changed");
    let requires_action = withdrawn_session("requires_action");
    let processing = withdrawn_session("processing");
    let failed = withdrawn_session("failed");
    for (old, next, valid) in [
        (&provisional, &requires_action, true),
        (&provisional, &processing, true),
        (&provisional, &failed, true),
        (&provisional, &replacement, true),
        (&provisional, &final_replacement, true),
        (&provisional, &disputed_replacement, true),
        (&provisional, &reconciling, false),
        (&provisional, &different_request, false),
        (&provisional, &different_terms, false),
        (&confirmed, &reconciling, true),
        (&confirmed, &provisional, false),
        (&confirmed, &final_replacement, false),
        (&reconciling, &provisional, false),
        (&reconciling, &requires_action, false),
        (&disputed, &provisional, false),
        (&failed, &provisional, false),
    ] {
        let (mut client, _) = client_with_replies([reply(old.clone()), reply(next.clone())]);
        client.read_session(None).await.unwrap();
        let result = client.read_session(None).await;
        if valid {
            assert_eq!(result.unwrap().as_value(), next);
        } else {
            assert!(matches!(result, Err(Error::InvalidMessage)));
        }
    }
}

#[tokio::test]
async fn request_and_confirm_use_the_session_to_protect_payment_success() {
    for session in [
        withdrawn_session("processing"),
        provisional_session(),
        named_fixture("succeeded"),
    ] {
        let formally_succeeded = session["evidenceStatus"] == "confirmed";
        let request = named_fixture("payment-request");
        let mut succeeded_request = request.clone();
        succeeded_request["status"] = json!("succeeded");
        let mut confirm_response = reply(request.clone());
        confirm_response.headers.insert(
            "location".into(),
            session["links"]["request"]["href"].as_str().unwrap().into(),
        );
        let (mut client, _) = client_with_replies([
            reply(session),
            reply(succeeded_request.clone()),
            reply(request.clone()),
            reply(succeeded_request),
            confirm_response,
        ]);
        assert_eq!(
            client.read_request(None).await.unwrap().as_value()["status"],
            "succeeded"
        );
        let refreshed = client.read_request(None).await;
        assert_eq!(
            client.read_request(None).await.unwrap().as_value()["status"],
            "succeeded"
        );
        let replayed = client.confirm("base_usdc", "confirm-1", None).await;
        for result in [refreshed, replayed] {
            if formally_succeeded {
                assert!(matches!(result, Err(Error::InvalidMessage)));
            } else {
                assert_eq!(result.unwrap().into_value(), request);
            }
        }
    }
}

#[tokio::test]
async fn formal_payment_success_rejects_the_first_non_successful_request() {
    let request = named_fixture("payment-request");
    for evidence in ["confirmed", "reconciling", "disputed"] {
        let mut session = named_fixture("succeeded");
        session["evidenceStatus"] = json!(evidence);
        let (mut client, _) = client_with_replies([reply(session), reply(request.clone())]);
        client.read_session(None).await.unwrap();
        assert!(matches!(
            client.read_request(None).await,
            Err(Error::InvalidMessage)
        ));
    }
}

#[tokio::test]
async fn failed_requests_and_successful_credit_requests_remain_terminal() {
    for (mode, initial, failure) in [
        ("payment", "failed", json!("expired")),
        ("credit", "succeeded", Value::Null),
    ] {
        let mut session = named_fixture(&format!("{mode}-open"));
        let request = named_fixture(&format!("{mode}-request"));
        session["status"] = json!("processing");
        session["activeRequestId"] = request["requestId"].clone();
        session["links"]["request"] =
            json!({"href": "https://connect.invisipay.fi/read", "method": "GET"});
        let mut terminal_request = request.clone();
        terminal_request["status"] = json!(initial);
        terminal_request["failureReason"] = failure;
        let (mut client, _) =
            client_with_replies([reply(session), reply(terminal_request), reply(request)]);
        client.read_request(None).await.unwrap();
        assert!(matches!(
            client.read_request(None).await,
            Err(Error::InvalidMessage)
        ));
    }
}

#[tokio::test]
async fn wait_for_result_waits_for_confirmed_evidence_or_failure() {
    let confirmed = named_fixture("succeeded");
    let mut reconciling = confirmed.clone();
    reconciling["evidenceStatus"] = json!("reconciling");
    let mut disputed = confirmed.clone();
    disputed["evidenceStatus"] = json!("disputed");
    for sequence in [
        vec![
            provisional_session(),
            withdrawn_session("requires_action"),
            confirmed.clone(),
        ],
        vec![reconciling, disputed, confirmed],
        vec![provisional_session(), withdrawn_session("failed")],
    ] {
        let expected = sequence.last().unwrap().clone();
        let reads = sequence.len();
        let (mut client, fake) = client_with_replies(sequence.into_iter().map(reply));
        let session = client
            .wait_for_result(Duration::from_millis(1), Duration::from_secs(1), None)
            .await
            .unwrap();
        assert_eq!(session.into_value(), expected);
        let calls = fake.calls.lock().unwrap();
        assert_eq!(calls.len(), reads);
        assert!(calls.iter().all(|call| call.method == "GET"));
    }
}
