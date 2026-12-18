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

fn extended(value: &Value, revision: u8) -> Value {
    let mut result = value.clone();
    for path in [
        "",
        "/merchant",
        "/options/0/asset",
        "/options/0/credit",
        "/payment/recipient",
        "/credit",
        "/credit/initialPayment",
        "/receipt",
        "/receipt/initialPayment",
        "/error",
    ] {
        if let Some(Value::Object(fields)) = result.pointer_mut(path) {
            fields.insert("extra".into(), json!({"revision": revision}));
        }
    }
    result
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
async fn merchant_logo_can_change_across_402_and_reads_but_name_is_frozen() {
    let checkout = parse_checkout(fixture("checkout")).unwrap();
    let (_, token) = parse_checkout_entry(checkout.checkout_url()).unwrap();
    let session = fixture("session");
    let with_logo = |path: &str| {
        let mut value = session.clone();
        value["merchant"]["logoUrl"] = json!(format!("https://cdn.example/{path}.png"));
        value
    };
    let first = parse_payment_session(with_logo("one"), None).unwrap();
    let response = payment_required_response(&first, &checkout).unwrap();
    assert_eq!(parse_json(&response.body).unwrap(), with_logo("one"));
    let mut renamed = with_logo("one");
    renamed["merchant"]["name"] = json!("Other Store");
    let fake = Arc::new(Fake::default());
    fake.replies.lock().unwrap().extend([
        reply(with_logo("two")),
        reply(session.clone()),
        reply(with_logo("one")),
        reply(with_logo(&token)),
        reply(renamed),
    ]);
    let mut client = IppClient::from_payment_required_with_transport(
        response,
        fake.clone(),
        Duration::from_secs(1),
    )
    .unwrap();
    for expected in [
        with_logo("two"),
        session.clone(),
        with_logo("one"),
        session.clone(),
    ] {
        assert_eq!(
            client.read_session(None).await.unwrap().into_value(),
            expected
        );
    }
    assert!(matches!(
        client.read_session(None).await,
        Err(Error::InvalidMessage)
    ));
    assert!(fake
        .calls
        .lock()
        .unwrap()
        .iter()
        .all(|call| call.method == "GET" && call.url == checkout.session_url()));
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
    let expected = json!({
        "ippVersion": 1, "type": "credential_acknowledgement", "status": "accepted",
        "sessionId": "ses_test", "requestId": "req_test"
    });
    let mut extended = expected.clone();
    extended["extra"] = json!({"value": true});
    let mut ack = reply(extended);
    ack.status = 202;
    fake.replies.lock().unwrap().push_back(ack);
    let accepted = client
        .submit_credential(&credential, Some("credential-1"), None)
        .await
        .unwrap();
    assert_eq!(accepted.into_value(), expected);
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
    for revision in 1..=2 {
        let mut response = reply(extended(&checkout, revision));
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
        assert_eq!(c.as_value(), &checkout);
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
    let mut error = reply(json!({
        "ippVersion": 1, "type": "error", "extra": "opaque",
        "error": {
            "code": "temporarily_unavailable", "message": "secret opaque echoed",
            "retryable": true, "extra": "opaque"
        }
    }));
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
    for (status, code) in [
        (503, json!("Bad_Code")),
        (503, json!("1bad")),
        (503, json!(1)),
        (201, json!("valid_code")),
    ] {
        let fake = Arc::new(Fake::default());
        let mut error = reply(json!({
            "ippVersion": 1, "type": "error", "extra": true,
            "error": {"code": code, "message": "service error", "retryable": true}
        }));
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

fn unsuccessful_session(status: &str) -> Value {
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

fn confirmed_credit(initial: bool) -> Value {
    let mut credit = named_fixture("succeeded");
    credit["mode"] = json!("credit");
    credit["options"] = named_fixture("credit-open")["options"].clone();
    let receipt = &mut credit["receipt"];
    receipt["creditId"] = json!("credit_test");
    receipt["creditStatus"] = json!("active");
    receipt["owner"] = receipt["protocolAddress"].clone();
    receipt["grantId"] = json!("1");
    receipt["verificationBlock"] =
        json!({"number": "1", "hash": receipt["blockHash"], "timestamp": receipt["completedAt"]});
    receipt["expiresAt"] = json!("2027-11-17T08:00:00Z");
    if initial {
        receipt["initialPayment"] = json!({
            "noteCommitment": format!("0x{}", "02".repeat(32)),
            "grossAmount": "6", "netAmount": "5", "feeAmount": "1",
            "feeRecipient": receipt["owner"]
        });
        credit["options"][0]["credit"]["initialPayment"] = json!({"amount": "5"});
    }
    credit
}

#[test]
fn provisional_evidence_requires_a_successful_session_with_a_receipt() {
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
    let mut processing = unsuccessful_session("processing");
    processing["evidenceStatus"] = json!("provisional");
    assert!(parse_payment_session(confirmed_credit(false), None).is_ok());
    let mut credit = confirmed_credit(true);
    credit["evidenceStatus"] = json!("provisional");
    let mut extended = credit.clone();
    extended["receipt"]["verificationBlock"]["extra"] = json!(1);
    extended["receipt"]["initialPayment"]["extra"] = json!(true);
    let parsed = parse_payment_session(extended, None).unwrap();
    assert_eq!(parsed.as_value(), &credit);
    assert!(matches!(parsed.receipt(), Some(Receipt::Credit(_))));
    credit["receipt"]["initialPayment"]["recipient"] = Value::Null;
    assert!(parse_payment_session(credit, None).is_err());
    for invalid in [invalid_receipt, missing_receipt, processing] {
        assert!(matches!(
            parse_payment_session(invalid, None),
            Err(Error::InvalidMessage)
        ));
    }
}

#[tokio::test]
async fn changing_extensions_preserve_frozen_terms_from_402_to_confirmation() {
    let checkout = parse_checkout(named_fixture("checkout")).unwrap();
    let location = "https://connect.invisipay.fi/from-confirm";
    for (mode, initial) in [("payment", false), ("credit", false), ("credit", true)] {
        let confirmed = if mode == "payment" {
            named_fixture("succeeded")
        } else {
            confirmed_credit(initial)
        };
        let mut open = named_fixture(&format!("{mode}-open"));
        open["options"] = confirmed["options"].clone();
        let mut request = named_fixture(&format!("{mode}-request"));
        if initial {
            request["credit"]["initialPayment"] =
                open["options"][0]["credit"]["initialPayment"].clone();
        }
        let mut active = open.clone();
        active["status"] = request["status"].clone();
        active["activeRequestId"] = request["requestId"].clone();
        active["links"] = confirmed["links"].clone();
        let mut refreshed = extended(&active, 1);
        if let Some(key) = request["credit"]["creditSharedKey"].as_str() {
            refreshed["merchant"]["logoUrl"] = json!(format!("https://cdn.example/{key}.png"));
        }
        let mut processing = active.clone();
        processing["status"] = json!("processing");
        let mut provisional = confirmed.clone();
        provisional["evidenceStatus"] = json!("provisional");

        let mut changed = extended(&request, 3);
        if mode == "payment" {
            changed["payment"]["recipient"]["identity"] = json!(format!("0x{}", "02".repeat(32)));
        } else if initial {
            changed["credit"]["initialPayment"]["amount"] = json!("6");
        } else {
            changed["credit"]["singleLimit"] = json!("1");
        }
        assert!(parse_payment_request(changed.clone(), None).is_ok());

        let session = parse_payment_session(extended(&open, 1), None).unwrap();
        let mut required = payment_required_response(&session, &checkout).unwrap();
        assert_eq!(parse_json(&required.body).unwrap(), open);
        required.body = serde_json::to_vec(&extended(&open, 2)).unwrap();
        let mut confirm = reply(extended(&request, 1));
        confirm.status = 201;
        confirm.headers.insert("Location".into(), location.into());
        let ack = json!({
            "ippVersion": 1, "type": "credential_acknowledgement", "status": "accepted",
            "sessionId": request["sessionId"], "requestId": request["requestId"]
        });
        let mut accepted = reply(extended(&ack, 1));
        accepted.status = 202;
        let fake = Arc::new(Fake::default());
        fake.replies.lock().unwrap().extend([
            reply(open.clone()),
            confirm,
            reply(extended(&request, 2)),
            reply(refreshed),
            reply(changed),
            reply(request.clone()),
            accepted,
            reply(extended(&processing, 2)),
            reply(extended(&provisional, 3)),
            reply(confirmed.clone()),
        ]);
        let mut client = IppClient::from_payment_required_with_transport(
            required,
            fake.clone(),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(client.read_session(None).await.unwrap().into_value(), open);
        let selected = client.confirm("base_usdc", "one", None).await.unwrap();
        assert_eq!(selected.as_value(), &request);
        assert_eq!(client.read_request(None).await.unwrap(), selected);
        assert_eq!(
            client.read_session(None).await.unwrap().into_value(),
            active
        );
        assert!(matches!(
            client.read_request(None).await,
            Err(Error::InvalidMessage)
        ));
        let current = client.read_request(None).await.unwrap();
        assert_eq!(current, selected);
        let proof = named_fixture(&format!("{mode}-credential"));
        let credential = parse_credential(proof.clone(), Some(&current)).unwrap();
        let result = client
            .submit_credential(&credential, None, None)
            .await
            .unwrap();
        assert_eq!(result.into_value(), ack);
        let settled = client
            .wait_for_result(Duration::from_millis(1), Duration::from_secs(1), None)
            .await
            .unwrap();
        assert_eq!(settled.into_value(), confirmed);

        let calls = fake.calls.lock().unwrap();
        let session_url = checkout.session_url();
        let current_url = active["links"]["request"]["href"].as_str().unwrap();
        assert_eq!(
            calls
                .iter()
                .map(|c| (c.method.as_str(), c.url.as_str()))
                .collect::<Vec<_>>(),
            [
                ("GET", session_url),
                ("POST", open["links"]["confirm"]["href"].as_str().unwrap()),
                ("GET", location),
                ("GET", session_url),
                ("GET", current_url),
                ("GET", current_url),
                (
                    "POST",
                    request["links"]["credentials"]["href"].as_str().unwrap()
                ),
                ("GET", session_url),
                ("GET", session_url),
                ("GET", session_url),
            ]
        );
        assert_eq!(
            parse_json(calls[1].body.as_deref().unwrap()).unwrap(),
            json!({"optionId": "base_usdc"})
        );
        assert_eq!(
            parse_json(calls[6].body.as_deref().unwrap()).unwrap(),
            proof
        );
    }
}

#[tokio::test]
async fn polling_retries_extended_errors_by_get_until_failure() {
    let busy = json!({
        "ippVersion": 1, "type": "error",
        "error": {"code": "busy", "message": "Try again", "retryable": true}
    });
    let [limited, unavailable] = [429, 503].map(|status| {
        let mut response = reply(extended(&busy, 1));
        response.status = status;
        response.headers.insert("Retry-After".into(), "0".into());
        response
    });
    let failed = named_fixture("expired-with-exception");
    let (mut client, fake) =
        client_with_replies([limited, unavailable, reply(extended(&failed, 2))]);
    let result = client
        .wait_for_result(Duration::from_secs(2), Duration::from_secs(1), None)
        .await
        .unwrap();
    assert_eq!(result.into_value(), failed);
    let calls = fake.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    assert!(calls
        .iter()
        .all(|c| c.method == "GET" && c.url == "https://connect.invisipay.fi/session"));
}

#[tokio::test]
async fn wait_for_result_waits_for_confirmed_evidence_or_failure() {
    let confirmed = named_fixture("succeeded");
    let mut reconciling = confirmed.clone();
    reconciling["evidenceStatus"] = json!("reconciling");
    let mut disputed = confirmed.clone();
    disputed["evidenceStatus"] = json!("disputed");
    for sequence in [
        vec![provisional_session(), confirmed.clone()],
        vec![reconciling, disputed, confirmed],
        vec![unsuccessful_session("failed")],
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
