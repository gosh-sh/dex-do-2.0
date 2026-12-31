//! T §§8.1, 22.6: no error answer of the module carries a byte of the refused request.
use super::*;

#[tokio::test]
async fn t8_1_an_error_of_the_module_carries_no_byte_of_the_request_body() {
    const MARK: &str = "canary-of-the-body";
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    for path in ["/v1/operator", "/v1/attest", "/v1/secrets", "/v1/recheck"] {
        for (body, status, code) in [
            (format!("{{\"{MARK}\""), 400, "malformed"),
            (json!({MARK:MARK}).to_string(), 400, "malformed"),
            (MARK.repeat(4096), 413, "too_large"),
        ] {
            let url = harness.url(path);
            let mut request = match path {
                "/v1/operator" => harness.client.put(url),
                _ => harness.client.post(url),
            };
            if path == "/v1/recheck" {
                let nonce = harness.request_nonce().await;
                for (name, value) in signed(&owner(), path, body.as_bytes(), &nonce) {
                    request = request.header(name, value);
                }
            }
            let request = request.header("content-type", "application/json");
            let answer = request.body(body).send().await.unwrap();
            assert_eq!(answer.status(), status, "{path}");
            let answer = answer.text().await.unwrap();
            assert!(!answer.contains("canary"), "{path}: {answer}");
            assert_error_body(&serde_json::from_str(&answer).unwrap(), code);
        }
    }
}
