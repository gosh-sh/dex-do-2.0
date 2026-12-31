//! GOSH Sandbox Extensions X8: the customer-invoked S3-compatible export. The file is read over
//! the attested `/files` channel, optionally encrypted on the client with the customer's own key
//! and uploaded through the ordinary authenticated S3 API under the customer's own storage
//! account. Success is reported only on the storage service's confirmed PutObject or completed
//! multipart upload; an ambiguous transfer is [`Error::Unresolved`].

use crate::sandbox::Sandbox;
use crate::{Error, Result};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// The customer's S3-compatible storage account: path-style `endpoint/bucket/key` addressing.
pub struct Storage {
    /// For example `https://s3.eu-north-1.amazonaws.com`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// How the object is uploaded.
#[derive(Clone, Copy, Debug)]
pub enum Upload {
    /// One PutObject.
    Single,
    /// A multipart upload with parts of this many bytes (the last part may be shorter); the
    /// storage service's own part-size rules apply.
    Multipart { part_size: usize },
}

/// The optional client-side encryption of X8: `nonce[12] || ChaCha20-Poly1305 ciphertext`.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let sealed = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .expect("ChaCha20-Poly1305 encryption of an in-memory buffer");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    out
}

/// The inverse of [`encrypt`].
pub fn decrypt(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 12 {
        return Err(Error::Unverified("export ciphertext"));
    }
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(&sealed[..12]), &sealed[12..])
        .map_err(|_| Error::Unverified("export ciphertext"))
}

/// X8: download `path` through `/files`, optionally encrypt it with `key`, upload it as
/// `object`. `Ok` only after the storage service confirmed the object.
#[allow(clippy::too_many_arguments)]
pub async fn export(
    sandbox: &mut Sandbox,
    user: Option<&str>,
    path: &str,
    key: Option<&[u8; 32]>,
    http: reqwest::ClientBuilder,
    storage: &Storage,
    object: &str,
    upload: Upload,
) -> Result<()> {
    let data = sandbox.read(user, path).await?;
    let body = match key {
        Some(key) => encrypt(key, &data),
        None => data,
    };
    put(http, storage, object, body, upload).await
}

/// Uploads `body` as `object`. `Ok` only on HTTP 200 of PutObject, or on a complete
/// `CompleteMultipartUploadResult` of CompleteMultipartUpload naming this object.
pub async fn put(
    http: reqwest::ClientBuilder,
    storage: &Storage,
    object: &str,
    body: Vec<u8>,
    upload: Upload,
) -> Result<()> {
    // Another storage than the customer's gets nothing and confirms nothing.
    let http = &http
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| Error::Invalid)?;
    match upload {
        Upload::Single => {
            send(http, storage, "PUT", object, "", body).await?;
            Ok(())
        }
        Upload::Multipart { part_size } => {
            if part_size == 0 {
                return Err(Error::Invalid);
            }
            let created = send(http, storage, "POST", object, "uploads=", Vec::new()).await?;
            let upload_id = element(&created, "UploadId").ok_or(Error::Unresolved)?;
            let id = uri_encode(&upload_id, true);
            let mut parts = String::new();
            let chunks: Vec<&[u8]> = if body.is_empty() {
                vec![&[]]
            } else {
                body.chunks(part_size).collect()
            };
            for (i, chunk) in chunks.into_iter().enumerate() {
                let n = i + 1;
                let query = format!("partNumber={n}&uploadId={id}");
                let etag = send_part(http, storage, object, &query, chunk.to_vec()).await?;
                parts.push_str(&format!(
                    "<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag></Part>"
                ));
            }
            let complete = format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>");
            let done = send(
                http,
                storage,
                "POST",
                object,
                &format!("uploadId={id}"),
                complete.into_bytes(),
            )
            .await?;
            // CompleteMultipartUpload may answer 200 with an error document: only the complete
            // result document for this object confirms it.
            if completed(&done, &storage.bucket, object) {
                Ok(())
            } else {
                Err(Error::Unresolved)
            }
        }
    }
}

async fn send_part(
    http: &reqwest::Client,
    storage: &Storage,
    object: &str,
    query: &str,
    body: Vec<u8>,
) -> Result<String> {
    let response = request(http, storage, "PUT", object, query, body).await?;
    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(xml_escape)
        .ok_or(Error::Unresolved)?;
    response.bytes().await.map_err(|_| Error::Unresolved)?;
    Ok(etag)
}

async fn send(
    http: &reqwest::Client,
    storage: &Storage,
    method: &str,
    object: &str,
    query: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>> {
    let response = request(http, storage, method, object, query, body).await?;
    Ok(response
        .bytes()
        .await
        .map_err(|_| Error::Unresolved)?
        .to_vec())
}

/// One signed request; a non-200 answer is that status, a failed transfer is unresolved.
async fn request(
    http: &reqwest::Client,
    storage: &Storage,
    method: &str,
    object: &str,
    query: &str,
    body: Vec<u8>,
) -> Result<reqwest::Response> {
    // The URL drops these path segments after the signature: S3 would refuse the request.
    if object.split('/').any(|part| part == "." || part == "..") {
        return Err(Error::Invalid);
    }
    let endpoint = storage.endpoint.trim_end_matches('/');
    let url = reqwest::Url::parse(endpoint).map_err(|_| Error::Invalid)?;
    let host = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        _ => return Err(Error::Invalid),
    };
    let path = format!(
        "{}/{}/{}",
        url.path().trim_end_matches('/'),
        uri_encode(&storage.bucket, true),
        uri_encode(object, false)
    );
    let amz_date = amz_date(SystemTime::now());
    let payload_hash = hex::encode(Sha256::digest(&body));
    let mut headers = vec![
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if let Some(token) = &storage.session_token {
        headers.push(("x-amz-security-token".to_string(), token.to_string()));
    }
    let authorization = authorization(
        method,
        &path,
        query,
        &headers,
        &payload_hash,
        &amz_date,
        &storage.region,
        "s3",
        &storage.access_key_id,
        &storage.secret_access_key,
    );
    let target = if query.is_empty() {
        format!("{}://{}{path}", url.scheme(), headers[0].1)
    } else {
        format!("{}://{}{path}?{query}", url.scheme(), headers[0].1)
    };
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| Error::Invalid)?;
    let mut builder = http
        .request(method, target)
        .header("authorization", authorization)
        .body(body);
    for (name, value) in &headers[1..] {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let response = builder.send().await.map_err(|_| Error::Unresolved)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(Error::Status(response.status().as_u16()));
    }
    Ok(response)
}

/// AWS Signature Version 4 `Authorization` value. `headers` are lowercase names, all signed;
/// `query` is already in canonical form (sorted, encoded).
#[allow(clippy::too_many_arguments)]
fn authorization(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    access_key_id: &str,
    secret: &str,
) -> String {
    let mut sorted: Vec<&(String, String)> = headers.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = sorted
        .iter()
        .map(|(n, v)| format!("{n}:{}\n", v.trim()))
        .collect();
    let signed: Vec<&str> = sorted.iter().map(|(n, _)| n.as_str()).collect();
    let signed = signed.join(";");
    let canonical =
        format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload_hash}");
    let scope = format!("{}/{region}/{service}/aws4_request", &amz_date[..8]);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let k = hmac(
        format!("AWS4{secret}").as_bytes(),
        &amz_date.as_bytes()[..8],
    );
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    let signature = hex::encode(hmac(&k, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// SigV4 URI encoding: unreserved bytes kept, `/` kept unless `slash` is set.
fn uri_encode(s: &str, slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The text of the first `<name>` element of an XML answer.
fn element(xml: &[u8], name: &str) -> Option<String> {
    let xml = std::str::from_utf8(xml).ok()?;
    let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    Some(xml[start..end].to_string())
}

/// Whether the whole CompleteMultipartUpload answer is one `CompleteMultipartUploadResult`
/// document of the S3 API whose single `Bucket` and `Key` name this object and whose single
/// `ETag` is not empty. A truncated, error, ambiguous or otherwise unexpected answer is not a
/// confirmation.
fn completed(answer: &[u8], bucket: &str, key: &str) -> bool {
    const ROOT: &str = "CompleteMultipartUploadResult";
    let Ok(doc) = std::str::from_utf8(answer) else {
        return false;
    };
    let mut rest = doc.trim_start();
    if let Some(declared) = rest.strip_prefix("<?xml") {
        let Some(end) = declared.find("?>") else {
            return false;
        };
        rest = declared[end + 2..].trim_start();
    }
    let Some(open) = rest.strip_prefix('<').and_then(|r| r.strip_prefix(ROOT)) else {
        return false;
    };
    let Some(end) = open.find('>') else {
        return false;
    };
    let attributes = &open[..end];
    if !(attributes.is_empty() || attributes.starts_with(char::is_whitespace))
        || attributes.ends_with('/')
        || attributes.contains('<')
    {
        return false;
    }
    let mut rest = &open[end + 1..];
    let mut fields: Vec<(&str, String)> = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(tail) = rest.strip_prefix("</CompleteMultipartUploadResult>") {
            if !tail.trim().is_empty() {
                return false;
            }
            break;
        }
        let Some(element) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(end) = element.find('>') else {
            return false;
        };
        let name = &element[..end];
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        let element = &element[end + 1..];
        let close = format!("</{name}>");
        let Some(end) = element.find(&close) else {
            return false;
        };
        let Some(text) = xml_unescape(&element[..end]) else {
            return false;
        };
        fields.push((name, text));
        rest = &element[end + close.len()..];
    }
    let single = |name: &str| {
        let mut values = fields.iter().filter(|(n, _)| *n == name);
        match (values.next(), values.next()) {
            (Some((_, value)), None) => Some(value.as_str()),
            _ => None,
        }
    };
    single("Bucket") == Some(bucket)
        && single("Key") == Some(key)
        && single("ETag").is_some_and(|etag| !etag.is_empty())
}

/// The text of a simple XML element: the five predefined entities are decoded; markup or any
/// other reference makes the text invalid.
fn xml_unescape(text: &str) -> Option<String> {
    if text.contains('<') {
        return None;
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let reference = &rest[at..];
        let (entity, ch) = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .into_iter()
        .find(|(entity, _)| reference.starts_with(entity))?;
        out.push(ch);
        rest = &reference[entity.len()..];
    }
    out.push_str(rest);
    Some(out)
}

/// `YYYYMMDDTHHMMSSZ` in UTC.
fn amz_date(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn signature_matches_the_aws_sigv4_get_vanilla_vector() {
        let headers = vec![
            ("host".to_string(), "example.amazonaws.com".to_string()),
            ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        ];
        let empty = hex::encode(Sha256::digest(b""));
        let auth = authorization(
            "GET",
            "/",
            "",
            &headers,
            &empty,
            "20150830T123600Z",
            "us-east-1",
            "service",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn amz_date_is_utc() {
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_440_938_160);
        assert_eq!(amz_date(t), "20150830T123600Z");
        assert_eq!(
            amz_date(UNIX_EPOCH + std::time::Duration::from_secs(951_782_400)),
            "20000229T000000Z"
        );
    }

    #[test]
    fn client_side_encryption_round_trips() {
        let key = [7u8; 32];
        let sealed = encrypt(&key, b"workspace output");
        assert_ne!(&sealed[12..], b"workspace output");
        assert_eq!(decrypt(&key, &sealed).unwrap(), b"workspace output");
        assert!(decrypt(&[8u8; 32], &sealed).is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt(&key, &tampered).is_err());
    }

    #[test]
    fn completion_is_the_whole_result_document_for_this_object() {
        assert!(completed(RESULT.as_bytes(), "b", "o"));
        assert!(completed(
            b"<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>a &amp; b&apos;</Key>\
              <ETag>e</ETag><ChecksumCRC32>AAAAAA==</ChecksumCRC32></CompleteMultipartUploadResult>\n",
            "b",
            "a & b'"
        ));
        assert!(!completed(RESULT.as_bytes(), "b", "other"));
        assert!(!completed(RESULT.as_bytes(), "c", "o"));
        for answer in [
            "",
            "<Error><Code>InternalError</Code></Error>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>o</Key><ETag></ETag>\
             </CompleteMultipartUploadResult>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>o&#38;</Key><ETag>e</ETag>\
             </CompleteMultipartUploadResult>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key><![CDATA[o]]></Key>\
             <ETag>e</ETag></CompleteMultipartUploadResult>",
            "<CompleteMultipartUploadResultX><Bucket>b</Bucket><Key>o</Key><ETag>e</ETag>\
             </CompleteMultipartUploadResultX>",
        ] {
            assert!(!completed(answer.as_bytes(), "b", "o"), "{answer}");
        }
    }

    /// How the in-process S3 double misbehaves.
    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Honest,
        PutFails,
        CompleteAnswersError,
        /// CompleteMultipartUpload answers HTTP 200 with this body.
        CompleteAnswers(&'static str),
        DropComplete,
        /// Every answer is a 307 to the same object of this storage.
        Redirects(&'static str),
        /// The answer to PutObject is dropped after its body was read.
        DropPut,
        /// Part 2 of a multipart upload answers 500, answers without an ETag, or is dropped.
        PartFails,
        PartWithoutEtag,
        DropPart,
    }

    /// A complete CompleteMultipartUploadResult of the S3 API for bucket `b`, key `o`.
    const RESULT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <Location>http://127.0.0.1/b/o</Location><Bucket>b</Bucket><Key>o</Key>\
        <ETag>&quot;3858f62230ac3c915f300c664312c11f-2&quot;</ETag>\
        </CompleteMultipartUploadResult>";

    #[derive(Default)]
    struct Store {
        objects: BTreeMap<String, Vec<u8>>,
        parts: BTreeMap<u32, Vec<u8>>,
        unsigned: usize,
        /// The CompleteMultipartUpload requests.
        completes: usize,
    }

    async fn double(mode: Mode) -> (String, Arc<Mutex<Store>>) {
        let store = Arc::new(Mutex::new(Store::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let shared = store.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let store = shared.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let store = store.clone();
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_string();
                            let query = req.uri().query().unwrap_or("").to_string();
                            let signed = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential=AK/"));
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let mut s = store.lock().unwrap();
                            if !signed {
                                s.unsigned += 1;
                            }
                            let reply = |status: u16, body: String| {
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(status)
                                        .header("etag", "\"e\"")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                )
                            };
                            if let Mode::Redirects(other) = mode {
                                let mut answer = reply(307, String::new())?;
                                let to = format!("{other}{path}?{query}").parse().unwrap();
                                answer.headers_mut().insert("location", to);
                                return Ok(answer);
                            }
                            if method == hyper::Method::PUT && query.is_empty() {
                                if mode == Mode::DropPut {
                                    drop(s);
                                    panic!("connection dropped")
                                }
                                if mode == Mode::PutFails {
                                    return reply(500, "<Error/>".into());
                                }
                                s.objects.insert(path, body.to_vec());
                                return reply(200, String::new());
                            }
                            if method == hyper::Method::POST && query == "uploads=" {
                                return reply(200, "<InitiateMultipartUploadResult><UploadId>u 1</UploadId></InitiateMultipartUploadResult>".into());
                            }
                            if method == hyper::Method::PUT && query.starts_with("partNumber=") {
                                let n: u32 = query[11..query.find('&').unwrap()].parse().unwrap();
                                assert!(query.ends_with("uploadId=u%201"));
                                match mode {
                                    Mode::PartFails if n == 2 => {
                                        return reply(500, "<Error/>".into())
                                    }
                                    Mode::PartWithoutEtag if n == 2 => {
                                        return Ok(hyper::Response::new(Full::default()))
                                    }
                                    Mode::DropPart if n == 2 => {
                                        drop(s);
                                        panic!("connection dropped")
                                    }
                                    _ => {}
                                }
                                s.parts.insert(n, body.to_vec());
                                return reply(200, String::new());
                            }
                            if method == hyper::Method::POST && query == "uploadId=u%201" {
                                s.completes += 1;
                                match mode {
                                    Mode::CompleteAnswersError => {
                                        return reply(
                                            200,
                                            "<Error><Code>InternalError</Code></Error>".into(),
                                        )
                                    }
                                    Mode::CompleteAnswers(body) => return reply(200, body.into()),
                                    Mode::DropComplete => {
                                        drop(s);
                                        panic!("connection dropped")
                                    }
                                    _ => {}
                                }
                                let object: Vec<u8> = s.parts.values().flatten().copied().collect();
                                s.objects.insert(path, object);
                                return reply(200, RESULT.into());
                            }
                            reply(400, String::new())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (endpoint, store)
    }

    fn http() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
    }

    fn storage(endpoint: String) -> Storage {
        Storage {
            endpoint,
            region: "us-east-1".into(),
            bucket: "b".into(),
            access_key_id: "AK".into(),
            secret_access_key: Zeroizing::new("secret".into()),
            session_token: None,
        }
    }

    #[tokio::test]
    async fn put_object_is_confirmed() {
        let (endpoint, store) = double(Mode::Honest).await;
        put(
            http(),
            &storage(endpoint),
            "out/a b.txt",
            b"hello".to_vec(),
            Upload::Single,
        )
        .await
        .unwrap();
        let s = store.lock().unwrap();
        assert_eq!(s.objects["/b/out/a%20b.txt"], b"hello");
        assert_eq!(s.unsigned, 0);
    }

    /// X8: a URL drops the `.` and `..` segments of its path, so an object of such a name would
    /// go to another path than the signed one.
    #[tokio::test]
    async fn an_object_name_with_a_dot_segment_is_refused_before_the_request() {
        let (endpoint, store) = double(Mode::Honest).await;
        let storage = storage(endpoint);
        for object in ["a/../b", "a/./b", "../other/b", "..", "a/."] {
            for upload in [Upload::Single, Upload::Multipart { part_size: 1 }] {
                let r = put(http(), &storage, object, b"x".to_vec(), upload).await;
                assert_eq!(r, Err(Error::Invalid), "{object}");
            }
        }
        assert!(store.lock().unwrap().objects.is_empty());
        for object in ["a//b", ".a/b..", "..."] {
            put(http(), &storage, object, b"x".to_vec(), Upload::Single)
                .await
                .unwrap();
            let path = format!("/b/{object}");
            assert!(store.lock().unwrap().objects.contains_key(&path), "{path}");
        }
    }

    /// X8, SEC-20 "alternate unauthorized storage": the storage that a redirect names gets none of
    /// the content, and its answer confirms nothing.
    #[tokio::test]
    async fn a_redirect_to_another_storage_is_not_followed() {
        for upload in [Upload::Single, Upload::Multipart { part_size: 1 }] {
            let (other, store) = double(Mode::Honest).await;
            let (endpoint, _) = double(Mode::Redirects(other.leak())).await;
            let r = put(http(), &storage(endpoint), "o", b"x".to_vec(), upload).await;
            assert_eq!(r, Err(Error::Status(307)));
            let s = store.lock().unwrap();
            assert!(s.objects.is_empty() && s.parts.is_empty());
        }
    }

    #[tokio::test]
    async fn multipart_counts_only_after_complete() {
        let (endpoint, store) = double(Mode::Honest).await;
        let key = [3u8; 32];
        let body = encrypt(&key, &[9u8; 25]);
        put(
            http(),
            &storage(endpoint),
            "o",
            body,
            Upload::Multipart { part_size: 10 },
        )
        .await
        .unwrap();
        let s = store.lock().unwrap();
        assert_eq!(s.parts.len(), 6); // 12 + 25 + 16 bytes in parts of 10
        assert_eq!(decrypt(&key, &s.objects["/b/o"]).unwrap(), vec![9u8; 25]);
    }

    #[tokio::test]
    async fn failed_or_unconfirmed_upload_is_not_success() {
        let (endpoint, store) = double(Mode::PutFails).await;
        let r = put(
            http(),
            &storage(endpoint),
            "o",
            b"x".to_vec(),
            Upload::Single,
        )
        .await;
        assert_eq!(r, Err(Error::Status(500)));
        assert!(store.lock().unwrap().objects.is_empty());

        let (endpoint, store) = double(Mode::CompleteAnswersError).await;
        let r = put(
            http(),
            &storage(endpoint),
            "o",
            b"xyz".to_vec(),
            Upload::Multipart { part_size: 2 },
        )
        .await;
        assert_eq!(r, Err(Error::Unresolved));
        assert!(store.lock().unwrap().objects.is_empty());

        for answer in [
            // Truncated before the end of the document.
            &RESULT[..RESULT.len() - 20],
            // Only the element name.
            "<CompleteMultipartUploadResult",
            // The root element without the object's fields.
            "<CompleteMultipartUploadResult/>",
            // A complete result followed by an error document.
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>o</Key><ETag>e</ETag>\
             </CompleteMultipartUploadResult><Error><Code>InternalError</Code></Error>",
            // An error document that merely quotes the element name.
            "<Error><Code>InternalError</Code><Resource><CompleteMultipartUploadResult>\
             </CompleteMultipartUploadResult></Resource></Error>",
            // A result for another object.
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>other</Key><ETag>e</ETag>\
             </CompleteMultipartUploadResult>",
            // An ambiguous result with two keys.
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>o</Key><Key>p</Key>\
             <ETag>e</ETag></CompleteMultipartUploadResult>",
            // No ETag.
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>o</Key>\
             </CompleteMultipartUploadResult>",
        ] {
            let (endpoint, _) = double(Mode::CompleteAnswers(answer)).await;
            let r = put(
                http(),
                &storage(endpoint),
                "o",
                b"xyz".to_vec(),
                Upload::Multipart { part_size: 2 },
            )
            .await;
            assert_eq!(r, Err(Error::Unresolved), "{answer}");
        }

        let (endpoint, store) = double(Mode::DropComplete).await;
        let r = put(
            http(),
            &storage(endpoint),
            "o",
            b"xyz".to_vec(),
            Upload::Multipart { part_size: 2 },
        )
        .await;
        assert_eq!(r, Err(Error::Unresolved));
        assert!(store.lock().unwrap().objects.is_empty());
    }

    /// Test canon SEC-20, LP-05 "partial/unknown upload": a part that fails, is not confirmed by
    /// its ETag or is lost ends the upload without a completion and without an object; a lost
    /// answer to PutObject is no success either.
    #[tokio::test]
    async fn a_partial_or_unanswered_upload_is_never_completed() {
        for (mode, parts, expected) in [
            (Mode::PartFails, 1, Err(Error::Status(500))),
            (Mode::PartWithoutEtag, 1, Err(Error::Unresolved)),
            (Mode::DropPart, 1, Err(Error::Unresolved)),
            (Mode::Honest, 3, Ok(())),
        ] {
            let (endpoint, store) = double(mode).await;
            let storage = storage(endpoint);
            let three = Upload::Multipart { part_size: 2 };
            let sent = put(http(), &storage, "o", b"vwxyz".to_vec(), three).await;
            assert_eq!(sent, expected);
            let s = store.lock().unwrap();
            assert_eq!(s.parts.len(), parts);
            assert_eq!(s.completes, usize::from(expected.is_ok()));
            assert_eq!(s.objects.len(), usize::from(expected.is_ok()));
        }
        let (endpoint, _) = double(Mode::DropPut).await;
        let storage = storage(endpoint);
        let sent = put(http(), &storage, "o", b"x".to_vec(), Upload::Single).await;
        assert_eq!(sent, Err(Error::Unresolved));
    }
}
