//! A scripted network node and the client whose sends go to it. The tests of the buyer client use
//! it too; it uses nothing of one operating system.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    thread::JoinHandle,
};
use tee_seller::{
    k1,
    network::{BookArtifacts, NetworkChain, Settings},
};

pub const GOSH: [u8; 32] = [0x77; 32];
pub const PACKAGES: k1::PackageIds = k1::PackageIds::fresh([0x88; 352]);

/// What the node does with one request.
#[derive(Clone)]
pub enum Answer {
    /// This HTTP status and body.
    Json(u16, Value),
    /// The body that this gives for the request's body.
    Of(fn(&str) -> Value),
    /// It takes the request and closes the connection without an answer.
    Lost,
}

/// The node's own refusal of a message.
pub fn refused(code: &str) -> Answer {
    let error = json!({"code":code,"message":"the node's text"});
    Answer::Json(200, json!({"result":null,"error":error}))
}

/// A node that takes one request for each of `answers` and returns the requests: the method and
/// path of each, and its body.
pub fn node(answers: Vec<Answer>) -> (String, JoinHandle<Vec<(String, String)>>) {
    recording_node(answers, None)
}

/// A node that also reports consumed messages on status reads between sends.
pub fn recording_node(
    answers: Vec<Answer>,
    record: Option<std::sync::mpsc::Sender<String>>,
) -> (String, JoinHandle<Vec<(String, String)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let take = move |answer: Answer| loop {
        let mut stream = BufReader::new(listener.accept().unwrap().0);
        let (mut head, mut length) = (String::new(), 0);
        stream.read_line(&mut head).unwrap();
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            let line = line.trim().to_ascii_lowercase();
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            if line.is_empty() {
                break;
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).unwrap();
        let body = String::from_utf8(body).unwrap();
        let status_query = record.is_some() && head.starts_with("GET ");
        let answer = if status_query {
            let hash = head
                .split_whitespace()
                .nth(1)
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap();
            Some((
                200,
                json!({"result":{"message_hash":hash,"status":"consumed"},"error":null}),
            ))
        } else {
            if let Some(sent) = &record {
                sent.send(body.clone()).unwrap();
            }
            match &answer {
                Answer::Json(status, answer) => Some((*status, answer.clone())),
                Answer::Of(answer) => Some((200, answer(&body))),
                Answer::Lost => None,
            }
        };
        if let Some((status, answer)) = answer {
            let answer = answer.to_string();
            let length = answer.len();
            let reply = format!("HTTP/1.1 {status} Any\r\ncontent-length: {length}\r\n\r\n");
            let stream = stream.get_mut();
            stream.write_all((reply + &answer).as_bytes()).unwrap();
        }
        let head = head.trim().trim_end_matches(" HTTP/1.1").to_owned();
        if !status_query {
            return (head, body);
        }
    };
    let served = std::thread::spawn(move || answers.into_iter().map(take).collect());
    (url, served)
}

/// The client of the network whose node is `node`; its SDK command and its other files do not
/// exist.
pub fn client(node: String) -> NetworkChain {
    client_of(vec![node])
}

/// `client` of a network with these nodes.
pub fn client_of(nodes: Vec<String>) -> NetworkChain {
    NetworkChain::client(settings(nodes), &[], &[]).unwrap()
}

pub fn settings(nodes: Vec<String>) -> Settings {
    let missing = PathBuf::from("missing");
    Settings {
        block_managers: vec!["https://block-manager.invalid".into()],
        roots: Vec::new(),
        block_production_ms: 1,
        nodes,
        sdk: missing.clone(),
        wasmtime_profile: missing.clone(),
        network_id: Some([0x22; 32]),
        wallet_acab: missing.clone(),
        key_dir: missing.clone(),
        gosh: GOSH,
        packages: PACKAGES,
        book: BookArtifacts {
            wasm: missing.clone(),
            acab: missing.clone(),
            descriptor: missing,
        },
        verifiers: Vec::new(),
    }
}
