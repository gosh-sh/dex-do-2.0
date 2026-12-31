//! Replay each acceptance transition through the pinned SDK execution path.
use avm_contract_sdk::{decode_message_input, encode_message_output, Contract, MessageOutput};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tee_verifier_contract::TeeVerifier;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) wasm: PathBuf,
    pub(crate) output: PathBuf,
    /// The release module of the same contract, when `wasm` is a testing build: its own-code
    /// initialization is recorded too, so the measured arena covers the module that is deployed.
    #[serde(default)]
    pub(crate) release_wasm: Option<PathBuf>,
}

fn config_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/runtime/config.json")
}

pub fn enabled() -> bool {
    config_path().is_file()
}

pub fn invoke(frame: &[u8], init: bool) -> (MessageOutput, usize) {
    invoke_as(frame, init, "acceptance")
}

/// `invoke` under the case name by which `tests/runtime/run.py` finds the call.
pub fn invoke_as(frame: &[u8], init: bool, name: &str) -> (MessageOutput, usize) {
    let config: Config = serde_json::from_slice(&fs::read(config_path()).unwrap()).unwrap();
    let input = decode_message_input(frame).expect("SDK acceptance input");
    let output = if init {
        TeeVerifier::init(input)
    } else {
        TeeVerifier::process_message(input)
    };
    let output_len = record(&config, frame, init, &output, name);
    // The runner's success requires replay of every recorded byte pair. It
    // reports no runtime acceptance before all batched comparisons complete.
    static OWN_CODE: AtomicBool = AtomicBool::new(false);
    if init && !OWN_CODE.swap(true, Ordering::SeqCst) {
        for wasm in std::iter::once(&config.wasm).chain(&config.release_wasm) {
            let own_code = own_code_init(wasm);
            let own_output = TeeVerifier::init(decode_message_input(&own_code).unwrap());
            record(&config, &own_code, true, &own_output, "own-code-init");
            assert_eq!(
                own_output.status_code, 0,
                "canonical own-code initialization"
            );
        }
    }
    (output, output_len)
}

pub(crate) fn record(
    config: &Config,
    frame: &[u8],
    init: bool,
    output: &MessageOutput,
    name: &str,
) -> usize {
    // Separate files per process and one mutex per binary prevent interleaved
    // writes. Bounded chunks keep checker input and host memory manageable.
    static WRITER: Mutex<(u64, u64, u64)> = Mutex::new((0, 0, 0));
    let mut position = WRITER.lock().unwrap();
    let expected = encode_message_output(output).expect("SDK acceptance output");
    let output_len = expected.len();
    let mut row = json!({"case": name, "entrypoint": if init { "init" } else { "process_message" },
        "input": hex::encode(frame), "output": hex::encode(expected), "vm_status": 0,
        "fuel_budget": 1_031_871_955_u64, "output_cap": 1_048_576});
    // The pinned SDK's runtime refuses oversized frames before guest work.
    // Init uses the distinct code-deploy cap, including the own-code case. The
    // account data of a ProcessMessage frame does not count against its
    // 1,048,576-byte input cap, so the frame may add the 4,194,304-byte account
    // data cap.
    let input_cap = if init {
        3_276_800
    } else {
        1_048_576 + 4_194_304
    };
    if frame.len() > input_cap {
        row["native_output"] = row["output"].take();
        row["output"] = json!("");
        row["vm_status"] = json!(42);
    }
    let encoded = serde_json::to_vec(&row).unwrap();
    if position.1 > 0 && position.1 + encoded.len() as u64 > 67_108_864 {
        position.0 += 1;
        position.1 = 0;
    }
    fs::create_dir_all(&config.output).unwrap();
    let name = format!("vectors-{}-{:06}.jsonl", std::process::id(), position.0);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(config.output.join(name))
        .unwrap();
    file.write_all(&encoded).unwrap();
    file.write_all(b"\n").unwrap();
    position.1 += encoded.len() as u64 + 1;
    position.2 += 1;
    let count = config
        .output
        .join(format!("count-{}.json", std::process::id()));
    let temporary = count.with_extension("pending");
    fs::write(&temporary, format!("{}\n", position.2)).unwrap();
    fs::rename(temporary, count).unwrap();
    output_len
}

fn hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut data = domain.to_vec();
    data.extend_from_slice(bytes);
    *blake3::hash(&data).as_bytes()
}

fn own_code_init(path: &Path) -> Vec<u8> {
    let wasm = fs::read(path).unwrap();
    let descriptor = fs::read(path.with_file_name("contract.descriptor")).unwrap();
    let acab = fs::read(path.with_file_name("contract.acab")).unwrap();
    let code_hash = *blake3::hash(&wasm).as_bytes();
    let package = hash(b"AVM_CODE_PACKAGE", &code_hash);
    let descriptor_hash = *blake3::hash(&descriptor).as_bytes();
    let selection = hash(
        b"AVM_CODE_SELECTION",
        &[package.as_slice(), &code_hash, &descriptor_hash].concat(),
    );
    let mut initial = super::package_ids();
    let own = format!("tee_verifier_{}", super::platform());
    let i = super::PACKAGES
        .iter()
        .position(|name| *name == own)
        .unwrap();
    initial[32 * i..32 * (i + 1)].copy_from_slice(&package);
    let salt = format!("tee.verifier.{}", super::platform()).into_bytes();
    let account = account_id(&package, &super::OWNER.account_id, &salt, &initial);
    let mut body = vec![0; 288];
    body[..4].copy_from_slice(b"ACDP");
    body[4..6].copy_from_slice(&0x17u16.to_le_bytes());
    body[8..40].copy_from_slice(&selection);
    body[40..72].copy_from_slice(&package);
    body[72..104].copy_from_slice(&code_hash);
    body[104..136].copy_from_slice(&descriptor_hash);
    body[136..168].copy_from_slice(&super::OWNER.account_id);
    body[168..200].copy_from_slice(blake3::hash(&initial).as_bytes());
    body[200..232].fill(0xa1);
    body[232..264].copy_from_slice(&hash(b"AVM_ABI", &acab));
    body[266..268].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    for (offset, length) in [
        (268, initial.len()),
        (272, wasm.len()),
        (276, descriptor.len()),
        (280, acab.len()),
    ] {
        body[offset..offset + 4].copy_from_slice(&(length as u32).to_le_bytes());
    }
    body[286..288].copy_from_slice(&function_count(&wasm).to_le_bytes());
    for part in [salt.as_slice(), &initial, &wasm, &descriptor, &acab] {
        body.extend_from_slice(part);
    }
    let mut frame = super::frame(&[], super::WALLET, "", &body, super::NOW, true);
    frame[188..220].copy_from_slice(&account);
    frame[220..252].copy_from_slice(&code_hash);
    // Empty account data: the wire message starts after its two ABI lengths.
    frame[298..306].fill(0);
    frame[434..466].copy_from_slice(&account);
    decode_message_input(&frame)
        .unwrap()
        .deploy()
        .expect("canonical own-code deployment envelope");
    frame
}

fn account_id(package: &[u8], owner: &[u8; 32], salt: &[u8], initial: &[u8]) -> [u8; 32] {
    let mut preimage = b"AVM_ACCOUNT_ID".to_vec();
    preimage.extend_from_slice(&0u16.to_le_bytes());
    preimage.extend_from_slice(package);
    preimage.extend_from_slice(owner);
    preimage.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    preimage.extend_from_slice(salt);
    preimage.extend_from_slice(blake3::hash(initial).as_bytes());
    *blake3::hash(&preimage).as_bytes()
}

fn function_count(wasm: &[u8]) -> u16 {
    fn integer(wasm: &[u8], cursor: &mut usize) -> usize {
        let (mut value, mut shift) = (0, 0);
        loop {
            let byte = wasm[*cursor];
            *cursor += 1;
            value |= usize::from(byte & 127) << shift;
            if byte < 128 {
                return value;
            }
            shift += 7;
            assert!(shift <= 28, "WASM u32 section length");
        }
    }
    assert_eq!(&wasm[..8], b"\0asm\x01\0\0\0");
    let mut cursor = 8;
    while cursor < wasm.len() {
        let section = wasm[cursor];
        cursor += 1;
        let size = integer(wasm, &mut cursor);
        if section == 3 {
            return integer(wasm, &mut cursor).try_into().unwrap();
        }
        cursor += size;
    }
    panic!("contract has no function section")
}
