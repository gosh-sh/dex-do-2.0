//! P2, V10: the collateral of a report from its chip vendor, AMD KDS for SNP and Intel PCS for TDX,
//! in the core's forms (`tee_miner_verifier::Collateral`). The report's fields only select what to
//! fetch; the verifier contract authenticates the collateral (V4).

use crate::{Failure, Vendor};
use async_trait::async_trait;
use dcap_qvl::{intel, quote::Quote, QuoteCollateralV3};
use http::HeaderMap;
use serde::Deserialize;
use serde_json::value::RawValue;
use sev::{firmware::guest::AttestationReport, parser::ByteParser};
use std::{collections::HashMap, sync::Mutex};
use tee_miner_verifier::{
    snp_report_product, Collateral, EvidenceEnvelope, SnpCollateral, SnpProduct,
};

const KDS: &str = "https://kdsintf.amd.com";
const PCS: &str = "https://api.trustedservices.intel.com";
/// The CRL distribution point of the Intel SGX root CA, whose CRL Intel PCS does not serve.
const ROOT_CRL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
/// The certification data type of a quote that carries its PCK certificate chain.
const PCK_CERT_CHAIN: u16 = 5;

/// AMD KDS and Intel PCS at their fixed origins.
pub struct ChipVendor {
    client: reqwest::Client,
    kds: String,
    pcs: String,
    root_crl: String,
    /// The VCEK of each KDS request, which names the chip and its TCB, so it never changes. KDS
    /// answers 429 to a request repeated within seconds.
    state: Option<std::path::PathBuf>,
    vceks: Mutex<HashMap<String, Vec<u8>>>,
}

impl ChipVendor {
    pub fn new() -> Result<Self, String> {
        let client = crate::https_client().build();
        let client = client.map_err(|_| "cannot build the HTTPS client")?;
        Ok(Self::at(client, KDS, PCS, ROOT_CRL))
    }

    /// Share only the immutable VCEKs across starts. The verifier still checks every certificate.
    pub fn with_state(mut self, state: &std::path::Path) -> Self {
        self.state = Some(state.to_owned());
        self
    }

    fn at(client: reqwest::Client, kds: &str, pcs: &str, root_crl: &str) -> Self {
        Self {
            client,
            kds: kds.into(),
            pcs: pcs.into(),
            root_crl: root_crl.into(),
            state: None,
            vceks: Mutex::default(),
        }
    }

    /// The headers and the body of a GET that the vendor answers with 200.
    async fn get(&self, url: &str) -> Result<(HeaderMap, Vec<u8>), Failure> {
        let response = self.client.get(url).send().await;
        let response = response.map_err(|_| Failure::Transient(format!("{url} is unavailable")))?;
        let (status, headers) = (response.status(), response.headers().clone());
        // An error status decides without its body.
        if status != reqwest::StatusCode::OK {
            let text = format!("{url} answered {status}");
            return Err(Failure::of(status, text));
        }
        let body = response.bytes().await;
        let body = body.map_err(|_| Failure::Transient(format!("{url} broke off")))?;
        Ok((headers, body.to_vec()))
    }

    /// The headers of a GET and the CRL that it gives.
    async fn crl(&self, url: &str) -> Result<(HeaderMap, Vec<u8>), Failure> {
        let answer = self.get(url).await?;
        match x509_parser::parse_x509_crl(&answer.1) {
            Ok(([], _)) => Ok(answer),
            _ => Err(unreadable(url)),
        }
    }

    /// The VCEK at the KDS `path`, asked for once.
    async fn vcek(&self, path: String) -> Result<Vec<u8>, Failure> {
        let held = || self.vceks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(vcek) = held().get(&path).cloned() {
            return Ok(vcek);
        }
        use sha2::{Digest, Sha256};
        let file = self.state.as_ref().map(|state| {
            let id = hex::encode(Sha256::digest(path.as_bytes()));
            state.join(format!("vcek-{id}.der"))
        });
        let kept = file.as_ref().and_then(|name| std::fs::read(name).ok());
        if let Some(bytes) = kept.filter(|bytes| certificate(bytes)) {
            held().insert(path, bytes.clone());
            return Ok(bytes);
        }
        let url = format!("{}{path}", self.kds);
        let (_, vcek) = self.get(&url).await?;
        if !certificate(&vcek) {
            return Err(unreadable(&url));
        }
        if let Some(name) = file {
            // Publish complete files only. A cache write failure cannot prevent verification.
            let tmp = name.with_extension(format!("{}.tmp", std::process::id()));
            if std::fs::write(&tmp, &vcek)
                .and_then(|()| std::fs::rename(&tmp, name))
                .is_err()
            {
                let _ = std::fs::remove_file(tmp);
            }
        }
        held().insert(path, vcek.clone());
        Ok(vcek)
    }

    /// AMD KDS (P2): of a report signed with a VCEK, the VCEK of its chip and TCB with the request of
    /// T §22.4, and of one signed with a VLEK, the host's VLEK, the one entry of `cert_chain` in the
    /// evidence (T §7.1); then the ASK or the ASVK, the ARK and the CRL of its product under
    /// `/vcek/v1/` or `/vlek/v1/`.
    async fn snp(&self, report: &[u8], cert_chain: &[Vec<u8>]) -> Result<Collateral, Failure> {
        let report = AttestationReport::from_bytes(report).map_err(|_| "a malformed SNP report")?;
        let (key, product, vek_der) = match report.key_info.signing_key() {
            0 => {
                let (product, vcek) = vcek_path(&report)?;
                ("vcek", product, self.vcek(vcek).await?)
            }
            1 => match cert_chain {
                [vlek] => ("vlek", product(&report)?.0, vlek.clone()),
                _ => return Err("the evidence has no VLEK certificate of its host".into()),
            },
            key => {
                return Err(Failure::Final(format!(
                    "the SNP report is signed with key {key}, neither a VCEK nor a VLEK"
                )))
            }
        };
        let base = format!("{}/{key}/v1/{product}", self.kds);
        let (_, chain) = self.get(&format!("{base}/cert_chain")).await?;
        let crl = self.crl(&format!("{base}/crl")).await?.1;
        // KDS gives the ASK or the ASVK, then the ARK.
        let chain = pem::parse_many(&chain).ok();
        let chain = chain.and_then(|chain| <[pem::Pem; 2]>::try_from(chain).ok());
        let [intermediate, ark] = chain.ok_or_else(|| unreadable(&format!("{base}/cert_chain")))?;
        Ok(Collateral::Snp(SnpCollateral {
            ark_der: ark.into_contents(),
            intermediate_der: intermediate.into_contents(),
            vek_der,
            crls_der: vec![crl],
        }))
    }

    /// Intel PCS: the CRL of the quote's PCK CA, the TCB info of its FMSPC, the QE identity and the
    /// root CA's CRL, with the quote's own PCK chain, which V4 requires.
    async fn tdx(&self, raw: &[u8]) -> Result<Collateral, Failure> {
        let quote = Quote::parse(raw).map_err(|_| "a malformed TDX quote")?;
        if quote.inner_cert_type() != PCK_CERT_CHAIN {
            return Err("the TDX quote carries no PCK certificate chain".into());
        }
        let pck_chain = String::from_utf8(quote.inner_cert_data().to_vec())
            .map_err(|_| "a malformed PCK certificate chain")?;
        let fmspc = intel::quote_fmspc(&quote).map_err(|_| "the PCK certificate has no FMSPC")?;
        let ca = intel::quote_ca(&quote).map_err(|_| "a malformed PCK certificate")?;
        let pcs = &self.pcs;
        let crl = format!(
            "{pcs}/sgx/certification/v4/pckcrl?ca={}&encoding=der",
            ca.as_id_str()
        );
        let (headers, pck_crl) = self.crl(&crl).await?;
        let pck_crl_issuer_chain = issuer_chain(&headers, "SGX-PCK-CRL-Issuer-Chain")?;
        let tcb = format!(
            "{pcs}/tdx/certification/v4/tcb?fmspc={}",
            hex::encode_upper(fmspc)
        );
        let (headers, tcb_body) = self.get(&tcb).await?;
        let tcb_info_issuer_chain = issuer_chain(&headers, "TCB-Info-Issuer-Chain")?;
        let tcb: TcbInfo = serde_json::from_slice(&tcb_body).map_err(|_| unreadable(&tcb))?;
        let qe = format!("{pcs}/tdx/certification/v4/qe/identity");
        let (headers, qe_body) = self.get(&qe).await?;
        let qe_identity_issuer_chain = issuer_chain(&headers, "SGX-Enclave-Identity-Issuer-Chain")?;
        let qe: QeIdentity = serde_json::from_slice(&qe_body).map_err(|_| unreadable(&qe))?;
        let (_, root_ca_crl) = self.crl(&self.root_crl).await?;
        Ok(Collateral::Tdx(QuoteCollateralV3 {
            pck_crl_issuer_chain,
            root_ca_crl,
            pck_crl,
            tcb_info_issuer_chain,
            tcb_info: tcb.body.get().into(),
            tcb_info_signature: signature(&tcb.signature)?,
            qe_identity_issuer_chain,
            qe_identity: qe.body.get().into(),
            qe_identity_signature: signature(&qe.signature)?,
            pck_certificate_chain: Some(pck_chain),
        }))
    }
}

#[async_trait]
impl Vendor for ChipVendor {
    async fn collateral(&self, evidence: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        let attestation: Attestation = rmp_serde::from_slice(&evidence.attestation)
            .map_err(|_| "the evidence has no SNP report or TDX quote")?;
        match attestation.platform {
            Platform::Snp { report, cert_chain } => self.snp(&report, &cert_chain).await,
            Platform::Tdx { quote } => self.tdx(&quote).await,
        }
    }
}

/// The time, in seconds, from which a revocation list of the SNP `collateral` no longer counts: the
/// earliest `nextUpdate`, which V4 takes as exclusive.
pub fn lists_end(collateral: &Collateral) -> Option<u64> {
    let Collateral::Snp(collateral) = collateral else {
        return None;
    };
    let end = |list: &Vec<u8>| {
        let (_, list) = x509_parser::parse_x509_crl(list).ok()?;
        u64::try_from(list.next_update()?.timestamp()).ok()
    };
    let ends: Option<Vec<_>> = collateral.crls_der.iter().map(end).collect();
    ends?.into_iter().min()
}

/// T §7.2: the platform of the `VersionedAttestation`.
#[derive(Deserialize)]
struct Attestation {
    platform: Platform,
}

#[derive(Deserialize)]
#[serde(tag = "kind", content = "data")]
enum Platform {
    #[serde(rename = "sev-snp")]
    Snp {
        report: Vec<u8>,
        cert_chain: Vec<Vec<u8>>,
    },
    #[serde(rename = "tdx")]
    Tdx { quote: Vec<u8> },
}

/// T §22.4: the KDS name of the report's product and the length of its hardware id.
fn product(report: &AttestationReport) -> Result<(&'static str, usize), String> {
    let product = snp_report_product(report).ok_or("the SNP report names no product")?;
    Ok(match product {
        SnpProduct::Milan => ("Milan", 64),
        SnpProduct::Genoa => ("Genoa", 64),
        SnpProduct::Turin => ("Turin", 8),
    })
}

/// T §22.4: the product and the KDS path of the VCEK of the report's chip and TCB, refused, before
/// any fetch, for a report of a version above 5 or without a concrete chip identity: a masked chip
/// key, a zero chip id or, of a Turin chip, any nonzero byte after the first eight.
pub(crate) fn vcek_path(report: &AttestationReport) -> Result<(&'static str, String), String> {
    let (product, hwid) = product(report)?;
    if report.version > 5 {
        return Err(format!(
            "the SNP report version {} is not supported",
            report.version
        ));
    }
    let (chip, rest) = report.chip_id.split_at(hwid);
    if report.key_info.mask_chip_key()
        || chip.iter().all(|&byte| byte == 0)
        || rest.iter().any(|&byte| byte != 0)
    {
        return Err("the SNP report has no concrete chip identity".into());
    }
    let tcb = report.reported_tcb;
    let mut path = format!(
        "/vcek/v1/{product}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        hex::encode(chip),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode,
    );
    if product == "Turin" {
        let fmc = tcb.fmc.ok_or("the Turin report has no FMC")?;
        path.push_str(&format!("&fmcSPL={fmc}"));
    }
    Ok((product, path))
}

/// Intel PCS signs the exact bytes of the object.
#[derive(Deserialize)]
struct TcbInfo<'a> {
    #[serde(rename = "tcbInfo", borrow)]
    body: &'a RawValue,
    signature: String,
}

#[derive(Deserialize)]
struct QeIdentity<'a> {
    #[serde(rename = "enclaveIdentity", borrow)]
    body: &'a RawValue,
    signature: String,
}

/// Intel PCS gives each issuer chain percent-encoded in a header.
fn issuer_chain(headers: &HeaderMap, name: &str) -> Result<String, Failure> {
    let value = headers.get(name).and_then(|value| value.to_str().ok());
    let value = value.ok_or_else(|| unreadable(name))?;
    let chain = percent_encoding::percent_decode_str(value).decode_utf8();
    chain
        .map(|chain| chain.into_owned())
        .map_err(|_| unreadable(name))
}

fn signature(text: &str) -> Result<Vec<u8>, Failure> {
    hex::decode(text).map_err(|_| unreadable("the Intel PCS signature"))
}

/// P19: an answer that is not what the vendor serves there, such as the page of a front, says
/// nothing about the report: the vendor is asked again.
fn unreadable(what: &str) -> Failure {
    Failure::Transient(format!("unreadable answer of the vendor: {what}"))
}

fn certificate(der: &[u8]) -> bool {
    matches!(x509_parser::parse_x509_certificate(der), Ok(([], _)))
}

#[cfg(test)]
pub(crate) fn recorded(client: reqwest::Client, base: &str) -> ChipVendor {
    ChipVendor::at(client, base, base, &format!("{base}/IntelSGXRootCA.der"))
}

#[cfg(test)]
pub(crate) fn origins(vendor: &ChipVendor) -> [&str; 3] {
    [&vendor.kds, &vendor.pcs, &vendor.root_crl]
}
