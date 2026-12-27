//! Open the executable hash in the native deploy input of an archived Init.
use std::io;

use serde::Deserialize;
use serde_json::Value;
use tee_event_proof::{archived_event_input, Event, Network, SystemMinter};

#[derive(Deserialize)]
struct Request {
    block: Value,
    event: Event,
    network_id: Option<String>,
    system_minters: Vec<Minter>,
    #[serde(default)]
    retired_system_minters: Vec<Vec<Minter>>,
}

#[derive(Deserialize)]
struct Minter {
    dapp_id: String,
    account_id: String,
    selected_code_id: String,
    currency_id: u32,
}

fn id(value: &str) -> Result<[u8; 32], hex::FromHexError> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes)?;
    Ok(bytes)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let request: Request = serde_json::from_reader(io::stdin().lock())?;
    let decode = |list: &[Minter]| {
        list.iter()
            .map(|minter| {
                Ok(SystemMinter {
                    address: (id(&minter.dapp_id)?, id(&minter.account_id)?),
                    selected_code_id: id(&minter.selected_code_id)?,
                    currency_id: minter.currency_id,
                })
            })
            .collect::<Result<Vec<_>, hex::FromHexError>>()
    };
    let minters = decode(&request.system_minters)?;
    let retired = request
        .retired_system_minters
        .iter()
        .map(|list| decode(list))
        .collect::<Result<Vec<_>, _>>()?;
    let network_id = request.network_id.as_deref().map(id).transpose()?;
    let network = Network::new(network_id, &minters)
        .and_then(|network| network.with_retired(network_id, &retired))
        .map_err(|error| format!("{error:?}"))?;
    let event = request.event;
    if event.event_name != "avm.account.init" {
        return Err("expected an account Init".into());
    }
    let input = archived_event_input(&network, &request.block, &event)
        .map_err(|error| format!("{error:?}"))?;
    let selected = event
        .fields
        .iter()
        .find(|field| field.name == "selected_code" && field.kind == "data")
        .and_then(|field| field.value.as_deref())
        .ok_or("missing Init selection")?;
    // AvmDeployBody: 288 byte header, selected_code_id at 8 and CodeHash at 72.
    let body = &input.body;
    if !input.deploy
        || body.len() < 288
        || !body.starts_with(b"ACDP")
        || body[8..40] != id(selected)?
    {
        return Err("invalid linked Init deploy input".into());
    }
    println!("{}", hex::encode(&body[72..104]));
    Ok(())
}
