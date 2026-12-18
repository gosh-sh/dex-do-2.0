//! Raw SDK guest calls for core-bound measurements, not a message admission test.
#[path = "../../../../bench/verifier/microbench/host/src/engine.rs"]
mod profile;

use std::{fs, path::Path};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasmtime::{bail, error::Context, Instance, Module, ResourceLimiter, Result, Store};

#[derive(Default)]
struct MemoryUsage {
    peak: usize,
    rejected: usize,
}

impl ResourceLimiter for MemoryUsage {
    fn memory_growing(&mut self, _: usize, desired: usize, maximum: Option<usize>) -> Result<bool> {
        if maximum.is_some_and(|maximum| desired > maximum) {
            self.rejected += 1;
            return Ok(false);
        }
        self.peak = self.peak.max(desired);
        Ok(true)
    }

    fn table_growing(&mut self, _: usize, desired: usize, maximum: Option<usize>) -> Result<bool> {
        Ok(maximum.is_none_or(|maximum| desired <= maximum))
    }

    fn memory_grow_failed(&mut self, _: wasmtime::Error) -> Result<()> {
        self.rejected += 1;
        Ok(())
    }
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn measure(module: &Module, input: &[u8]) -> Result<Value> {
    let fuel = u64::MAX;
    let mut store = Store::new(module.engine(), MemoryUsage::default());
    store.limiter(|usage| usage);
    store.set_epoch_deadline(u64::MAX);
    store.set_fuel(u64::MAX)?;
    let instance = Instance::new(&mut store, module, &[])?;
    let memory = instance
        .get_memory(&mut store, "memory")
        .context("guest memory")?;
    let initial = memory.data_size(&store);
    let alloc = instance.get_typed_func::<i32, i32>(&mut store, "avm_guest_alloc")?;
    let call = instance.get_typed_func::<(i32, i32), i64>(&mut store, "process_message")?;
    let free = instance.get_typed_func::<(i32, i32), ()>(&mut store, "avm_guest_free")?;
    let length = i32::try_from(input.len())?;
    let mut row = json!({
        "input_allocation_fuel": 0, "entrypoint_fuel": 0, "free_fuel": 0,
        "initial_memory_bytes": initial, "memory_after_input_bytes": initial,
        "declared_max_memory_bytes": memory.ty(&store).maximum().map(|pages| pages * 65_536),
        "status": null, "core_status": null, "output_bytes": 0, "output_sha256": null,
        "phase": "input_allocation",
    });
    // Match the executor's sequence. This counter is accounting headroom, not
    // a proposed execution budget. Compilation/instantiation are outside it.
    store.set_fuel(fuel)?;
    let execution = (|| -> Result<()> {
        let allocation = alloc.call(&mut store, length);
        row["input_allocation_fuel"] = (fuel - store.get_fuel()?).into();
        let pointer = allocation?;
        if pointer == 0 {
            bail!("guest input allocation failed");
        }
        memory.write(&mut store, pointer as u32 as usize, input)?;
        row["memory_after_input_bytes"] = memory.data_size(&store).into();
        row["phase"] = "entrypoint".into();
        let before_entry = store.get_fuel()?;
        let returned = call.call(&mut store, (pointer, length));
        row["entrypoint_fuel"] = (before_entry - store.get_fuel()?).into();
        let packed = returned? as u64;
        let output_pointer = (packed >> 32) as u32;
        let output_length = packed as u32;
        let output = memory
            .data(&store)
            .get(output_pointer as usize..output_pointer as usize + output_length as usize)
            .context("output range")?;
        if output.get(..4) != Some(b"ACMO") || output.len() < 8 {
            bail!("guest returned no ACMO envelope");
        }
        row["core_status"] = u32::from_le_bytes(output[4..8].try_into()?).into();
        row["output_bytes"] = output_length.into();
        row["output_sha256"] = sha(output).into();
        let before_free = store.get_fuel()?;
        for (phase, pointer, length) in [
            ("free_output", output_pointer as i32, output_length as i32),
            ("free_input", pointer, length),
        ] {
            row["phase"] = phase.into();
            let freed = free.call(&mut store, (pointer, length));
            row["free_fuel"] = (before_free - store.get_fuel()?).into();
            freed?;
        }
        Ok(())
    })();
    match execution {
        Ok(()) => {
            row["vm_result"] = "returned".into();
            row["status"] = row["core_status"].clone();
            row["phase"] = "complete".into();
        }
        Err(error) => {
            row["vm_result"] = "trap".into();
            row["error"] = format!("{error:#}").into();
        }
    }
    row["fuel"] = (fuel - store.get_fuel()?).into();
    row["peak_memory_bytes"] = store.data().peak.max(memory.data_size(&store)).into();
    row["rejected_memory_growths"] = store.data().rejected.into();
    Ok(row)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 5 {
        bail!("usage: verifier-bounds-host module.wasm profile cases.json output.json");
    }
    let profile = fs::read(&args[2])?;
    if sha(&profile) != profile::PROFILE_SHA256 {
        bail!("SDK engine profile changed; requalify the profile implementation");
    }
    let engine = profile::engine(std::str::from_utf8(&profile)?)?;
    let wasm = fs::read(&args[1])?;
    // Compilation and instantiation are outside the measured entrypoint call.
    let module = Module::new(&engine, &wasm)?;
    if module.imports().next().is_some() {
        bail!("unexpected guest imports");
    }
    let cases: Vec<Value> = serde_json::from_slice(&fs::read(&args[3])?)?;
    let folder = Path::new(&args[3]).parent().context("case directory")?;
    let mut calls = Vec::new();
    for mut case in cases {
        let input = fs::read(folder.join(case["input_file"].as_str().context("input file")?))?;
        if sha(&input) != case["input_sha256"].as_str().context("input SHA")? {
            bail!("case input changed");
        }
        let measurement = measure(&module, &input)?;
        case.as_object_mut()
            .context("case")?
            .extend(measurement.as_object().context("measurement")?.clone());
        println!(
            "{} status={} fuel={} peak={}",
            case["name"], case["status"], case["fuel"], case["peak_memory_bytes"]
        );
        calls.push(case);
    }
    fs::write(
        &args[4],
        serde_json::to_vec_pretty(&json!({
            "wasm_sha256": sha(&wasm), "wasm_bytes": wasm.len(),
            "calls": calls,
        }))?,
    )?;
    Ok(())
}
