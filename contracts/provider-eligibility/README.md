# Canonical binary provider admission contract

Fresh market package; no PE01/PE02 migration. The historical finite-coverage prototype is preserved in commit d74839c0.

One canonical account per provider hash in the configured Root's DApp, immutable native owner/salt/package/root/provider identity. Exact empty external publication copy is inert. Authorized native Root first admission accompanies the selected-code deploy as canonical `observation` metadata. Subsequent `provider.apply` uses exactly the same ABI bytes payload: ordered revision:u64 LE and action:u8 (1 admit, 2 remove). No timestamp, epoch, frontier, coverage or witness field is accepted. Only the actual native transition's block/time matters.

The first successful deployment admits; actual status flip emits exactly one native internal `tee.provider.admission`, one full authority-address topic, field `admission` Data (provider32, actual transition ordinal:u64 LE, admitted:bool). Repeated same status does not emit, though accepted ordered governance revision is tracked independently. Ordinals are contiguous only for actual status flips, initial admitted=1; last status remains effective until next published flip. Backward native transition time/block is refused. No per-report query/messages or old snapshot event is emitted.

PE03 state: magic4, immutable Root64/package32/provider32, governance revision8, actual transition count4, then append-only rows native block:u32/time:u32 (status implicit ordinal parity). Patch mode updates only the mutable header and appends one 8-byte transition, preserving complete durable history. Full history is not copied on ordinary patch-mode updates. The contract emits no outbound payments. Existing business tariffs are unchanged; Root governance authorizes transitions.
