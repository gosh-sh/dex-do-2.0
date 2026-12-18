# Troubleshooting a paid request or a mining reward

Keep three conclusions separate in dashboards and support reports: the buyer
received an answer, the market recorded payment, and the receiving Boosts
credited a mining reward. Those facts have different evidence.

| Observation | Supported conclusion | Do not infer |
| --- | --- | --- |
| The buyer received an answer or saved `Receipt::Kept` | An application response arrived, or the client retained a verified protected package, respectively. | Buyer or seller balance changes, native finality, or mining eligibility. |
| An authenticated Book `market.closed` event contains a positive `entry.amount` for the request | The Stream reported sending that amount for this request. | The seller received it, or this request earned NACKL. |
| An authenticated Mining Root `tee.mining_root.reward_forwarded` event names the intended Boosts | The root emitted a NACKL forward for that Boosts address and amount. | The destination accepted the message or the reward is spendable in a wallet. |
| The linked destination execution succeeds and the expected Boosts emits `tee.boosts.nackl` | That Boosts credited the attached amount to its locked balance. | A wallet withdrawal occurred, or the whole amount came from one inference request. |

## Read-only triage

1. Note the network, stream address and request number from the SDK's
   `Request`. For a payment question, look up the matching authenticated Book
   event; the request number alone is not unique across streams. Preserve the
   reported amount in its native units.
2. Keep the buyer receipt state separate. `Pending` and `Incomplete` are not
   payment failures. `NotApplicable` can mean the local client does not follow
   the request. A local I/O error is not any of these states.
3. For an eligible mining claim, match the forwarding execution to the exact
   receiving message on the selected network. Use the actual message linkage,
   not just the same account and amount. The current root sends no callback
   and writes zero into the forwarded reply's epoch and portions fields;
   those fields cannot link a reward back to a particular request.
4. If the recipient execution or trusted event is missing, record **credit not
   confirmed**. Don't treat missing data as a zero reward or advise repeating
   a paid action from this report. If the destination refused the forwarded
   reward, the draft rules describe forfeiture, not automatic repayment.

Use [the buyer SDK reference](../README.md) for receipt states,
[the market specification](../../../specs/TEE_Market.md) for settlement and
[the Boosts draft](../../../specs/TEE_Boosts_NACKL.md) for reward rules.
The forwarding and credit paths are implemented in
[Mining Root](../../../contracts/mining_root/src/lib.rs) and
[Boosts](../../../contracts/boosts/src/lib.rs), respectively.
