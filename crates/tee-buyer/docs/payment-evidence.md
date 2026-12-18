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

## Worked examples (synthetic)

The labels below stand for public message and execution references. No example
amount, address or status refers to a production transaction.

| Evidence available | Report |
| --- | --- |
| On the selected network, stream A request 17 returned text and has a positive `market.closed` amount of 250 SHELL base units. No linked seller execution is available. The buyer's protected receipt is `Pending`. | Answer observed; 250 SHELL base units reported sent; seller receipt and protected evidence not confirmed. |
| The root reported forwarding 600 NACKL base units in message M1. The expected Boosts has a same-amount event for M2, or a record supplied from another network. | Forward observed; credit for M1 not confirmed. Do not join records by amount, rounded timestamp, or destination alone. |
| M1 links to a successful execution on the intended Boosts. Its `tee.boosts.nackl` event shows 600 NACKL base units and a resulting locked balance of 1,600. Independent finality evidence has not been checked. | Credit observed in the locked balance; finality not checked. Neither the 1,600 balance nor this credit establishes a spendable wallet balance. |

Keep finality separate from execution and event matching. If sources disagree on
the block or message reference, record the conflict and which source reported
each result. Do not choose the result merely because it arrived later. For a
finality claim, also record the network, block reference and how finality for it
was established; otherwise report it as unchecked.

## Support report template

- Network and observation time (UTC):
- SDK version / relevant contract release, if known:
- Public stream and request number, if this concerns an inference:
- Buyer response and local receipt state (including I/O error, if applicable):
- Book event reference and reported payment (currency and base units):
- Root execution, forwarding message, expected Boosts and amount:
- Linked destination execution, credit event and resulting locked balance:
- Finality evidence and source conflicts:
- Conclusion: observed / not confirmed / conflicting (separately for each stage).

Use only references safe to share with the recipient. Do not include seed
phrases, keys, API credentials, prompts, response bodies, receipt package bytes
or a copy of the buyer's state directory.

Use [the buyer SDK reference](../README.md) for receipt states,
[the market specification](../../../specs/TEE_Market.md) for settlement and
[the Boosts draft](../../../specs/TEE_Boosts_NACKL.md) for reward rules.
The forwarding and credit paths are implemented in
[Mining Root](../../../contracts/mining_root/src/lib.rs) and
[Boosts](../../../contracts/boosts/src/lib.rs), respectively.
