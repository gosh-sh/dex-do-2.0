#!/usr/bin/env python3
"""The synthetic TEST TDX sample of tdx_fixture.py whose signed TCB Info names other SEAM attributes.

Arguments: nonce, attributes, attributesMask (hex), set in the TDX module and in every module
identity before the TCB Info is signed again. Stdout: {policy, admit, verify}.
"""

import json
import sys

import tdx_fixture

nonce, attributes, mask = sys.argv[1:]
sample = tdx_fixture.generate({"nonce": nonce})
collateral = sample["verify"]["collateral"]["data"]
document = json.loads(collateral["tcb_info"])
for identity in (document["tdxModule"], *document["tdxModuleIdentities"]):
    identity.update(attributes=attributes, attributesMask=mask)
collateral["tcb_info"] = tdx_fixture.compact(document)
collateral["tcb_info_signature"] = tdx_fixture.raw_signature(
    "TCB Signing", collateral["tcb_info"].encode()).hex()
print(tdx_fixture.compact(sample))
