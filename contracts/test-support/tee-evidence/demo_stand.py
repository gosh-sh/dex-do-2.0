#!/usr/bin/env python3
"""Offline real-verifier transaction demo; synthetic TEST roots, no hardware claim."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'contracts'))
from test_market_stand import Stand, execution_message  # noqa: E402
import market_codec as m  # noqa: E402
import evidence as e  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, default=Path(tempfile.gettempdir()) / 'tee-evidence-work')
    parser.add_argument('--stand', default='avm-local-stand')
    parser.add_argument('--sdk', type=Path, default=Path(os.environ.get('MARKET_SDK', Path.home() / '.cache/avm-sdk-072')))
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    for name in ('TMPDIR', 'TMP', 'TEMP'):
        os.environ[name] = str(work)
    os.environ['CARGO_TARGET_DIR'] = str(work / 'cargo-target')
    from build import build
    artifacts = build(work, args.sdk)
    run = Path(tempfile.mkdtemp(prefix='demo-', dir=work))
    state, trace = run / 'state.bin', run / 'executions.tsv'
    os.environ['AVM_COMBINED_EXECUTION_PATH'] = str(trace)
    profile = args.sdk / 'home/current/profiles/wasmtime-release-profile.v1'
    s = Stand(args.stand, str(profile), str(state))
    ids = s.run('init')['identities']
    key = bytes.fromhex(ids['user'])
    sender_art = artifacts['sender']
    gosh = s.deploy(sender_art, key, b'gosh', 10**15, owner_id=key.hex())
    gosh_id = m.address(gosh)[32:]
    platforms = {'snp': m.SNP, 'tdx': m.TDX, 'nitro': m.NITRO}
    packages = dict.fromkeys(m.PACKAGE_NAMES, bytes(32))
    packages['code_store'] = packages['wallet'] = bytes.fromhex(s.packages[sender_art][0])
    for name in platforms:
        wasm_hash = m.blake3((artifacts[name] / 'contract.wasm').read_bytes())
        packages[name] = m.blake3(b'AVM_CODE_PACKAGE' + wasm_hash)
    k1 = m.K1(gosh_id, m.ids(packages, legacy=True))
    store = k1.code_store()
    verifiers = {name: k1.verifier(platform) for name, platform in platforms.items()}
    for name, platform in platforms.items():
        # Publish each verifier through an external copy before deploying in the GOSH DApp.
        s.deploy(artifacts[name], k1.verifier_init(platform), b'publication', 10**12,
                 owner_id=gosh_id.hex())
        assert bytes.fromhex(s.packages[artifacts[name]][0]) == packages[name]
    mark = [0]

    def executions():
        rows = trace.read_text().splitlines()
        new = rows[mark[0]:]
        mark[0] = len(rows)
        decoded = []
        for line in new:
            row = dict(item.split('=', 1) for item in line.split('\t'))
            assert row['vm_status'] == '0', row.get('vm_status')
            output = bytes.fromhex(row['output'])
            decoded.append((*execution_message(bytes.fromhex(row['input'])), int.from_bytes(output[4:8], 'little')))
        return decoded

    def command(to, method, body, shells=0):
        # Stand.call hex-encodes this argument for the CLI. Keep the inner
        # evidence bytes binary so a large TDX submission fits one argv entry.
        return m.address(to) + m.u(m.method_id(method), 8) + m.u(shells, 8) + m.u(100_000_000, 8) + body

    def send(sender, to, method, body, shells=0, via=None, refusal=None):
        executions()
        cmd = command(to, method, body, m.call_paid(method, shells))
        if via:
            cmd = command(via, 'test.send_raw', m.abi_bytes(cmd))
        status, result = s.call(sender, 'test.send_raw', cmd)
        assert status == 0, result
        rows = executions()
        failed = [(dest, code) for dest, _, code in rows if code]
        assert rows and failed == ([refusal] if refusal else []), failed
        methods = {0, m.method_id(method)} if method == 'avm.deploy' else {m.method_id(method)}
        assert any(dest == to and int.from_bytes(msg[8:16], 'little') in methods
                   for dest, msg, _ in rows), (to, method)
        return rows

    def deploy(art, init, salt, at):
        envelope = m.envelope(s.code_ids(art), m.address(gosh)[32:], salt, init)
        send(gosh, at, 'avm.deploy', envelope, 10**12)
        assert s.raw_state(at)

    deploy(sender_art, k1.code_store_init(), b'code_store', store)
    for name, platform in platforms.items():
        deploy(artifacts[name], k1.verifier_init(platform), m.verifier_salt(platform), verifiers[name])
    wallet = s.deploy(sender_art, k1.wallet_init(key), key, 10**14, owner_id=gosh_id.hex())
    assert wallet == k1.wallet(key)
    miner, operator = e.test_key(0x11), e.test_key(0x22)
    module_key = e.public(miner)
    module_wallet = s.deploy(sender_art, k1.wallet_init(module_key), module_key, 10**12,
                             owner_id=gosh_id.hex())
    assert module_wallet == k1.wallet(module_key)
    report = {'scope': 'synthetic TEST policy only', 'source': e.source_identity(),
              'command': [sys.executable, *sys.argv], 'verifiers': verifiers, 'cases': [],
              'artifacts': {p: {'path': str(art), 'sha256': {name: hashlib.sha256((art/name).read_bytes()).hexdigest()
                            for name in ('contract.wasm', 'contract.acab', 'contract.descriptor')}}
                            for p, art in artifacts.items()}}

    def verify(p, caller, bad=False):
        # dev's verifier (#104): challenge{} from any caller, verify without a DeployCert.
        send(caller, verifiers[p], 'tee.challenge', e.abi({}))
        nonce = e.challenge_from_state(s.raw_state(verifiers[p]), caller)
        module = p == 'nitro'
        owner = gosh if module else wallet
        receiver = module_wallet if module else wallet
        manifest = e.manifest(miner, operator, seller_wallet_key=module_key if module else key)
        sample = e.generate(p, nonce, miner, owner, manifest, owner_key=operator, block_time=s.time,
                            network=gosh_id)
        send(gosh, verifiers[p], 'tee.admit', e.abi(sample['admit']), via=store)
        submission = copy.deepcopy(sample['verify'])
        if bad:
            e.corrupt_signature(p, submission)
        previous = s.raw_state(receiver)
        rows = send(caller, verifiers[p], 'tee.verify', e.abi(submission))
        events = [m.decode_event(bytes.fromhex(raw)) for raw in s.run('events')['events']]
        results = [ev for ev in events if ev['emitter'] == verifiers[p] and ev['name'] == 'tee.verify.result']
        code = results[-1]['fields']['code']
        if bad:
            assert code == {'snp': 1208, 'tdx': 1207, 'nitro': 1213}[p], code
            assert s.raw_state(receiver) == previous
            assert not any(dest == receiver and int.from_bytes(msg[8:16], 'little') == m.method_id('tee.verified')
                           for dest, msg, _ in rows)
        else:
            assert code == 0, code
            callback = e.received(s.raw_state(receiver))
            assert callback['source'] == verifiers[p]
            body = callback['body']
            assert body['tee']['miner_pubkey'] == e.public(miner).hex()
            assert body['tee']['key_manifest_hash'] == hashlib.sha256(e.canonical(manifest)).hexdigest()
            assert body['tee']['tool_keys']['seller']['wallet_ed25519'] == (module_key if module else key).hex()
            assert body['binding'] == submission['binding']
            assert body['evidence'] == ('module' if module else 'none')
        try:
            e.challenge_from_state(s.raw_state(verifiers[p]), caller)
        except ValueError as exc:
            assert str(exc) == 'challenge already consumed', str(exc)
        else:
            raise AssertionError('verify did not consume its challenge')
        send(caller, verifiers[p], 'tee.verify', e.abi(submission), refusal=(verifiers[p], 1101))
        report['cases'].append({'platform': p, 'bad_report': bad, 'code': code, 'replay_status': 1101})
        print(f'demo_stand: {p} bad={bad} code={code}, replay refused', flush=True)
        return sample

    module = verify('nitro', gosh)
    verify('snp', wallet)
    verify('snp', wallet, bad=True)
    # TDX uses the same real path; its PPID is read from the existing synthetic PCK template.
    verify('tdx', wallet)
    tdx_hw = e.received(s.raw_state(wallet))['body']['tee']['hw_identity']
    cert = e.deploy_certificate(miner, module['admit']['release_id'], tdx_hw, block_time=s.time)
    verify('tdx', wallet, bad=True)
    verify('nitro', gosh, bad=True)
    answer = e.deployment_answer(miner, module['admit']['release_id'], wallet, cert,
                                  order=7, attempt=1, machine_id='machine', image_id='image', endpoint='8.8.8.8')
    # W4, V12: the real wallet writes the module registration before the answer.
    # This sender double supplies the registration from the actual verifier callback.
    module_registration = e.received(s.raw_state(module_wallet))['body']
    registration = (gosh_id + bytes.fromhex(module['admit']['release_id'])
                    + m.u(module_registration['nitro_epoch'], 8))
    send(gosh, module_wallet, 'test.send_raw',
         m.abi_bytes(command(verifiers['nitro'], 'tee.deploy_answer', registration + e.abi(answer),
                             m.VERIFIER_FEE)))
    delivered = e.received(s.raw_state(wallet))
    assert delivered['source'] == verifiers['nitro']
    assert delivered['method'] == m.method_id('deploy.order.success')
    assert delivered['body'] == {
        **{name: answer[name] for name in ('order', 'module_pubkey', 'answer', 'answer_sig')},
        'hw_identity': cert['preimage'][116 * 2:148 * 2],
        'nitro_epoch': module_registration['nitro_epoch'],
    }
    report['tda1'] = 'delivered exact signed answer through module K1 wallet'
    report['inputs'] = e.source_snapshot()
    (run / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    (work / 'latest-demo.json').write_text(json.dumps({'receipt': str(run / 'receipt.json')}) + '\n')
    print('demo_stand: PASS (SNP, TDX, Nitro, TDA1, bad reports); ' + str(run / 'receipt.json'))


if __name__ == '__main__':
    main()
