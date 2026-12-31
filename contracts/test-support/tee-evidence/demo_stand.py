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
from test_market_net import module_answer, module_registration  # noqa: E402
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
    # This synthetic demo has no Catalog deployment; reserve its required K1 slot.
    packages['mamaboard_catalog'] = bytes([1]) * 32
    packages['code_store'] = packages['wallet'] = bytes.fromhex(s.packages[sender_art][0])
    for name in platforms:
        wasm_hash = m.blake3((artifacts[name] / 'contract.wasm').read_bytes())
        packages[name] = m.blake3(b'AVM_CODE_PACKAGE' + wasm_hash)
    k1 = m.K1(gosh_id, m.ids(packages))
    store = k1.code_store()
    verifiers = {name: k1.verifier(platform) for name, platform in platforms.items()}
    for name, platform in platforms.items():
        # Publish each verifier through an external copy before deploying in the GOSH DApp.
        s.deploy(artifacts[name], k1.verifier_init(platform), b'publication', 10**14,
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
        return m.address(to) + m.u(m.method_id(method), 8) + m.u(shells, 8) + m.u(m.message_fuel(m.method_id(method)), 8) + body

    def send(sender, to, method, body, shells=0, via=None, refusal=None, read=None, phase=None):
        """`read`: the wallet whose key event the message carries."""
        executions()
        cmd, call = command(to, method, body, m.call_paid(method, shells, phase=phase)), 'test.send_raw'
        if read:
            cmd, call = m.address(read) + cmd, 'test.send_read'
        if via:
            cmd, call = command(via, call, m.abi_bytes(cmd)), 'test.send_raw'
        status, result = s.call(sender, call, cmd)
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
    # K1, W1: GOSH owns the module's wallet, and its key event names the key of the module.
    nonce = m.blake3(b'module wallet')
    module_id = m.multisig_wallet_identity(m.address(gosh), nonce)
    module_wallet = s.deploy(sender_art, k1.wallet_init(module_id), module_id, 10**14,
                             owner_id=gosh_id.hex())
    assert module_wallet == k1.wallet(module_id)
    send(gosh, module_wallet, 'test.operational_key', m.abi_bytes(m.event_fields(
        (b'deployment_nonce', 7, nonce), (b'generation', 2, m.u(1, 8)), (b'migrate_boosts', 2, m.u(0, 8)),
        (b'operational_key', 7, module_key), (b'owner', 8, m.address(gosh)), (b'version', 2, m.u(1, 8)),
        (b'wallet_id', 7, module_id))))
    # The double holds no wallet state: these are the fields that the module's signatures name.
    module_state = dict(key=module_id.hex(), multisig=dict(key_generation=1))
    report = {'scope': 'synthetic TEST policy only', 'source': e.source_identity(),
              'command': [sys.executable, *sys.argv], 'verifiers': verifiers, 'cases': [],
              'artifacts': {p: {'path': str(art), 'sha256': {name: hashlib.sha256((art/name).read_bytes()).hexdigest()
                            for name in ('contract.wasm', 'contract.acab', 'contract.descriptor')}}
                            for p, art in artifacts.items()}}

    def verify(p, caller, bad=False):
        # dev's verifier (#104): challenge{} from any caller, verify without a DeployCert.
        # W3: the module's wallet registers it, and the wallet's owner is the operator.
        sender, via = (gosh, caller) if caller == module_wallet else (caller, None)
        send(sender, verifiers[p], 'tee.challenge', e.abi({}), via=via)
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
        if module:
            submission = module_registration(k1, module_state, miner, submission, nonce)
        read = module_wallet if module else None
        previous = s.raw_state(receiver)
        rows = send(sender, verifiers[p], 'tee.verify', e.abi(submission), via=via, read=read)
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
            assert body.get('module_wallet') == (dict(wallet_id=module_id.hex(), generation=1) if module else None)
        try:
            e.challenge_from_state(s.raw_state(verifiers[p]), caller)
        except ValueError as exc:
            assert str(exc) == 'challenge already consumed', str(exc)
        else:
            raise AssertionError('verify did not consume its challenge')
        send(sender, verifiers[p], 'tee.verify', e.abi(submission), via=via, refusal=(verifiers[p], 1101), read=read)
        report['cases'].append({'platform': p, 'bad_report': bad, 'code': code, 'replay_status': 1101})
        print(f'demo_stand: {p} bad={bad} code={code}, replay refused', flush=True)
        return sample

    module = verify('nitro', module_wallet)
    verify('snp', wallet)
    verify('snp', wallet, bad=True)
    # TDX uses the same real path; its PPID is read from the existing synthetic PCK template.
    verify('tdx', wallet)
    tdx_hw = e.received(s.raw_state(wallet))['body']['tee']['hw_identity']
    cert = e.deploy_certificate(miner, module['admit']['release_id'], tdx_hw, block_time=s.time)
    verify('tdx', wallet, bad=True)
    verify('nitro', module_wallet, bad=True)
    answer = e.deployment_answer(miner, module['admit']['release_id'], wallet, cert,
                                  order=7, attempt=1, machine_id='machine', image_id='image', endpoint='8.8.8.8')
    # W4, V12: the real wallet writes the module registration before the answer.
    # This sender double supplies the registration from the actual verifier callback.
    registered = e.received(s.raw_state(module_wallet))['body']
    body = module_answer(k1, module_state, miner, answer)
    registration = (gosh_id + bytes.fromhex(module['admit']['release_id'])
                    + m.u(registered['nitro_epoch'], 8) + module_id + m.u(1, 8))
    send(gosh, verifiers['nitro'], 'tee.deploy_answer_v2', registration + body[m.MODULE_REGISTRATION_V2_LEN:],
         via=module_wallet, read=module_wallet, phase='result')
    delivered = e.received(s.raw_state(wallet))
    assert delivered['source'] == verifiers['nitro']
    assert delivered['method'] == m.method_id('deploy.order.success')
    assert delivered['body'] == {
        'order': 7, 'operator': gosh_id.hex(), 'module_pubkey': module_key.hex(), 'answer': answer['answer'],
        'answer_sig': json.loads(body[m.MODULE_REGISTRATION_V2_LEN + 4:])['answer_sig'],
        'module_wallet': dict(wallet_id=module_id.hex(), generation=1),
        'hw_identity': cert['preimage'][116 * 2:148 * 2],
        'nitro_epoch': registered['nitro_epoch'],
    }
    report['tda1'] = 'delivered exact signed answer through module K1 wallet'
    report['inputs'] = e.source_snapshot()
    (run / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    (work / 'latest-demo.json').write_text(json.dumps({'receipt': str(run / 'receipt.json')}) + '\n')
    print('demo_stand: PASS (SNP, TDX, Nitro, TDA1, bad reports); ' + str(run / 'receipt.json'))


if __name__ == '__main__':
    main()
