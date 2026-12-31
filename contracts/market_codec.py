"""Wire format of crates/tee-market-api for the stand test. No dependencies."""
import hashlib
import json
import re
from pathlib import Path

ROLE_BOOK, ROLE_STREAM, ROLE_PUBLICATION, ROLE_WALLET, ROLE_CODE_STORE, ROLE_VERIFIER = 1, 2, 3, 4, 6, 7
ROLE_CATALOG_CODE_STORE = 13
SHELL = 2
TDX, SNP, NITRO = 1, 2, 3
PLATFORM_NAME = {TDX: b"tdx", SNP: b"snp", NITRO: b"nitro"}
EVIDENCE_NONE, EVIDENCE_VLEK, EVIDENCE_MODULE = 0, 1, 2
REGISTRATION_LEN = 32 + 32 + 1 + 32 + 8 + 8
MODULE_REGISTRATION_LEN = 32 + 32 + 8
MODULE_REGISTRATION_V2_LEN = MODULE_REGISTRATION_LEN + 32 + 8
TERMS_LEN = 452  # S1 fixed fields, plus the rates, the provider length byte and the provider
TERMS_RATES_OFFSET = 416

_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_M = 0xFFFFFFFF


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & _M
    s[d] = ((s[d] ^ s[a]) >> 16 | (s[d] ^ s[a]) << 16) & _M
    s[c] = (s[c] + s[d]) & _M
    s[b] = ((s[b] ^ s[c]) >> 12 | (s[b] ^ s[c]) << 20) & _M
    s[a] = (s[a] + s[b] + y) & _M
    s[d] = ((s[d] ^ s[a]) >> 8 | (s[d] ^ s[a]) << 24) & _M
    s[c] = (s[c] + s[d]) & _M
    s[b] = ((s[b] ^ s[c]) >> 7 | (s[b] ^ s[c]) << 25) & _M


def _compress(cv, block, counter, flags):
    m = [int.from_bytes(block[j:j + 4].ljust(4, b"\0"), "little") for j in range(0, 64, 4)]
    s = list(cv) + list(_IV[:4]) + [counter & _M, counter >> 32, len(block), flags]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[p] for p in _PERM]
    return [s[k] ^ s[k + 8] for k in range(8)]


def _chunk_cv(chunk, counter, root):
    cv = list(_IV)
    blocks = max(1, -(-len(chunk) // 64))
    for i in range(blocks):
        flags = (1 if i == 0 else 0) | (2 if i + 1 == blocks else 0) | (8 if root and i + 1 == blocks else 0)
        cv = _compress(cv, chunk[i * 64:(i + 1) * 64], counter, flags)
    return cv


def blake3(data):
    """BLAKE3-256 of any input, as the AVM builder and the contracts compute it."""
    chunks = [data[i:i + 1024] for i in range(0, len(data), 1024)] or [b""]
    if len(chunks) == 1:
        cv = _chunk_cv(chunks[0], 0, True)
        return b"".join(w.to_bytes(4, "little") for w in cv)
    stack = []
    for n, chunk in enumerate(chunks[:-1]):
        cv = _chunk_cv(chunk, n, False)
        total = n + 1
        while total & 1 == 0:
            left = stack.pop()
            cv = _compress(list(_IV), b"".join(w.to_bytes(4, "little") for w in left + cv), 0, 4)
            total >>= 1
        stack.append(cv)
    cv = _chunk_cv(chunks[-1], len(chunks) - 1, False)
    while stack:
        left = stack.pop()
        flags = 4 | (8 if not stack else 0)
        cv = _compress(list(_IV), b"".join(w.to_bytes(4, "little") for w in left + cv), 0, flags)
    return b"".join(w.to_bytes(4, "little") for w in cv)


def method_id(name):
    return int.from_bytes(blake3(name.encode())[:8], "little")


METHOD = {name: method_id(name) for name in (
    "wallet.init_with_migration", "wallet.init_multisig", "wallet.set_operational_key",
    "setBoostPublicKey", "mining_root.set_boost_public_key", "mining_root.activate_market",
    "boosts.migration_check_key", "boosts.migration_set", "boosts.migration_fund", "boosts.migration_cancel",
    "boosts.propose", "boosts.initial_vote", "boosts.buy", "boosts.counts", "boosts.withdraw", "boosts.nackl", "boosts.paid", "boosts.get_reward", "boosts.initial_joined",
    "mining_root.set_params", "mining_root.get_tap", "mining_root.tap_reward", "mining_root.prepare_epoch",
    "mining_root.propose", "mining_root.vote_population", "mining_root.vote_decided", "mining_root.vote_early_decided", "mining_root.vote_funds", "mining_vote.vote", "mining_vote.reclaim",
    "mining_vote.finalize", "boosts.vote", "boosts.vote_reclaim", "boosts.vote_result", "boosts.reclaim_result",
    "mining_root.idle", "mining_root.eligibility_list", "mining_root.set_boosts_codes", "boosts.idle_credit", "book.eligibility_page", "book.eligibility_sync",
    "mining_root.level_transition", "mining_root.initial_join", "mining_root.nackl_minted", "minter.set_root", "minter.lock_root", "minter.mint",
    "avm.code_upgrade", "lock_code", "mamaboard.set_series",
    "market.sell", "market.withdraw", "market.order", "market.next", "market.closed",
    "market.ended", "market.reclaim",
    "receive", "market.funded", "market.join", "stream.invoice", "stream.refusal", "stream.close",
    "sandbox.fund", "stream.fund", "tee.stream.handover", "wallet.send", "wallet.callback", "wallet.offer_on", "wallet.offer_off", "wallet.paid", "wallet.deal_opened", "wallet.deal_ended", "tee.verified", "deploy.order.success", "deploy.order.failure",
    "code_store.add", "miner.order.admit", "tee.admit", "tee.challenge", "tee.verify",
    "tee.retire", "code_store.retire", "tee.deploy_answer", "tee.deploy_answer_v2",
    "tee.params.set_tuning", "tee.params.set_market", "tee.params.set_book_code", "tee.params.join",
    "miner.order.order", "miner.order.set_hosting", "miner.order.transfer", "miner.order.retire")}

def tee_challenge(key=None):
    """V3 of dev's verifier: `challenge{}` from any caller; `key` is accepted and ignored."""
    return abi_bytes(b"{}")


def wallet_deploy_method(migrate_boosts=False):
    """The native deploy selector does not enter the K1 address."""
    return METHOD["wallet.init_with_migration"] if migrate_boosts else 0

ROLE_PARAMETERS = 8
ROLE_BOOSTS, ROLE_MAMABOARD_CATALOG, ROLE_MINING_ROOT, ROLE_MINING_VOTE = 9, 11, 12, 13
STREAM_STATE_BYTES = 707  # plus the rates and the provider of the terms
RENT_BYTES = 1_441  # G8: default base storage funding rate for Stream.
MINUTE_STREAM_STATE_BYTES = 324  # fresh market: MINS marker + five exact minute totals
# A fixed Book offer record: links, indexed fields with the rates slot and the provider id, the endpoint slot
# and the protected digests (G10, B2, Sandbox X11.4).
OFFER_LEN = 763
MAX_RATES_LINES = (65536 - 4 - 148 - 2 - 27 - 34) // 15
STREAM_RENT_RESERVE_S = 4_800
SELLER_TIMEOUT_S = 1_200
RENT_FEE = (RENT_BYTES + MINUTE_STREAM_STATE_BYTES) * STREAM_RENT_RESERVE_S
MARKET_EVENT = "tee.params.market"
MARKET_EVENT_CLASS = 0x0FDD0F8EB92C016D
BOOSTS_RENT_BYTES = 249 + 69 + 31 + 8 + 64 + 113 + 8 + 98
BOOSTS_RECEIPT_BYTES = 25
BOOSTS_PORTION_BYTES = 49
BOOSTS_MIGRATION_RENT_BYTES = 306

_market_api_src = Path(__file__).resolve().parents[1] / "crates/tee-market-api/src"
_market_api = "\n".join((_market_api_src / name).read_text() for name in ("lib.rs", "rewards.rs", "provider_funding.rs"))


def _market_constant(name):
    match = re.search(rf"^pub const {name}: (?:u128|usize|u32) = ([\d_]+)( *\* *FEE_UNIT)?;$", _market_api, re.M)
    if match is None:
        raise ValueError(f"missing numeric market API constant {name}")
    value = int(match.group(1).replace("_", ""))
    return value * _market_constant("FEE_UNIT") if match.group(2) else value


# Native fixed fees are in transferable SHELL base units. Receiver FUEL
# reserves are separate, and storage rent/commercial values are not rescaled.
FEE_UNIT = _market_constant("FEE_UNIT")
INIT_FEE = 10 * FEE_UNIT
CALLBACK_FEE = DELIVERY_FEE = FEE_UNIT
# Client reserve for ordinary calls only; large input/state paths need their
# own candidate reserve. These larger classes are measured scenarios, not
# universal bounds on arbitrary future inputs or state.
FUEL = 2 * FEE_UNIT
CLIENT_ROUTE = FUEL + DELIVERY_FEE
ACCOUNT_START = _market_constant("ACCOUNT_START")
ACCOUNT_MINIMUM = _market_constant("ACCOUNT_MINIMUM")
DEPLOY_FUEL = _market_constant("DEPLOY_FUEL")
DEPLOY_COST = DEPLOY_FUEL + DELIVERY_FEE + INIT_FEE
MESSAGE_FUEL = _market_constant("FUEL")
SIGNATURE_FUEL = _market_constant("SIGNATURE_FUEL")
SNP_VERIFY_FUEL = _market_constant("VERIFIER_FUEL")  # measured 316.4 SHELL on the AVM 1.2 stand
STREAM_LARGE_INVOICE_FUEL = 150 * FEE_UNIT
STREAM_LARGE_REFUSAL_FUEL = 18 * FEE_UNIT
WALLET_LARGE_INVOICE_FUEL = 100 * FEE_UNIT
BOOK_LARGE_SELL_FUEL = 100 * FEE_UNIT
BOOK_REPORT_FUEL_OBSERVED_MIN = 152_300_619_000
MINER_ORDER_ORDINARY_FUEL = 2 * FEE_UNIT
MINER_ORDER_NEAR_CAPACITY_FUEL_OBSERVED_MIN = 95_134_655_000

# Internal ordinary receive reserve is not the client's ordinary FUEL.
WALLET_RECEIVER_FUEL = _market_constant("WALLET_RECEIVER_FUEL")
WALLET_SIMPLE_RECEIVE_FUEL = _market_constant("WALLET_SIMPLE_RECEIVE_FUEL")
WALLET_SIMPLE_RECEIVE_ROUTE = WALLET_SIMPLE_RECEIVE_FUEL + DELIVERY_FEE
ROUTE = WALLET_RECEIVER_FUEL + DELIVERY_FEE  # one chargeable route, selected by AVM
PAYOUT_FEE = ROUTE
SANDBOX_REFERRAL_FUEL = _market_constant("SANDBOX_REFERRAL_FUEL")
SANDBOX_RELEASE_DAUGHTER_FUEL = _market_constant("SANDBOX_RELEASE_DAUGHTER_FUEL")
SANDBOX_REFERRAL_FUNDING = SANDBOX_REFERRAL_FUEL + DELIVERY_FEE + CALLBACK_FEE
SANDBOX_RELEASE_DAUGHTER_FUNDING = SANDBOX_RELEASE_DAUGHTER_FUEL + DELIVERY_FEE + CALLBACK_FEE
MINER_ORDER_RECEIVE_FUEL = _market_constant("MINER_ORDER_RECEIVE_FUEL")
MINER_ORDER_REFUND_FUNDING = MINER_ORDER_RECEIVE_FUEL + DELIVERY_FEE
MINER_ORDER_TURNOVER_FUEL = _market_constant("MINER_ORDER_TURNOVER_FUEL")
MINER_ORDER_TURNOVER_REPLY_FUEL = _market_constant("MINER_ORDER_TURNOVER_REPLY_FUEL")
MINER_ORDER_INDEXED_TURNOVER_REPLY_FUEL = _market_constant("MINER_ORDER_INDEXED_TURNOVER_REPLY_FUEL")
MINER_ORDER_CLEANUP_FUEL = _market_constant("MINER_ORDER_CLEANUP_FUEL")
MINER_ORDER_TURNOVER_REPLY_FUNDING = (MINER_ORDER_TURNOVER_REPLY_FUEL + DELIVERY_FEE
                                     + CALLBACK_FEE + MINER_ORDER_REFUND_FUNDING)
MINER_ORDER_COLLECT_FUNDING = (MINER_ORDER_TURNOVER_FUEL + DELIVERY_FEE
                               + CALLBACK_FEE + MINER_ORDER_TURNOVER_REPLY_FUNDING)
SHARED_HOSTING_PRICE = 5_000_000  # Shellnet shared machine, in base units
MINER_ORDER_ORDER_ORDINARY_FUEL = _market_constant("MINER_ORDER_ORDER_ORDINARY_FUEL")
MINER_ORDER_ORDER_GENERIC_FUEL = _market_constant("MINER_ORDER_ORDER_GENERIC_FUEL")
MINER_ORDER_ORDER_FUEL = _market_constant("MINER_ORDER_ORDER_FUEL")
CODE_STORE_VERIFIER_ADMIN_FUEL = _market_constant("CODE_STORE_VERIFIER_ADMIN_FUEL")
CODE_STORE_ORDER_ADMIN_FUEL = _market_constant("CODE_STORE_ORDER_ADMIN_FUEL")

# Separate measured startup/tap classes, independent of the provisional
# ordinary MINING_FUEL used for other mining operations.
BOOSTS_INIT_FUEL = FEE_UNIT
BOOSTS_INIT_ROUTE = BOOSTS_INIT_FUEL + DELIVERY_FEE
ROOT_INITIAL_JOIN_FUEL = _market_constant("ROOT_INITIAL_JOIN_FUEL")
ROOT_INITIAL_JOIN_ROUTE = ROOT_INITIAL_JOIN_FUEL + DELIVERY_FEE
MODULE_TERMINAL_ROUTE = 2 * FEE_UNIT + DELIVERY_FEE
BOOSTS_DEPLOY_FUNDING = _market_constant("BOOSTS_DEPLOY_FUNDING")
WALLET_BOOSTS_FUNDING = BOOSTS_DEPLOY_FUNDING + BOOSTS_INIT_ROUTE
WALLET_OPEN = DEPLOY_COST + WALLET_BOOSTS_FUNDING + ACCOUNT_START


def external_fuel(size):
    """An external call of this size, rounded up to whole SHELL (G6)."""
    base = _market_constant("EXTERNAL_FUEL_BASE")
    fuel = base + size * _market_constant("EXTERNAL_FUEL_PER_BYTE")
    return -(-fuel // base) * FEE_UNIT


def json_send_fuel(size):
    """G6: an external wallet.send of a module's tee.verify or tee.deploy_answer_v2, rounded up to 0.1 SHELL."""
    fuel = _market_constant("SEND_JSON_BASE") + size * _market_constant("SEND_JSON_PER_BYTE") + 50_000
    return -(-fuel // 100_000) * (FEE_UNIT // 10)


def deploy_answer_fuel(size=65_536):
    """G6: the receiver reserve of `tee.deploy_answer_v2` with a body of `size`. The default is the largest message."""
    return SIGNATURE_FUEL + -(-size // 1536) * FEE_UNIT


def message_fuel(mid):
    """Receiver reserves for the market tools. Use the full wire method id."""
    if mid in (method_id("exchange.submit"), method_id("exchange.confirm")):
        return SIGNATURE_FUEL
    if mid == method_id("stream.refusal"):
        return STREAM_LARGE_REFUSAL_FUEL
    if mid in (method_id("tee.verify"), method_id("tee.prepare_collateral")):
        return SNP_VERIFY_FUEL
    if mid in (method_id("tee.deploy_answer"), method_id("stream.invoice"), method_id("sandbox.authorize_order")):
        return SIGNATURE_FUEL
    if mid == method_id("tee.deploy_answer_v2"):
        return deploy_answer_fuel()
    if mid == method_id("market.sell"):
        return BOOK_LARGE_SELL_FUEL
    if mid == method_id("receive"):
        return WALLET_RECEIVER_FUEL
    if mid == method_id("miner.order.order"):
        return MINER_ORDER_ORDER_FUEL
    return MESSAGE_FUEL


ROOT_GET_TAP_FUEL = _market_constant("ROOT_GET_TAP_FUEL")
ROOT_LEVEL_TRANSITION_FUEL = _market_constant("ROOT_LEVEL_TRANSITION_FUEL")
ROOT_LEVEL_TRANSITION_ROUTE = ROOT_LEVEL_TRANSITION_FUEL + DELIVERY_FEE
ROOT_GET_TAP_ROUTE = ROOT_GET_TAP_FUEL + DELIVERY_FEE
# Compatibility names are upper-bound estimates, not actual per-claim fees.
ROOT_CLAIM_MAX_FUEL = _market_constant("ROOT_CLAIM_MAX_FUEL")
ROOT_CLAIM_MAX_ROUTE = ROOT_CLAIM_MAX_FUEL + DELIVERY_FEE
ROOT_TAP_REWARD_FUEL = ROOT_CLAIM_MAX_FUEL
ROOT_TAP_REWARD_ROUTE = ROOT_CLAIM_MAX_ROUTE

# G6 sets the mining reserve, the shared Root fee and the fixed reply funding.
MINING_FUEL = _market_constant("MINING_FUEL")
MINING_ROUTE = MINING_FUEL + DELIVERY_FEE
BOOSTS_PAID_FUEL = _market_constant("BOOSTS_PAID_FUEL")
BOOSTS_PAID_ROUTE = BOOSTS_PAID_FUEL + DELIVERY_FEE
BOOSTS_ROUTE = MINING_ROUTE
VOTE_ROUTE = MINING_ROUTE + CALLBACK_FEE
CALL_FEE = _market_constant("CALL_FEE")
ROOT_FEE = CALL_FEE
ROOT_REPLY = ROOT_FEE
ROOT_REPLY_FUNDING = ROOT_REPLY + MINING_ROUTE
BOOSTS_CREDIT_FUEL = _market_constant("BOOSTS_CREDIT_FUEL")
BOOSTS_CREDIT_ROUTE = BOOSTS_CREDIT_FUEL + DELIVERY_FEE
BOOSTS_NACKL_FUEL = _market_constant("BOOSTS_NACKL_FUEL")
BOOSTS_NACKL_ROUTE = BOOSTS_NACKL_FUEL + DELIVERY_FEE
ROOT_CREDIT_REPLY_FUNDING = ROOT_REPLY + BOOSTS_NACKL_ROUTE
ROOT_IDLE_REPLY_FUNDING = ROOT_REPLY + BOOSTS_CREDIT_ROUTE
ROOT_CLAIM_BASE_FUEL = _market_constant("ROOT_CLAIM_BASE_FUEL")
ROOT_CLAIM_READY_BASE_FUEL = _market_constant("ROOT_CLAIM_READY_BASE_FUEL")
ROOT_CLAIM_READY_MIN_FUEL = _market_constant("ROOT_CLAIM_READY_MIN_FUEL")
ROOT_CLAIM_PORTION_FUEL = _market_constant("ROOT_CLAIM_PORTION_FUEL")
ROOT_CLAIM_LEVEL_FUEL = _market_constant("ROOT_CLAIM_LEVEL_FUEL")
ROOT_CLAIM_READY_PORTION_FUEL = _market_constant("ROOT_CLAIM_READY_PORTION_FUEL")
ROOT_CLAIM_READY_LEVEL_FUEL = _market_constant("ROOT_CLAIM_READY_LEVEL_FUEL")
ROOT_CLAIM_MAX_FUNDING = ROOT_CLAIM_MAX_ROUTE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING
ROOT_CLAIM_FUNDING = ROOT_CLAIM_MAX_FUNDING


def root_claim_fuel(portions, levels):
    """Actual accepted shape reserve, rounded upward to 0.1 SHELL."""
    if type(portions) is not int or type(levels) is not int or portions < 0 or levels < 0:
        raise ValueError("invalid accepted claim shape")
    if not portions:
        if levels:
            raise ValueError("empty claim has no levels")
        return 0
    if not 1 <= levels <= min(portions, 97) or portions > 1024:
        raise ValueError("invalid accepted claim shape")
    return _rounded_claim_fuel(ROOT_CLAIM_BASE_FUEL, ROOT_CLAIM_PORTION_FUEL, ROOT_CLAIM_LEVEL_FUEL, portions, levels)


def _rounded_claim_fuel(base, portion_fuel, level_fuel, portions, levels):
    raw = base + portion_fuel * portions + level_fuel * levels
    step = FEE_UNIT // 10
    return (raw + step - 1) // step * step


def root_claim_ready_fuel(portions, levels):
    """Actual send estimate only with authenticated epoch preparation proof."""
    if not root_claim_fuel(portions, levels):
        return 0
    return max(ROOT_CLAIM_READY_MIN_FUEL, _rounded_claim_fuel(ROOT_CLAIM_READY_BASE_FUEL, ROOT_CLAIM_READY_PORTION_FUEL, ROOT_CLAIM_READY_LEVEL_FUEL, portions, levels))


def root_claim_funding(portions, levels):
    """Protected receiver reserve and fixed actual native routes for one epoch."""
    fuel = root_claim_fuel(portions, levels)
    return fuel + DELIVERY_FEE + CALLBACK_FEE + ROOT_CREDIT_REPLY_FUNDING if fuel else 0


ROOT_IDLE_FUEL = _market_constant("ROOT_IDLE_FUEL")
ROOT_IDLE_ROUTE = ROOT_IDLE_FUEL + DELIVERY_FEE
BOOSTS_IDLE_FUNDING = ROOT_IDLE_ROUTE + ROOT_IDLE_REPLY_FUNDING
BOOSTS_PROVIDER_IDLE_FUNDING = _market_constant("BOOSTS_PROVIDER_IDLE_FUNDING")
BOOSTS_MEMBERSHIP_FUNDING = ROOT_LEVEL_TRANSITION_ROUTE + ROOT_FEE + CALLBACK_FEE
BOOSTS_VOTE_FUNDING = MINING_ROUTE + ROOT_REPLY_FUNDING + CALLBACK_FEE
ROOT_ELIGIBILITY_FUEL = _market_constant("ROOT_ELIGIBILITY_FUEL")
ROOT_ELIGIBILITY_ROUTE = ROOT_ELIGIBILITY_FUEL + DELIVERY_FEE
BOOK_ELIGIBILITY_SYNC_FUEL = _market_constant("BOOK_ELIGIBILITY_SYNC_FUEL")
BOOK_ELIGIBILITY_PAGE_FUEL = _market_constant("BOOK_ELIGIBILITY_PAGE_FUEL")
BOOK_ELIGIBILITY_PAGE_ROUTE = BOOK_ELIGIBILITY_PAGE_FUEL + DELIVERY_FEE
BOOK_ELIGIBILITY_PAGE_FUNDING = ROOT_REPLY + BOOK_ELIGIBILITY_PAGE_ROUTE
ELIGIBILITY_PAGE = _market_constant("ELIGIBILITY_PAGE")
MAX_ELIGIBILITY_PAGES = _market_constant("MAX_ELIGIBILITY_PAGES")
# Every user call to a Book attaches this on top of the value it carries.
BOOK_FEE = CALL_FEE
STREAM_FUND_FUEL = 2 * FEE_UNIT
STREAM_FUND_ROUTE = STREAM_FUND_FUEL + DELIVERY_FEE
STREAM_FUND_RETURN_FUNDING = PAYOUT_FEE
BOOK_NEXT_NATIVE = STREAM_FUND_ROUTE + STREAM_FUND_RETURN_FUNDING
BOOK_ORDER_NATIVE = ROUTE
BOOK_SELL_NATIVE = 3 * ROUTE
BOOK_WITHDRAW_NATIVE = 2 * ROUTE
BOOK_RECLAIM_NATIVE = 2 * PAYOUT_FEE
BOOK_ELIGIBILITY_NATIVE = ROOT_ELIGIBILITY_ROUTE
BOOK_NATIVE_FUNDING = {
    "market.sell": BOOK_SELL_NATIVE, "market.withdraw": BOOK_WITHDRAW_NATIVE,
    "market.order": BOOK_ORDER_NATIVE, "market.next": BOOK_NEXT_NATIVE,
    "market.reclaim": BOOK_RECLAIM_NATIVE, "book.eligibility_sync": BOOK_ELIGIBILITY_NATIVE,
}
BOOK_CHARGED = tuple(BOOK_NATIVE_FUNDING)


def book_call_funding(method):
    for name in BOOK_CHARGED:
        if method in (name, method_id(name)):
            return BOOK_FEE + BOOK_NATIVE_FUNDING[name]
    return 0


def eligibility_page_count(window_count):
    """The current Root list always sends a terminal page, even if empty."""
    if type(window_count) is not int or not 0 <= window_count <= ELIGIBILITY_PAGE * MAX_ELIGIBILITY_PAGES:
        raise ValueError("eligibility window count exceeds the bounded page limit")
    return max(1, (window_count + ELIGIBILITY_PAGE - 1) // ELIGIBILITY_PAGE)


def eligibility_prepaid_pages(forwarded):
    """Validate the exact bounded number of whole prepaid pages."""
    if type(forwarded) is not int or forwarded < 0:
        raise ValueError("invalid eligibility page funding")
    pages, remainder = divmod(forwarded, BOOK_ELIGIBILITY_PAGE_FUNDING)
    if remainder or not 1 <= pages <= MAX_ELIGIBILITY_PAGES:
        raise ValueError("eligibility funding must cover whole bounded pages")
    return pages


def eligibility_sync_quote(window_count):
    """Quote exact whole-page forwarding and separate Book overhead/FUEL.

    Pass ``page_funding`` to ``call_paid('book.eligibility_sync', ...)``;
    it adds ``book_overhead`` once. The receiver FUEL reserve is a separate
    signed-message parameter, not part of the attached SHELL value. If Root's
    list grows before execution, callers may need to requote; this page bound
    is native framing, not qualification of maximum-state execution cost.
    """
    pages = eligibility_page_count(window_count)
    page_funding = pages * BOOK_ELIGIBILITY_PAGE_FUNDING
    book_overhead = book_call_funding("book.eligibility_sync")
    return dict(page_count=pages, page_funding=page_funding, book_overhead=book_overhead,
                total=page_funding + book_overhead, receiver_fuel=BOOK_ELIGIBILITY_SYNC_FUEL)


VERIFIER_FEE = CALL_FEE
VERIFIER_REPLY_FUEL = _market_constant("VERIFIER_REPLY_FUEL")
VERIFIER_REPLY_ROUTE = VERIFIER_REPLY_FUEL + DELIVERY_FEE
VERIFIER_DEPLOY_RESULT_FUEL = _market_constant("VERIFIER_DEPLOY_RESULT_FUEL")
VERIFIER_DEPLOY_RESULT_ROUTE = VERIFIER_DEPLOY_RESULT_FUEL + DELIVERY_FEE
VERIFIER_NOTIFY_FUEL = _market_constant("VERIFIER_NOTIFY_FUEL")
VERIFIER_NOTIFY_FUNDING = VERIFIER_NOTIFY_FUEL + DELIVERY_FEE + CALLBACK_FEE
MINER_ORDER_INDEXED_NOTIFY_FUEL = _market_constant("MINER_ORDER_INDEXED_NOTIFY_FUEL")
MINER_ORDER_INDEXED_NOTIFY_FUNDING = MINER_ORDER_INDEXED_NOTIFY_FUEL + DELIVERY_FEE + CALLBACK_FEE
CODE_STORE_DAUGHTER_FORWARD_FUNDING = VERIFIER_NOTIFY_FUNDING
VERIFIER_DELIVERY_CHAIN_FUNDING = VERIFIER_NOTIFY_FUNDING + CODE_STORE_DAUGHTER_FORWARD_FUNDING
VERIFIER_CACHE_HEADER_BYTES = _market_constant("VERIFIER_CACHE_HEADER_BYTES")
VERIFIER_CHARGED = ("tee.challenge", "tee.verify", "tee.deploy_answer_v2")


# The fixed minimum for storing verified collateral is 100 SHELL, including CALL_FEE.
# The standard client attaches that amount. An active cache hit requires only CALL_FEE.
VERIFIER_PREPARE_VALUE = _market_constant("VERIFIER_PREPARE_VALUE")


# Nitro deployment phases have different actual effects. A caller chooses the
# phase from the intended signed operation; no default quote hides a larger
# delivery chain and the native reserve is distinct from the existing tariff.
VERIFIER_DEPLOY_NATIVE_FUNDING = {
    "result": VERIFIER_DEPLOY_RESULT_ROUTE,
    "fresh_delivery": VERIFIER_DEPLOY_RESULT_ROUTE + VERIFIER_DELIVERY_CHAIN_FUNDING,
    "relay_delivery": VERIFIER_DELIVERY_CHAIN_FUNDING,
    "disposal_notify": VERIFIER_NOTIFY_FUNDING,
    "no_output": 0,
}


def call_paid(method, value, *, phase=None, report_funding=None):
    """Attach the disclosed tariff plus the caller's separate native funding.

    ``tee.deploy_answer_v2`` requires an explicit phase from
    ``VERIFIER_DEPLOY_NATIVE_FUNDING``. Verification defaults to the successful
    reply quote; an intentional no-output case can use phase='no_output'.
    Stream invoice/refusal carries no report attachment: the deal funds it.
    These are gross reservations, not promises of a generic reserve rebate.
    """
    def named(names):
        return method in names or method in [method_id(n) for n in names]

    if named(("tee.deploy_answer",)):
        raise ValueError("retired deployment answer; use tee.deploy_answer_v2")
    if phase is not None and not named(("tee.verify", "tee.deploy_answer_v2")):
        raise ValueError("unexpected verifier phase")
    if report_funding is not None and not named(("stream.invoice", "stream.refusal")):
        raise ValueError("unexpected Stream report funding")
    if named(BOOK_CHARGED):
        if named(("book.eligibility_sync",)):
            forwarded = value.get(SHELL, 0) if isinstance(value, dict) else value
            eligibility_prepaid_pages(forwarded)
        fee = book_call_funding(method)
    elif named(("tee.challenge",)):
        fee = VERIFIER_FEE
    elif named(("tee.verify",)):
        if phase not in (None, "result", "no_output"):
            raise ValueError("invalid verification phase")
        fee = VERIFIER_FEE + (0 if phase == "no_output" else VERIFIER_REPLY_ROUTE)
    elif named(("tee.deploy_answer_v2",)):
        if phase not in VERIFIER_DEPLOY_NATIVE_FUNDING:
            raise ValueError("tee.deploy_answer_v2 requires a known phase")
        fee = VERIFIER_FEE + VERIFIER_DEPLOY_NATIVE_FUNDING[phase]
    elif named(("tee.prepare_collateral",)):
        fee = VERIFIER_PREPARE_VALUE
    elif named(("stream.invoice", "stream.refusal")):
        if report_funding is not None and (type(report_funding) is not int or report_funding != 0):
            raise ValueError("Stream reports are funded by the deal, not the caller")
        # Do not silently convert a legacy invoice attachment into principal.
        if (any(value.values()) if isinstance(value, dict) else value):
            raise ValueError("Stream invoice/refusal carries no currency")
        return value
    else:
        return value
    if not fee:
        return value
    if isinstance(value, dict) or value is None:
        value = dict(value or {})
        value[SHELL] = value.get(SHELL, 0) + fee
        return value
    return value + fee
MINING_EPOCH_S = 300
BOOSTS_EPOCH_RENT = BOOSTS_RENT_BYTES * MINING_EPOCH_S
# The existing 0.03 SHELL work tariff is unchanged. The seller wallet also
# attaches the separate native work/claim reserve. The Stream sends no value.
BOOSTS_ROOT_FUNDING = _market_constant("BOOSTS_ROOT_FUNDING")
BOOSTS_PAID_ATTACHMENT = BOOSTS_ROOT_FUNDING + ROOT_GET_TAP_ROUTE
STREAM_DEPLOY_FUEL = FEE_UNIT
STREAM_DEPLOY_ROUTE = STREAM_DEPLOY_FUEL + DELIVERY_FEE
STREAM_OPENING_ROUTES = 2 * ROUTE
BOOK_ENDED_FUEL = 2 * FEE_UNIT
BOOK_ENDED_ROUTE = BOOK_ENDED_FUEL + DELIVERY_FEE
STREAM_REPORT_COST = ROUTE
# Work delivery is paid by the deal only for this cross-DApp report route;
# the seller wallet funds its Boosts operation from its own balance.
WORK_DELIVERY_COST = STREAM_REPORT_COST
STREAM_TERMINAL_ROUTES = STREAM_REPORT_COST + 2 * ROUTE + BOOK_ENDED_ROUTE  # work, two notices, market.ended
BOOSTS_EPOCH_PORTIONS = 1_024
BOOSTS_MAX_PORTIONS = 2 * BOOSTS_EPOCH_PORTIONS


def boosts_rate(w):
    """SHELL base units per second paid to Boosts from a decoded wallet state.

    Count the fixed state, held portions by reward epoch, the purchase receipt
    bound and the migration suffix for opted-in wallets.
    """
    held = min(sum(w["boosts_portions"]), BOOSTS_MAX_PORTIONS)
    receipts = w["boosts_purchase_receipts"]
    migration_bytes = BOOSTS_MIGRATION_RENT_BYTES * w["migrate_boosts"]
    return BOOSTS_RENT_BYTES + BOOSTS_PORTION_BYTES * held + BOOSTS_RECEIPT_BYTES * receipts + migration_bytes


def boosts_top_up(before, after, now):
    """Accrued rent at the pre-operation rate, through the wallet's paid time.
    A delivery changes the rate only for subsequent rent intervals."""
    seconds = max(0, min(now, after["boosts_at"]) - before["boosts_at"])
    return boosts_rate(before) * seconds
DEAL_NETWORK_FEE = (INIT_FEE + CALLBACK_FEE + STREAM_DEPLOY_ROUTE + STREAM_OPENING_ROUTES
                    + RENT_FEE + PAYOUT_FEE + STREAM_TERMINAL_ROUTES)
OFFER_DEAL_FEE = DEAL_NETWORK_FEE
REQUEST_NETWORK_FEE = PAYOUT_FEE
# K1: `ids`, eleven raw package ids in this order.
PACKAGE_NAMES = ("book", "boosts", "code_store", "order", "mining_root", "parameters", "nitro", "snp", "tdx",
                 "wallet", "mamaboard_catalog")
IDS_LEN = len(PACKAGE_NAMES) * 32
LEGACY_SHARED_LEN = 32 + IDS_LEN
CONFIGURED_INIT_LEN = IDS_LEN + 36
SHARED_LEN = LEGACY_SHARED_LEN + 32
CATALOG_SALT = b"mamaboard_catalog"


def self_test():
    """BLAKE3 against the official vectors that crates/tee-market-api also checks."""
    vectors = {1024: "42214739f095a406f3fc83deb889744a", 1025: "d00278ae47eb27b34faecf67b4fe263f",
               2048: "e776b6028c7cd22a4d0ba182a8bf6220", 3072: "b98cb0ff3623be03326b373de6b90952"}
    for n, h in vectors.items():
        assert blake3(bytes(i % 251 for i in range(n))).hex()[:32] == h, n
    assert blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert FEE_UNIT == 1_000_000_000
    assert (INIT_FEE, CALLBACK_FEE, DELIVERY_FEE) == (10_000_000_000, 1_000_000_000, 1_000_000_000)
    assert (WALLET_SIMPLE_RECEIVE_FUEL, WALLET_SIMPLE_RECEIVE_ROUTE) == (400_000_000, 1_400_000_000)
    assert (VERIFIER_REPLY_FUEL, VERIFIER_REPLY_ROUTE) == (6_700_000_000, 7_700_000_000)
    assert (VERIFIER_DEPLOY_RESULT_FUEL, VERIFIER_DEPLOY_RESULT_ROUTE) == (1_500_000_000, 2_500_000_000)
    assert (FUEL, CLIENT_ROUTE, WALLET_RECEIVER_FUEL, ROUTE) == (2_000_000_000, 3_000_000_000, 1_000_000_000, 2_000_000_000)
    assert (BOOSTS_INIT_FUEL, BOOSTS_INIT_ROUTE, BOOSTS_DEPLOY_FUNDING, WALLET_BOOSTS_FUNDING) == (1_000_000_000, 2_000_000_000, 26_000_000_000, 28_000_000_000)
    assert (ROOT_GET_TAP_FUEL, ROOT_GET_TAP_ROUTE, MINER_ORDER_RECEIVE_FUEL) == (1_500_000_000, 2_500_000_000, 1_000_000_000)
    assert (BOOSTS_PAID_FUEL, BOOSTS_CREDIT_FUEL, BOOSTS_NACKL_FUEL) == (1_600_000_000, 1_600_000_000, 1_500_000_000)
    assert (ROOT_CREDIT_REPLY_FUNDING, ROOT_IDLE_REPLY_FUNDING) == (2_510_000_000, 2_610_000_000)
    assert root_claim_funding(1, 1) == 7_910_000_000
    assert METHOD["tee.challenge"] == 0xcef10dac7179c6b2
    assert METHOD["tee.verify"] == 0x62358d14c7b359ea
    assert call_status(0, {"raw_executor_output": "0000000000000000"}) == 0
    assert call_status(2, {"error": "execution_failed", "status_code": 1001}) == 1001
    for exit_code, result in ((0, {"raw_executor_output": "00000000e9030000"}),
                              (2, {"error": "execution_failed", "status_code": 54}),
                              (2, {"error": "other", "status_code": 1001})):
        try:
            call_status(exit_code, result)
        except AssertionError:
            pass
        else:
            raise AssertionError("incorrect stand call envelope accepted")
    # B11: next carries exactly the requested stream address, without K1 inputs.
    stream = "11" * 32 + ":" + "22" * 32
    wire = next_args(stream)
    assert wire == abi_bytes(bytes.fromhex("11" * 32 + "22" * 32))
    assert len(wire) == 4 + 64
    offer = dict(seller_wallet="33" * 32 + ":" + "44" * 32,
                 registration=dict(miner_pubkey="55" * 32, tls_spki_sha256="66" * 32),
                 rates=dict(one_row(4, 1, 6, 2048, write_short=5, write_long=8), cache_short_s=300, cache_long_s=3600),
                 provider="https://a.bc/v1",
                 slot_backing=(1 << 120) + 123)
    offer["rates"]["rows"].append(dict(up_to=4096, input=8, cached=2, write_short=10, write_long=16, output=12))
    money = (1 << 120) + 123
    encoded = terms("model", "11" * 32 + ":" + "22" * 32,
                    bytes([7]) * 32, offer, money)
    assert len(encoded) == TERMS_LEN + 184 + 1 + len(offer["provider"]) and encoded[-16:] == u(money, 16)
    assert encoded[-36:] == (50).to_bytes(4, "little") + money.to_bytes(16, "little") + money.to_bytes(16, "little")
    assert TERMS_LEN == 452 and STREAM_STATE_BYTES == 707
    assert STREAM_RENT_RESERVE_S == 4_800 and SELLER_TIMEOUT_S == 1_200
    assert rent_fee() == (1_441 + MINUTE_STREAM_STATE_BYTES) * 4_800 and deal_network_fee() == DEAL_NETWORK_FEE
    reader = Reader(encoded)
    decoded = _terms(reader)
    reader.end()
    assert decoded["deal_money"] == money and decoded["seller"]["provider"] == offer["provider"]
    assert rates(decoded["seller"]["rates"]) == rates(offer["rates"])
    assert (amount(offer["rates"], 2048, 0, 0), amount(offer["rates"], 2_000_000, 0, 0)) == (0, 16)
    assert amount(one_row(5, 1, 9, 9, 6, 7), 10_000_000, 1_000_000, 3_000_000, 2_000_000, 4_000_000) == 1 + 12 + 28 + 15 + 27
    # The worst split of the context may lie in any row.
    assert reserve(one_row(2_000_000, 0, 1_000_000, 4096)) == 2_000_000
    assert reserve(one_row(1_000_000, 0, 3_000_000, 4096), 96) == 3_000_000
    two = one_row(1_000_000, 0, 3_000_000, 1000)
    two["rows"].append(dict(two["rows"][0], up_to=4096, input=2_000_000))
    assert (reserve(two), reserve(two, 96)) == (3_000_000, 3_000_000)
    reclaim = reclaim_args(0x0102030405060708, encoded)
    assert len(reclaim) == 4 + 8 + len(encoded) + 3
    assert reclaim[4:12] == bytes.fromhex("0807060504030201")
    at = TERMS_RATES_OFFSET + 184
    assert reclaim[12 + at:16 + at] == u(len(offer["provider"]), 4)
    try:
        reclaim_args(1, encoded[:at + 8] + u(1, 8) + encoded[at + 8:])
    except (AssertionError, ValueError):
        pass
    else:
        raise AssertionError("extra bytes in stream terms accepted")
    settlement_row = u(17, 8) + bytes.fromhex("00000003000000040100c80002000000000001000400000002")
    # G12, S2, B6: count, order, mixed-endian rows and actual upper bound.
    other = u(2, 8) + settlement_row[8:]
    assert invoice_list([settlement_row, other]) == b"\x02\0" + settlement_row + other
    maximum = [u(n + 1, 8) + settlement_row[8:] for n in range(INVOICE_ROWS)]
    assert len(invoice_list(maximum)) == 2 + 33 * INVOICE_ROWS
    for invalid in ([], maximum + [settlement_row], [other[:-1]]):
        try:
            invoice_list(invalid)
        except AssertionError:
            continue
        raise AssertionError("invalid invoice framing")
    # #342: fixed cross-language signature domains and exact Stream framing.
    class InvoiceSigner:
        def sign(self, digest):
            self.digest = digest
            return b"\x04" * 64

    vector_rows = [bytes.fromhex(
        "0200000000000000000005060000070801090a00050000000000a2000100000010000200000020000300000030000400000304"),
        bytes.fromhex("01000000000000000000002d0000002e0301f70000")]
    vector_stream = "ab" * 32 + ":" + "ab" * 32
    signer = InvoiceSigner()
    for vector, expected_ordinary, expected_last in (
        (vector_rows,
         "a29fc813a1e0f382abbf9fa7a25f7cb6d0d830d097240fdadecebceb0d9ec30b",
         "2a5d79b5c0856cca153a0d2da2c49467fcd21a1a6bba42dffb9cfef67e8c72f9"),
        ([],
         "12901f41187ffd23f39eeebffe16724d0f1c59da6e034cdb90f132ef3013ffcb",
         "81e2663ad877439b7ba8bfc553bae2e3352366a442c11c521fbd36346cbe97ae"),
    ):
        exact = bytes(113) + len(vector).to_bytes(2, "little") + b"".join(vector) + b"\x04" * 64
        assert invoice(vector_stream, bytes([0xcd]) * 32, vector, signer) == len(exact).to_bytes(4, "little") + exact
        assert signer.digest.hex() == expected_ordinary
        assert invoice(vector_stream, bytes([0xcd]) * 32, vector, signer, last=True) == (len(exact) + 1).to_bytes(4, "little") + exact + b"\x01"
        assert signer.digest.hex() == expected_last
    settlement_list = invoice_list([settlement_row])
    settlement_rates = one_row(3_000_000, 750_000, 12_000_000, 4096)
    settlement = closed_args(bytes([9]) * 32, 27, 50, [settlement_row], stream, settlement_rates)
    assert settlement == abi_bytes(bytes([9]) * 32 + u(27, 16) + u(50, 4)
                                  + settlement_list + address(stream) + rates(settlement_rates) + bytes(32))
    assert len(settlement) == 296 and settlement[:4] == u(292, 4)
    assert REQUEST_NETWORK_FEE == PAYOUT_FEE
    assert close_args() == bytes(4)
    assert offer_rent(300) == 457_800
    assert offer_rent(120) == 183_120
    assert offer_preimage("11" * 32 + ":" + "11" * 32, b"\x22" * 32,
                          dict(one_row(100, 25, 200, 4096, write_short=125, write_long=150), cache_short_s=300,
                               cache_long_s=3600), "https://a.bc/v1", 1_700_001_000, expires_at=4_102_444_800,
                          boost_previous_signed_at=1_700_000_000, boost_through=1_700_000_900, add_slots=3,
                          slot_backing=0x0102030405060708090A0B0C0D0E0F10).hex() == (
        b"tee-market/v5/offer\0".hex() + "11" * 64 + "22" * 32 + hashlib.sha256(b"").hexdigest() + "0005"
        + "000000000010000000000000000064" + "010000000010000000000000000019" + "02000000001000000000000000007d"
        + "030000000010000000000000000096" + "0400000000100000000000000000c8" + "0f" + b"https://a.bc/v1".hex() + "00000003"
        + "0102030405060708090a0b0c0d0e0f10" + "00000000f4865700" + "000000006553f100"
        + "000000006553f484" + "000000006553f4e8")
    # The K1 worked example: gosh 11 x 32, ids 01..0b x 32, key 22 x 32,
    # model_hash 33 x 32, flags 0, operator 44 x 32.
    example = b"".join(bytes([n]) * 32 for n in range(1, 12))
    assert blake3(example).hex().startswith("9d4768e8") and blake3(example).hex().endswith("4572")
    k = K1(bytes([0x11]) * 32, example)
    wallet = k.wallet(bytes([0x22]) * 32)
    for at, want in ((k.code_store(), "f31fec3d2c8d454e70cd28a6cb7b3e0f361135899c12cefac1d2b9c4d61e8c34"),
                     (k.verifier(SNP), "1ef8a6c5bcf067197214cc729cb8e7531ddb8f14985aea5c439748d4b6d7f69b"),
                     (k.parameters(), "fb9be6156f464607d06f75ba2c304630758306cc68fb555a842d80af29b2f380"),
                     (k.mining_root(), "a0bc8439f6b268f228365ca6dc8e20429cfe29f3f372da6bb037b9e84aad3f21"),
                     (k.order(bytes([0x44]) * 32), "604f50fc117e3dd68bac918c388972da69df242ea398eaf11abc21978a8e28cd"),
                     (k.book("model"), "15a64b36799d46717398a11f76bc1adcc5ed3396ca2ecc5e4546c96e2fd931e0"),
                     (wallet, "7c41f5fa96113fc3f70a3ff96239ab4545fb493bf19745dd0c295267c2c08f88"),
                     (k.boosts(wallet), "70a66f2900b116501ef5f8b09f4ab152694175adfc1fea5db80c42eebea46433")):
        assert at.split(":")[1] == want, (at, want)


def call_status(exit_code, result):
    """Read the status of an AVM stand call, including an execution_failed refusal."""
    if exit_code == 2:
        assert result.get("error") == "execution_failed", result
        status = result["status_code"]
        assert isinstance(status, int) and status >= 1000, result
    else:
        assert exit_code == 0, (exit_code, result)
        status = int.from_bytes(bytes.fromhex(result["raw_executor_output"])[4:8], "little")
        assert status == 0, result
    return status



def u(value, size):
    return int(value).to_bytes(size, "little")


def vec(items):
    items = list(items)
    return u(len(items), 4) + b"".join(items)


def data(raw):
    return u(len(raw), 4) + raw


def option(value):
    return b"\0" if value is None else b"\1" + value


def address(text):
    dapp, account = text.split(":")
    return bytes.fromhex(dapp) + bytes.fromhex(account)


def address_text(raw):
    return raw[:32].hex() + ":" + raw[32:64].hex()


def canonical_model_name(name):
    """K1: the market name of a model: its first 128 bytes, without a part of a character."""
    raw = name.encode() if isinstance(name, str) else name
    if isinstance(raw, bytes) and len(raw) > 128:
        raw = raw[:128].decode(errors="ignore").encode()
    if not isinstance(raw, bytes) or not raw or any(c < 33 or c > 126 for c in raw):
        raise ValueError("invalid canonical model name")
    return raw


def model_hash(name):
    return hashlib.sha256(canonical_model_name(name)).digest()


def read_model_name(r):
    padded = r.take(128)
    raw = canonical_model_name(bytes(padded).rstrip(b"\0"))
    return raw.decode("ascii")


PRICES = ("input", "cached", "write_short", "write_long", "output")


def one_row(input, cached, output, up_to, write_short=None, write_long=None):
    """Rates of one row; a cache write without its own price costs the input price."""
    return dict(cache_short_s=0, cache_long_s=0, rows=[dict(
        up_to=up_to, input=input, cached=cached, write_short=input if write_short is None else write_short,
        write_long=input if write_long is None else write_long, output=output)])


def rate_lines(p):
    if "lines" in p:
        return p["lines"]
    # Source-level fixture helper for expressing chat tiers. Only V5 is encoded.
    return [dict(kind=kind, size=0, variant=0, up_to=row["up_to"], price=row[name])
            for kind, name in enumerate(PRICES) for row in p["rows"]]


def rate_text(p):
    text = p.get("text", b"")
    return text.encode() if isinstance(text, str) else text


def rates(p):
    """V5 numeric rate keys; the signed digest binds the exact display text."""
    be = lambda v, n: int(v).to_bytes(n, "big")
    lines = rate_lines(p)
    digest=p.get("text_sha256", hashlib.sha256(rate_text(p)).digest())
    if isinstance(digest,str): digest=bytes.fromhex(digest)
    assert 1 <= len(lines) <= MAX_RATES_LINES and len(digest)==32
    return digest + be(len(lines),2) + b"".join(bytes([l["kind"],l["size"],l["variant"]])+be(l["up_to"],4)+be(l["price"],8) for l in lines)


def rate_unit(kind):
    return 0 if kind<=14 else 1 if kind<=16 else 2 if kind<=18 else 3 if kind<=20 else 4 if kind==21 else 5 if kind==22 else 6 if kind==23 else 7


def rate_input(kind):
    return kind in (0,1,2,3,6,7,8,9,10,11,16,18,20,21)


def rate_result(kind):
    return kind in (4,5,12,13,14,15,17,19,22,23)


def pricing_method(p):
    lines=rate_lines(p); paid=any(l["price"] for l in lines)
    active=[l for l in lines if l["price"] or not paid]
    result={rate_unit(l["kind"]) for l in active if rate_result(l["kind"])}
    if result:
        assert len(result)==1 or not paid
        return min(result)
    return min((rate_unit(l["kind"]) for l in active if rate_input(l["kind"])),default=7)


def rate_find(p,kind,size,variant,length):
    lines=rate_lines(p)
    for key in [(kind,size,variant),(kind,size,0),(kind,0,variant),(kind,0,0)]+([(0 if rate_input(kind) else 4,0,0)] if kind<=14 else []):
        matches=[(i,l) for i,l in enumerate(lines) if (l["kind"],l["size"],l["variant"])==key]
        if matches:return next(((i,l) for i,l in matches if length<=l["up_to"]),matches[-1])
    return None


def code(selected_code_id, package_id, wasm_hash, descriptor_hash):
    return selected_code_id + package_id + wasm_hash + descriptor_hash


def child_code(wasm_hash, descriptor_hash, package=None):
    """The deploy data of a child whose code hashes are constants of its parent's code (K1): package id
    BLAKE3("AVM_CODE_PACKAGE" || wasm_hash), selected code id BLAKE3("AVM_CODE_SELECTION" || package ||
    wasm_hash || descriptor_hash); deploy method 0. A later version has the `package` of the first one (K4)."""
    package = package or blake3(b"AVM_CODE_PACKAGE" + wasm_hash)
    return code(blake3(b"AVM_CODE_SELECTION" + package + wasm_hash + descriptor_hash), package, wasm_hash,
                descriptor_hash)


def code_literal(path, name):
    """The child code literal `NAME: [u8; 32] = k1::hex32("...")` of a parent's source (K1)."""
    import re
    found = re.search(name + r': \[u8; 32\] =\s*(?:crate::)?k1::hex32\(\s*"([0-9a-f]{64})"', open(path).read())
    assert found, (path, name)
    return bytes.fromhex(found.group(1))


def provider_eligibility_package():
    """The package of the provider admissions, which the contracts name in their code. It is not in the K1 package vector."""
    return code_literal(Path(__file__).resolve().parents[1] / "crates/tee-market-api/src/provider_admission.rs",
                        "PROVIDER_ELIGIBILITY_PACKAGE")


def ids(packages):
    """Pack the eleven K1 package ids."""
    return b"".join(packages[k] for k in PACKAGE_NAMES)


def ids_fields(raw):
    assert len(raw) == IDS_LEN
    names = PACKAGE_NAMES
    return {"packages": {n: raw[32 * i:32 * i + 32] for i, n in enumerate(names)}}


# K1 package names (specs/TEE_Market.md, K1) of the PACKAGE_NAMES of Ids.
K1_PACKAGE = dict(code_store="code_store", snp="tee_verifier_snp", tdx="tee_verifier_tdx", nitro="tee_verifier_nitro",
                  parameters="parameters", order="miner_order", book="book", wallet="wallet",
                  mining_root="mining_root", boosts="boosts", mamaboard_catalog="mamaboard_catalog")


def verifier_salt(platform):
    """K1 salt of a verifier contract, as contracts/tee-verifier derives it."""
    return b"tee.verifier." + PLATFORM_NAME[platform]


def account_id(package_id, owner_id, salt, init):
    return blake3(b"AVM_ACCOUNT_ID" + u(0, 2) + package_id + owner_id + u(len(salt), 2) + salt + blake3(init))


def event_fields(*fields):
    """The SDK's encoding of sorted (name, kind, value) event fields."""
    return u(len(fields), 2) + bytes(2) + b"".join(
        u(len(name), 2) + bytes([kind]) + u(len(value), 2) + name + value for name, kind, value in fields)


def abi_bytes(raw):
    return u(len(raw), 4) + raw


class K1:
    """Contract identities of K1, computed the way the contracts compute them:
    `gosh` the GOSH multisig's account id and DApp id, `ids` 352 bytes in a catalog deployment."""

    def __init__(self, gosh, ids_raw, stream_package=None, root_account=bytes(32)):
        assert len(root_account) == 32
        self.root_account = root_account
        self.gosh, self.ids = gosh, ids_raw
        self.packages = ids_fields(ids_raw)["packages"]
        self.boosts_package = self.packages["boosts"]
        # The stream's package follows from the code constants of the book's code.
        self.stream_package = stream_package

    @classmethod
    def from_shared_init(cls, gosh, init):
        if len(init) == IDS_LEN:
            return cls(gosh, init)
        assert len(init) == CONFIGURED_INIT_LEN and init[IDS_LEN:IDS_LEN+4] == b"ROOT" and any(init[IDS_LEN+4:])
        return cls(gosh, init[:IDS_LEN], root_account=init[IDS_LEN+4:])

    def _at(self, account):
        """An address in the GOSH DApp."""
        return self.gosh.hex() + ":" + account.hex()

    @staticmethod
    def _own_at(account):
        """An externally deployed account's own DApp address."""
        return account.hex() + ":" + account.hex()

    def multisig(self):
        return self._own_at(self.gosh)

    def init(self):
        """Init data of the K1 contracts that share the package tuple."""
        return self.ids + (b"ROOT" + self.root_account if any(self.root_account) else b"")

    def root_init(self):
        return self.ids

    code_store_init = shared_init = order_init = init

    def verifier_init(self, platform=None):
        return self.init()

    def wallet_init(self, key=None):
        return self.init()

    def wallet_deploy_body(self, code_ids, owner, nonce, migrate_boosts=False):
        """The external `wallet.init_multisig` deploy (K1): the envelope, then the sorted constructor fields."""
        wallet_id = multisig_wallet_identity(owner, nonce, migrate_boosts)
        fields = event_fields((b"deployment_nonce", 7, nonce), (b"migrate_boosts", 2, u(bool(migrate_boosts), 8)),
                              (b"wallet_owner", 8, owner))
        body = bytearray(envelope(code_ids, self.gosh, wallet_id, self.wallet_init()))
        body[284:286] = u(len(fields), 2)
        return bytes(body) + fields

    def module_preimage(self, domain, wallet_id, generation, digest):
        """What a module's key signs over SHA-256: domain, network, Wallet, its stable ID, key generation, digest."""
        return (b"tee.module." + domain + b".v2\0" + self.gosh + address(self.wallet(wallet_id)) + wallet_id
                + u(generation, 8) + digest)

    def book_init(self, model=None, flags=0):
        return self.init()

    def _gosh_account(self, package, salt, owner=None):
        return self._at(account_id(self.packages[package], owner or self.gosh, salt, self.init()))

    def shared(self):
        return self.gosh + self.ids + self.root_account

    def code_store(self):
        return self._gosh_account("code_store", b"code_store")

    def mining_root(self):
        return self._at(self.root_account) if any(self.root_account) else self._gosh_account("mining_root", b"mining_root")

    def provider_eligibility(self, provider_hash, provider_package):
        """One canonical authority per endpoint, shared across Books."""
        assert len(provider_hash)==len(provider_package)==32
        root=address(self.mining_root())
        return address_text(root[:32]+account_id(provider_package, root[32:],
                            b"mining.provider"+provider_hash, root+provider_hash))

    def parameters(self):
        return self._gosh_account("parameters", b"parameters")

    def mamaboard_catalog(self):
        return self._gosh_account("mamaboard_catalog", CATALOG_SALT)

    def order(self, operator=None):
        """The order contract of `operator` (an account id), by default the GOSH multisig's own."""
        return self._gosh_account("order", b"miner.order", operator)

    def verifier(self, platform):
        key = {TDX: "tdx", SNP: "snp", NITRO: "nitro"}[platform]
        return self._gosh_account(key, verifier_salt(platform))

    def wallet(self, key):
        return self._own_at(account_id(self.packages["wallet"], self.gosh, key, self.init()))

    def book_salt(self, model, flags=0):
        return b"market.book" + canonical_model_name(model) + int(flags).to_bytes(8, "big")

    def book(self, model, flags=0):
        return self._own_at(account_id(self.packages["book"], self.gosh, self.book_salt(model, flags), self.init()))

    def boosts_init(self, wallet=None):
        root = address(self.mining_root())
        return root + address(self.mamaboard_catalog())

    def boosts(self, wallet):
        w = address(wallet)
        return w[:32].hex() + ":" + account_id(self.boosts_package, w[32:], b"market.boosts",
                                                self.boosts_init()).hex()

    def stream_init(self, terms):
        assert len(stream_terms(terms)) == len(terms)
        return terms

    def stream(self, book, counter, terms):
        assert self.stream_package is not None, "K1(stream_package=...) for stream addresses"
        book_raw = address(book)
        return book_raw[:32].hex() + ":" + account_id(self.stream_package, book_raw[32:], u(counter, 8), self.stream_init(terms)).hex()

    def funded(self):
        return [self.verifier(SNP), self.verifier(TDX), self.verifier(NITRO), self.code_store(),
                self.mining_root(), self.parameters()]


def envelope(code_ids, owner_id, salt, init):
    env = bytearray(288)
    env[:4] = b"ACDP"
    env[8:136] = code_ids
    env[136:168] = owner_id
    env[168:200] = blake3(init)
    env[266:268] = u(len(salt), 2)
    env[268:272] = u(len(init), 4)
    return bytes(env) + salt + init


RECEIVE_BODY = b"\x02\x00\x00\x00{}"


def send_args(to, method, value, fuel, body):
    """wallet.send: value is {currency_id: amount}. The external call's argument: the CLI frames a declared
    bytes input itself (G12), so these are the raw SendArgs; `body` is the framed body of the sent method."""
    items = [u(c, 4) + u(a, 16) for c, a in sorted(value.items())]
    return address(to) + u(method, 8) + vec(items) + u(fuel, 16) + data(body)


def registration_placeholder():
    return bytes(32 + REGISTRATION_LEN)


def provider_bytes(provider):
    """T section 4: a canonical HTTPS endpoint of 1..255 ASCII bytes."""
    host = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*"
    if (len(provider) > 255
            or not re.fullmatch(rf"https://{host}(?::[1-9][0-9]{{0,4}})?(?:/[A-Za-z0-9._~-]+)*", provider)
            or any(segment in (".", "..") for segment in provider[8:].split("/")[1:])):
        raise ValueError(f"invalid provider endpoint {provider!r}")
    return provider.encode("ascii")


def provider_digest(provider):
    """G12: `withdraw` and `order` name an offer by u32le(32) and the endpoint's SHA-256."""
    return data(hashlib.sha256(provider_bytes(provider)).digest())


def offer_body(p, provider):
    return rates(p) + data(provider.encode("ascii")) + data(rate_text(p))


def offer_preimage(book, wallet_pubkey, p, provider, signed_at,
                   expires_at=None, boost_previous_signed_at=0, boost_through=0,
                   add_slots=0, slot_backing=0, protected=None):
    """G10; `protected` = (tee_profile_sha256, offer_evidence_sha256) signs the protected offer of Sandbox X6."""
    be = lambda v, n: int(v).to_bytes(n, "big")
    provider = provider_bytes(provider)
    if expires_at is None:
        raise ValueError("expires_at is required")
    domain = b"tee-market/v5/tee-offer\0" if protected else b"tee-market/v5/offer\0"
    return (domain + address(book) + wallet_pubkey + rates(p) + bytes([len(provider)]) + provider
            + be(add_slots, 4) + be(slot_backing, 16) + be(expires_at, 8)
            + be(boost_previous_signed_at, 8) + be(boost_through, 8) + be(signed_at, 8) + b"".join(protected or ()))


def extension(protected=None, covered=None, evidence=None):
    """Sandbox X11.1: version, mask and the fields of a protected offer, with the evidence of a sell, and of a
    covered order (authorization_id, expected_w1_nonce)."""
    if not protected and not covered:
        return b""
    out = bytes([1, bool(protected) | bool(covered) << 1]) + b"".join(protected or ())
    if evidence is not None:
        out += data(evidence)
    return out + (covered[0] + u(covered[1], 8) if covered else b"")


def sell(p, provider, signed_at, offer_sig, boost_previous_signed_at=0,
         boost_through=0, add_slots=1, slot_backing=0, expires_at=None, protected=None, evidence=None):
    if expires_at is None:
        raise ValueError("expires_at is required for v2 sell")
    suffix = (u(add_slots, 4) + u(slot_backing, 16) + u(expires_at, 8)
              + u(boost_previous_signed_at, 8) + u(boost_through, 8)
              + u(signed_at, 8) + offer_sig)
    return abi_bytes(registration_placeholder() + offer_body(p, provider) + suffix
                     + extension(protected, evidence=evidence))


def signed_sell(book, wallet_pubkey, p, provider, signed_at, sign, lifetime_s, backing, funds=0):
    slots = funds // backing
    expires_at = signed_at + lifetime_s
    pre = offer_preimage(book, wallet_pubkey, p, provider, signed_at,
                         expires_at=expires_at, add_slots=slots, slot_backing=backing)
    return sell(p, provider, signed_at, sign(pre),
                add_slots=slots, slot_backing=backing, expires_at=expires_at)


def withdraw(provider):
    return abi_bytes(provider_digest(provider))


def order(seller_wallet, provider, buyer_pubkey, p, buyer_box_pubkey=bytes([0xbc]) * 32,
          protected=None, covered=None):
    """market.order: the buyer's wallet is the sender (owner decision 24.11), so no wallet key."""
    return abi_bytes(address(seller_wallet) + provider_digest(provider)
                     + buyer_pubkey + buyer_box_pubkey + rates(p)
                     + extension(protected, covered))


def terms(model, buyer_wallet, buyer_pubkey, offer, deal_money, buyer_box_pubkey=bytes([0xbc]) * 32, commission_bp=50,
          handover_backing=None):
    """Pack S1 stream init terms from a stored offer."""
    r = offer["registration"]
    provider = provider_bytes(offer["provider"])
    if handover_backing is None:
        handover_backing = offer["slot_backing"]
    return (model_hash(model) + canonical_model_name(model).ljust(128, b"\0") + address(buyer_wallet) + buyer_pubkey + buyer_box_pubkey
            + address(offer["seller_wallet"]) + bytes.fromhex(r["miner_pubkey"])
            + bytes.fromhex(r["tls_spki_sha256"]) + rates(offer["rates"])
            + u(len(provider), 1) + provider + u(commission_bp, 4)
            + u(deal_money, 16) + u(handover_backing, 16))


def next_args(stream):
    """market.next: the requested stream address (B11), with no counter or terms."""
    return abi_bytes(address(stream))


def fund_args(payer):
    """stream.fund: the book names the payer; the stream checks it."""
    return abi_bytes(address(payer))


def invoice_row(n, cert):
    """Request number and exact variable TMU5 suffix, excluding signature."""
    assert len(cert)>=177 and cert[:4]==b"TMU5" and len(cert)==177+6*int.from_bytes(cert[111:113],"big")
    assert 0 < n <= 0xffffffffffffffff
    return u(n,8)+cert[100:-64]


# Follow the active contract bound even when the replay window is larger.
INVOICE_ROWS = int(re.search(r"pub const MAX_ROWS: usize = ([0-9_]+);",
                             (_market_api_src / "rates.rs").read_text())[1].replace("_", ""))


def _invoice_list(rows, allow_empty):
    assert (0 if allow_empty else 1) <= len(rows) <= INVOICE_ROWS
    assert all(len(row)>=21 and len(row)==21+6*int.from_bytes(row[19:21],"big") for row in rows)
    assert 2+sum(map(len,rows))+4+113+64+120 <=65536
    return u(len(rows), 2) + b"".join(rows)


def invoice_list(rows):
    """The signed nonempty count and ordered, exact G12 row bytes (Book reports)."""
    return _invoice_list(rows, allow_empty=False)


def _coverage_work(price_list, covered):
    if not covered:
        return 0
    kinds = {l["kind"] for l in rate_lines(price_list)}
    for k in range(15):
        if (0 if k in (0,1,2,3,6,7,8,9,10,11) else 4) in kinds:
            kinds.add(k)
    kinds.add(24)
    keys = sum(99 if k in (14,17,18,22) else 24 if k == 15 else 1 for k in kinds)
    ranges = sum(k-1 not in kinds for k in kinds)
    return 400_000 + 18_000*keys + 80_000*ranges


def _large_arithmetic_work(lines, rows):
    high_uses, widest = 0, 0
    for row in rows:
        n=int.from_bytes(row[19:21], "big")
        raw=0
        for i in range(n):
            at=21+6*i
            line=int.from_bytes(row[at:at+2], "big")
            count=int.from_bytes(row[at+2:at+6], "big")
            raw += (lines[line]["price"] if line < len(lines) else 0)*count
        if raw > (1<<64)-1:
            high_uses += n
            widest=max(widest,n)
    return 1000*high_uses+25000*widest


def _first_large_arithmetic_work(lines):
    maxima={}
    for l in lines:
        k=l["kind"],l["size"],l["variant"]
        maxima[k]=max(maxima.get(k,0),l["price"])
    return 26000*len(maxima) if sum(maxima.values())*((1<<32)-1)>(1<<64)-1 else 0


def invoice_report_fuel(row_count, total_usage, rate_line_count, distinct_rate_keys=None, coverage_work=0):
    """Measured Book receiver reserve, rounded once to whole SHELL."""
    if distinct_rate_keys is None:
        distinct_rate_keys=min(441,rate_line_count)
    if (any(type(n) is not int or n < 0 for n in (row_count,total_usage,rate_line_count,distinct_rate_keys,coverage_work))
            or row_count > INVOICE_ROWS or rate_line_count > MAX_RATES_LINES
            or distinct_rate_keys > min(441,rate_line_count) or (not row_count and total_usage)):
        raise ValueError("invalid Stream report counts")
    if not row_count:
        return 0
    bound=1_500_000+7_500*row_count+3_500*total_usage+1_800*rate_line_count+2_200*distinct_rate_keys+coverage_work
    return ((bound+999_999)//1_000_000)*FEE_UNIT


def invoice_report_funding(row_count,total_usage,rate_line_count,distinct_rate_keys=None,coverage_work=0):
    reserve=invoice_report_fuel(row_count,total_usage,rate_line_count,distinct_rate_keys,coverage_work)
    return reserve+DELIVERY_FEE if reserve else 0


def book_report_fuel(price_list, rows, *, covered=False):
    """Quote exact receiver reserve for a canonical encoded invoice list."""
    encoded = _invoice_list(rows, allow_empty=True)
    if rows and 4+32+16+4+len(encoded)+64+len(rates(price_list))+32>65536:
        raise ValueError("Stream invoice Book report exceeds body limit")
    lines=rate_lines(price_list)
    keys={(l["kind"],l["size"],l["variant"]) for l in lines}
    return invoice_report_fuel(len(rows),sum(int.from_bytes(row[19:21],"big") for row in rows),len(lines),len(keys),_coverage_work(price_list,covered)+_large_arithmetic_work(lines,rows))


def book_report_funding(price_list, rows, *, covered=False):
    reserve=book_report_fuel(price_list,rows,covered=covered)
    return reserve+DELIVERY_FEE if reserve else 0


def stream_invoice_report_funding(rows,price_list,*,covered=False):
    return book_report_funding(price_list,rows,covered=covered)


def stream_message_report_funding(method, body, price_list, *, covered=False):
    """Quote a canonical already-encoded #13 invoice or #14 rejection."""
    if len(body) < 4 or int.from_bytes(body[:4], "little") != len(body) - 4:
        raise ValueError("invalid Stream ABI frame")
    if method in ("stream.invoice", METHOD["stream.invoice"]):
        start = 4 + REGISTRATION_LEN
        if len(body) < start + 2 + 64:
            raise ValueError("invalid Stream invoice")
        count = int.from_bytes(body[start:start + 2], "little")
        if count > INVOICE_ROWS:
            raise ValueError("invalid Stream invoice count")
        at, rows = start + 2, []
        for _ in range(count):
            if len(body) < at + 21:
                raise ValueError("truncated Stream invoice row")
            end = at + 21 + 6 * int.from_bytes(body[at + 19:at + 21], "big")
            if len(body) < end:
                raise ValueError("truncated Stream invoice usage")
            rows.append(body[at:end])
            at = end
        suffix = body[at:]
        if len(suffix) != 64 and not (len(suffix) == 65 and suffix[-1] == 1):
            raise ValueError("invalid Stream invoice suffix")
    elif method in ("stream.refusal", METHOD["stream.refusal"]):
        if len(body) < 4 + 8 + 177:
            raise ValueError("invalid Stream refusal")
        rows = [invoice_row(int.from_bytes(body[4:12], "little"), body[12:])]
    else:
        raise ValueError("not a Stream invoice/refusal")
    return stream_invoice_report_funding(rows, price_list, covered=covered)


def closed_args(report_hash, amount, commission_bp, rows, seller_wallet, deal_rates, provider_id=bytes(32)):
    """Aggregate market.closed: hash of #13/#14, total payment, commission
    basis points, exact list, seller wallet and frozen terms."""
    assert len(report_hash) == len(provider_id) == 32
    return abi_bytes(report_hash + u(amount, 16) + u(commission_bp, 4) + invoice_list(rows)
                     + address(seller_wallet) + rates(deal_rates) + provider_id)


def paid_args(model, totals, provider_id, flags=0, *, minutes=None, covered_through=None):
    """Old wallet proof prefix, optionally exact native minute packet suffix."""
    assert 0<=flags<=7 and len(totals)==68 and len(provider_id)==32
    raw = model_hash(model) + canonical_model_name(model).ljust(128,b"\0") + u(flags,8) + totals + provider_id
    if minutes is not None:
        assert len(minutes)==320 and covered_through is not None
        _validate_minute_packet(totals, bytes(minutes), covered_through)
        raw += b"M" + u(covered_through,4) + minutes
    else:
        assert covered_through is None
    return abi_bytes(raw)


def _read_mining_totals(r, *, epoch=False):
    totals = {"epoch": r.num(4)} if epoch else {}
    totals.update(input=r.num(8), cached=r.num(8), output=r.num(8),
                  amount=r.num(16), commission=r.num(16), paid_n=r.num(4), refused_n=r.num(4))
    return totals


def _validate_minute_packet(totals, minutes, covered_through=None):
    r = Reader(totals)
    original = _read_mining_totals(r, epoch=True)
    r.end()
    r = Reader(minutes)
    buckets = [_read_mining_totals(r) for _ in range(5)]
    r.end()
    for key in buckets[0]:
        assert sum(b[key] for b in buckets) == original[key], "minute total mismatch"
    if covered_through is not None:
        start = original["epoch"] * 300
        for i,b in enumerate(buckets):
            assert not any(b.values()) or covered_through >= start + i*60, "future minute"
    return buckets


def decode_paid_packet(body, *, boosts=False):
    """Old and minute-extended wallet.paid / boosts.paid wire formats."""
    r = Reader(body)
    raw = r.data()
    r.end()
    r = Reader(raw)
    if boosts:
        report = {"stream":r.address(), "model_hash":r.take(32).hex(), "wallet_key":r.take(32).hex()}
    else:
        report = {"model_hash":r.take(32).hex(), "model_name":r.take(128).rstrip(b"\0"), "flags":r.num(8)}
        assert report["flags"]<=7
        assert model_hash(report["model_name"]).hex()==report["model_hash"]
    totals = r.take(68)
    report["totals"] = _read_mining_totals(Reader(totals), epoch=True)
    report["provider_id"] = r.take(32).hex()
    if r.pos != len(raw):
        assert r.take(1)==b"M"
        report["covered_through"] = r.num(4)
        report["minute_buckets"] = _validate_minute_packet(totals, r.take(320), report["covered_through"])
    r.end()
    return report


def ended_args(handover, seller_wallet):
    """market.ended: numeric handover flag and seller wallet."""
    if handover not in (0, 1, False, True):
        raise ValueError("handover must be 0 or 1")
    return abi_bytes(u(int(handover), 1) + address(seller_wallet))


def reclaim_args(counter, term_bytes):
    assert len(stream_terms(term_bytes)) == len(term_bytes)
    offset = _provider_offset(term_bytes)
    return abi_bytes(u(counter, 8) + term_bytes[:offset] + u(term_bytes[offset], 4) + term_bytes[offset + 1:])


def invoice(stream, model_hash, rows, signer, *, last=False):
    """Fresh Stream #13; preserve ordinary G4 wire, allow empty heartbeat/final.

    W4 replaces registration. A final invoice uses its own signing domain and
    one trailing byte 1; an ordinary invoice has no trailing marker.
    """
    assert isinstance(last, bool)
    assert len(model_hash) == 32
    encoded = _invoice_list(rows, allow_empty=True)
    domain = b"tee-market/v1/invoice-last\0" if last else b"tee-market/v1/invoice\0"
    digest = hashlib.sha256(domain + address(stream) + model_hash + encoded).digest()
    signature = signer.sign(digest)
    assert len(signature) == 64
    return abi_bytes(bytes(REGISTRATION_LEN) + encoded + signature + (b"\x01" if last else b""))


def invoice_certificate(stream, n, cert, signer, *, last=False):
    """Fixture convenience: build the list from one authentic TMU5 usage."""
    assert cert[36:68] == context(stream, n)
    return invoice(stream, cert[68:100], [invoice_row(n, cert)], signer, last=last)


def close_args():
    """stream.close: the canonical empty ABI bytes argument."""
    return abi_bytes(b"")


def stream_close_shortfall(state, usable_balance, now):
    """Quote only missing native SHELL for an ordinary close, before attachment.

    ``usable_balance`` must be the current native balance after rent, not sales
    principal or a stale estimate. Caller authority and timeout are still
    checked by Stream. A nonfinal request in the same epoch sends no report.
    """
    if type(usable_balance) is not int or usable_balance < 0 or type(now) is not int or now < 0:
        raise ValueError("invalid close balance/time")
    if not isinstance(state,dict): state=decode_stream(state)
    if state.get("role")!="deal" or state.get("done"):
        raise ValueError("not an open deal")
    final=now > state["last_activity"] + SELLER_TIMEOUT_S
    paid=bool(state["epoch"]["paid_n"] and state["epoch"]["amount"])
    due=paid and (final or state["epoch"]["epoch"] != min(now//MINING_EPOCH_S,(1<<32)-1))
    required=(BOOK_ENDED_ROUTE+2*ROUTE if final else 0)+(ROUTE if due else 0)
    return max(0,required-usable_balance)


def refusal(n, cert):
    return abi_bytes(u(n, 8) + cert)


def context(stream, n):
    return hashlib.sha256(b"tee-market/v1/context\0" + address(stream) + int(n).to_bytes(8, "big")).digest()


def tmu5(miner_pubkey,stream,n,model,status,usage,first_ms=150,gen_ms=2000,code=200):
    be=lambda x,n:int(x).to_bytes(n,"big")
    return (b"TMU5"+miner_pubkey+context(stream,n)+model+be(first_ms,4)+be(gen_ms,4)+bytes([status])+be(code,2)
            +be(len(usage),2)+b"".join(be(index,2)+be(count,4) for index,count in usage))


def tmu4(miner_pubkey, stream, n, model, status, inp, out, cached, first_ms=150, gen_ms=2000, code=200,
         write_short=0, write_long=0, *, price_list=None):
    """Chat fixture convenience; emits only the version-five preimage."""
    usage=[]
    for kind,count in enumerate((inp-cached-write_short-write_long,cached,write_short,write_long,out)):
        if count:
            index=kind if price_list is None else rate_find(price_list,kind,0,0,inp)[0]
            usage.append((index,count))
    return tmu5(miner_pubkey,stream,n,model,status,usage,first_ms,gen_ms,code)


def add_args(snapshot, module_release, miner_releases, csp_ids=b"", adapters=()):
    """module_release: (release_id, measurements); miner_releases: [(platform, release_id, measurements)];
    adapters: the X27 adapter digests of the serving module."""
    module = module_release[0] + data(module_release[1])
    miners = [bytes([p]) + r + data(meas) for p, r, meas in miner_releases]
    return abi_bytes(snapshot + module + vec(miners) + data(csp_ids) + vec(list(adapters)))


class Reader:
    def __init__(self, raw):
        self.raw, self.pos = raw, 0

    def take(self, n):
        out = self.raw[self.pos:self.pos + n]
        assert len(out) == n, "truncated"
        self.pos += n
        return out

    def num(self, n):
        return int.from_bytes(self.take(n), "little")

    def option(self, read):
        return read() if self.num(1) else None

    def vec(self, read):
        return [read() for _ in range(self.num(4))]

    def data(self):
        return self.take(self.num(4))

    def address(self):
        return address_text(self.take(64))

    def end(self):
        assert self.pos == len(self.raw), "trailing bytes"


def read_rates(r):
    be=lambda n:int.from_bytes(r.take(n),"big")
    digest=r.take(32); count=be(2)
    assert 1<=count<=MAX_RATES_LINES,"invalid rates"
    lines=[dict(kind=be(1),size=be(1),variant=be(1),up_to=be(4),price=be(8)) for _ in range(count)]
    def key(l):return l["kind"],l["size"],l["variant"],l["up_to"]
    assert all(0<=l["kind"]<=25 and (l["size"]<=8 and l["variant"]<=10 if l["kind"] in (14,17,18,22) else l["size"]<=5 and l["variant"]<=3 if l["kind"]==15 else l["size"]==l["variant"]==0) for l in lines)
    assert all(key(a)<key(b) for a,b in zip(lines,lines[1:])),"invalid rate order"
    assert 4+148+2+21+6*len({key(l)[:3] for l in lines})+34+15*count<=65536,"one row cannot fit report"
    by_key={(l["kind"],l["up_to"]):l["price"] for l in lines if l["size"]==l["variant"]==0}
    assert all(l["kind"]!=1 or l["price"]<=by_key.get((0,l["up_to"]),l["price"]) for l in lines)
    return dict(text_sha256=digest,lines=lines)


def _provider_offset(raw):
    """S1: the provider length byte follows the rates."""
    reader = Reader(raw[TERMS_RATES_OFFSET:])
    read_rates(reader)
    return TERMS_RATES_OFFSET + reader.pos


def _registration(r):
    return {"miner_pubkey": r.take(32).hex(), "tls_spki_sha256": r.take(32).hex(), "platform": r.num(1),
            "release_id": r.take(32).hex(), "issued_at": r.num(8), "expires_at": r.num(8)}


def _market_values(r):
    return {"offer_lifetime_s": r.num(4), "invoice_s": r.num(4),
            "book_keep": r.num(8), "top_up": r.num(8), "commission_bp": r.num(4), "referral_bp": r.num(4)}


def stream_terms(raw, *, state=False):
    """Extract exact S1 init bytes, including the versioned extension.

    State keeps that extension after the request window, rather than after
    the ordinary terms. Callers must identify state explicitly.
    """
    offset = _provider_offset(raw)
    assert offset < len(raw)
    length = raw[offset]
    base = TERMS_LEN + offset - TERMS_RATES_OFFSET + 1 + length
    assert 1 <= length <= 255 and len(raw) >= base
    provider_bytes(raw[offset + 1:offset + 1 + length].decode("ascii"))
    if state:
        decoded=decode_stream(bytes([ROLE_STREAM]) + raw)
        if "minute_buckets" in decoded:
            raw=raw[:-324]
        suffix = raw[STREAM_STATE_BYTES + offset - TERMS_RATES_OFFSET + length:]
        mask = suffix[1] & 3 if suffix else 0
        extra = (64 if mask & 1 else 0) + (172 if mask & 2 else 0)
        return raw[:base] + (bytes([1, mask]) + suffix[2:2 + extra] if mask else b"")
    reader = Reader(raw[base:])
    _read_stream_extension(reader, {})
    reader.end()
    return raw


def _read_stream_extension(r, terms, *, state=False):
    terms.update(protected=None, covered=None)
    if r.pos == len(r.raw):
        return 0
    version, mask = r.num(1), r.num(1)
    allowed = 3 | STREAM_STATE_ALLOCATION_MASK if state else 3
    assert version == 1 and mask and not mask & ~allowed, "invalid stream extension"
    if mask & 1:
        terms["protected"] = dict(tee_profile_sha256=r.take(32).hex(),
                                  offer_evidence_sha256=r.take(32).hex())
    if mask & 2:
        terms["covered"] = dict(lease=r.address(), beneficiary=r.address(),
                                authorization_id=r.take(32).hex(),
                                referral_bp=r.num(4), lease_ends_at=r.num(8))
    return mask


def _terms(r):
    t = {"model_hash": r.take(32).hex()}
    t["model_name"] = read_model_name(r)
    assert model_hash(t["model_name"]).hex() == t["model_hash"]
    t.update({"buyer_wallet": r.address(),
         "buyer_pubkey": r.take(32).hex(), "buyer_box_pubkey": r.take(32).hex()})
    t["seller"] = {"wallet": r.address(), "miner_pubkey": r.take(32).hex(),
                   "tls_spki_sha256": r.take(32).hex()}
    t["seller"]["rates"] = read_rates(r)
    t["flags"]=pricing_method(t["seller"]["rates"])
    t["seller"]["provider"] = r.take(r.num(1)).decode("ascii")
    provider_bytes(t["seller"]["provider"])
    t.update(commission_bp=r.num(4), deal_money=r.num(16))
    if r.pos + 16 <= len(r.raw):
        t["handover_backing"] = r.num(16)
    else:
        t["handover_backing"] = 0
    return t


# 24 closed hourly buckets with their seller classes, the current hour and the snapshot (book::BOOSTS_CAPACITY).
BOOK_BOOSTS_MIN_CAPACITY = 4_674
BOOK_BOOSTS_CAPACITY = 9+8+4+24*8+26*(107+441*27)


def decode_book(raw):
    """Inspect indexed book storage."""
    schema = raw[1:5]
    assert schema in (b"BK10", b"BK11", b"BK12", b"BK13"), "unsupported book state schema"
    referral_rows = []
    if schema == b"BK13":
        count = int.from_bytes(raw[-4:], "little")
        start = len(raw) - 4 - count * 184
        assert start >= 5, "invalid referral tail"
        pairs = raw[start:start + count * 144]
        expiry = raw[start + count * 144:-4]
        keys, rows = [], []
        for i in range(count):
            pair = pairs[i*144:(i+1)*144]
            key, binding, lease, beneficiary, end = pair[:32], pair[32:64], pair[64:96], pair[96:128], pair[128:136]
            assert pair[136] in (0,1) and pair[137:] == bytes(7), "invalid referral pair"
            assert not keys or keys[-1] < key, "unsorted referral keys"
            keys.append(key)
            rows.append(end[::-1] + key)
            referral_rows.extend([bytes([6])+binding+lease+end+pair[136:137]+bytes(6), bytes([7])+key+beneficiary+end+bytes(7)])
        assert b"".join(sorted(rows)) == expiry, "invalid referral expiry index"
        raw = raw[:start]
    r = Reader(raw)
    assert r.num(1) == ROLE_BOOK
    assert r.take(4) == schema
    book = {"shared": r.take(SHARED_LEN), "model_hash": r.take(32).hex()}
    book["model_name"] = read_model_name(r)
    assert model_hash(book["model_name"]).hex() == book["model_hash"]
    book["flags"] = r.num(8)
    book.update(order_counter=r.num(8), fund_next=r.num(1))
    market = Reader(r.take(33))
    present = market.num(1)
    assert present in (0, 1), "invalid book market presence"
    book["market"] = _market_values(market) if present else None
    book.update(deploying=r.num(4))
    count = r.num(4)
    book.update(seller_root=r.num(4), expiry_root=r.num(4), liabilities=r.num(16))
    failed = r.num(4)
    ordinary_count, group_count = r.num(4), r.num(4)
    boosts_len = r.num(4)
    assert boosts_len <= BOOK_BOOSTS_CAPACITY
    capacity=BOOK_BOOSTS_MIN_CAPACITY+max(0,(boosts_len-BOOK_BOOSTS_MIN_CAPACITY+79)//80)*80
    region=r.take(capacity)
    boosts = Reader(region[:boosts_len])

    def totals():
        t = dict(N=boosts.num(8), K=boosts.num(16), effective_length=boosts.num(16))
        tag, wallet = boosts.num(1), boosts.take(64)
        # Sandbox X7.2 seller class: empty, the sole seller wallet, or multiple.
        assert tag in (0, 1, 2) and (tag == 1 or wallet == bytes(64)), "invalid seller class"
        t["class"] = ("empty", wallet.hex(), "multiple")[tag] if tag != 1 else wallet.hex()
        count=boosts.num(2); assert count<=441
        t["keys"]=[dict(kind=boosts.num(1),size=boosts.num(1),variant=boosts.num(1),count=boosts.num(8),paid=boosts.num(16)) for _ in range(count)]
        assert sum(k["paid"] for k in t["keys"])==t["K"]
        return t
    book["boosts"] = dict(first_paid=boosts.option(lambda: boosts.num(8)), hour=boosts.num(8), current=totals(),
                          buckets=boosts.vec(lambda: dict(hour=boosts.num(8), totals=totals())))
    if schema == b"BK10":
        book["boosts"]["snapshot"] = totals()
    else:
        snapshot = dict(N=0, K=0, effective_length=0, **{"class": "empty"}, keys=[])
        keys = {}
        for bucket in book["boosts"]["buckets"]:
            h = bucket["totals"]
            for k, limit in (("N", 1 << 64), ("K", 1 << 128), ("effective_length", 1 << 128)):
                snapshot[k] += h[k]
                assert snapshot[k] < limit
            if snapshot["class"] == "empty": snapshot["class"] = h["class"]
            elif h["class"] != "empty" and snapshot["class"] != h["class"]: snapshot["class"] = "multiple"
            for v in h["keys"]:
                k = v["kind"], v["size"], v["variant"]
                e = keys.setdefault(k, dict(kind=k[0], size=k[1], variant=k[2], count=0, paid=0))
                e["count"] += v["count"]
                e["paid"] += v["paid"]
                assert e["count"] < 1 << 64 and e["paid"] < 1 << 128
        snapshot["keys"] = [keys[k] for k in sorted(keys)]
        book["boosts"]["snapshot"] = snapshot
    boosts.end()
    assert r.pos == 1 + 678 + capacity
    offers = []
    for _ in range(count):
        record = Reader(r.take(OFFER_LEN))
        record.take(32)  # intrusive seller and expiry AVL links, parent and height
        offer = {"seller_wallet": record.address(), "wallet_pubkey": record.take(32).hex(),
                 "registration": _registration(record)}
        offer["rates_sha256"] = record.take(32).hex()
        assert record.num(4) == 32
        offer["provider_id"] = record.take(32).hex()
        offer.update(signed_at=record.num(8), offer_sig=record.take(64), expires_at=record.num(8),
                     funds=record.num(16), eligible=bool(record.num(1)), stored_at=record.num(8),
                     slot_backing=record.num(16), remaining_slots=record.num(4),
                     replay_horizon=record.num(8))
        endpoint = record.take(256)
        offer["provider"] = endpoint[1:1 + endpoint[0]].decode()
        offer["protected"] = record.option(lambda: dict(tee_profile_sha256=record.take(32).hex(),
                                                         offer_evidence_sha256=record.take(32).hex()))
        record.take(len(record.raw) - record.pos)
        record.end()
        offers.append(offer)
    # Keep inspection order deterministic, matching BookState's compatibility codec.
    book["offers"] = sorted(offers, key=lambda offer: (offer["seller_wallet"], offer["provider"]))
    book["failed"] = [dict(stream=r.address(), amount=r.num(16)) for _ in range(failed)]
    # BK10 preserves the sorted deployment directory followed by exact S1 groups.
    # Expose the same logical retained records as before, not its physical index.
    assert (ordinary_count + group_count) * 80 <= len(raw) - r.pos, "retained book directory"
    retained = [r.take(80) for _ in range(ordinary_count)]
    for record in retained:
        assert record[0] in (1, 6, 7, 13, 14, 16), "invalid ordinary record"
        assert schema != b"BK13" or record[0] not in (6,7), "ordinary referral in indexed state"
        if record[0] == 16:
            assert schema not in (b"BK12",b"BK13"), "ordinary coverage in indexed state"
            assert record[69:] == bytes(11), "invalid fresh covered attribution"
    retained.extend(referral_rows)
    directory = [r.take(80) for _ in range(group_count)]
    assert sum(entry[0] == 2 for entry in directory) == book["deploying"], "invalid pending count"
    assert all(a[1:33] < b[1:33] for a, b in zip(directory, directory[1:])), "unsorted deployment directory"
    for entry in directory:
        tag, account, counter = entry[0], entry[1:33], entry[33:41]
        if schema in (b"BK12",b"BK13") and tag == 16:
            assert entry[69:] == bytes(11), "invalid indexed coverage"
            retained.append(entry)
            continue
        backing = entry[41:57]
        parts, coverage = int.from_bytes(entry[57:59], "little"), entry[59]
        assert tag in (2, 15) and parts > 0 and coverage in (0, 1) and entry[60:] == bytes(20), "invalid deploy entry"
        assert tag == 2 or not coverage, "failed deploy has coverage"
        retained.append(bytes([tag]) + account + (counter + backing + bytes(23) if tag == 2 else backing + bytes(31)))
        if coverage:
            record = r.take(80)
            assert record[:33] == bytes([16]) + account and record[69:] == bytes(11), "invalid group coverage"
            retained.append(record)
        for part in range(parts):
            record = r.take(80)
            assert record[:43] == bytes([11]) + account + counter + u(part, 2), "invalid S1 part"
            size = record[43]
            assert 0 < size <= 36 and (part == parts - 1 or size == 36), "invalid S1 part length"
            assert record[44 + size:] == bytes(36 - size), "noncanonical S1 part padding"
            retained.append(record)
    book["retained"] = retained
    r.end()
    return book


def attach_offer_openings(book,events,emitter):
    """The Book stores only a commitment. Recover each opening from numbered
    finalized events and verify both digests before using it as terms."""
    openings={}; pending=None
    for e in events:
        if e["emitter"]!=emitter or e["name"]!="tee.offer.list": continue
        f=e["fields"]; part,parts=f["part"],f["parts"]
        if part==1: pending=(parts,[])
        # Common numbered events use one-based parts. Do not mix lists.
        assert pending is not None and pending[0]==parts and part==len(pending[1])+1
        pending[1].append(f["data"])
        if len(pending[1])==parts:
            raw=b"".join(pending[1]);r=Reader(raw);price=read_rates(r);price["text"]=raw[r.pos:]
            assert hashlib.sha256(price["text"]).digest()==price["text_sha256"]
            openings[hashlib.sha256(raw[:r.pos]).hexdigest()]=price
            pending=None
    for offer in book["offers"]:
        assert offer["rates_sha256"] in openings,"offer opening not available"
        offer["rates"]=openings[offer["rates_sha256"]]
    return book


def with_rates(offer, price):
    """A stored offer with the rates that its commitment names."""
    assert hashlib.sha256(rates(price)).hexdigest() == offer["rates_sha256"], "the offer has other rates"
    return {**offer, "rates": price}


STREAM_WINDOW = 1024
STREAM_STATE_ALLOCATION_MASK = 8


def decode_stream(raw):
    """Read legacy or fresh minute-extended Stream state."""
    if len(raw) >= 324 and raw[-324:-320] == b"MINS":
        try:
            prefix = _decode_stream_legacy(raw[:-324])
        except (AssertionError, ValueError, IndexError):
            prefix = None
        if prefix is not None and prefix.get("role")=="deal":
            t=prefix["epoch"]
            totals=u(t["epoch"],4)+b"".join(u(t[key],size) for key,size in
                (("input",8),("cached",8),("output",8),("amount",16),("commission",16),("paid_n",4),("refused_n",4)))
            prefix["minute_buckets"]=_validate_minute_packet(totals,raw[-320:])
            return prefix
    return _decode_stream_legacy(raw)


def _decode_stream_legacy(raw):
    r = Reader(raw)
    role = r.num(1)
    if role == ROLE_PUBLICATION:
        r.end()
        return {"role": "publication"}
    assert role == ROLE_STREAM
    offset = _provider_offset(raw[1:])
    assert len(raw) >= 1 + STREAM_STATE_BYTES + offset - TERMS_RATES_OFFSET + raw[1 + offset]
    s = {"role": "deal", "terms": _terms(r)}
    s["last_activity"] = r.num(8)
    # Fresh Stream reuses the historical slot for the close request timestamp.
    # Keep the legacy dictionary key for callers; this is not a close deadline.
    s["ends_at"] = r.num(8) or None
    s["requested_at"] = s["ends_at"]
    s.update(done=bool(r.num(1)), handover_sent=bool(r.num(1)), funded=r.num(16), paid=r.num(16))
    s.update(epoch=dict(epoch=r.num(4), input=r.num(8), cached=r.num(8), output=r.num(8), amount=r.num(16),
                        commission=r.num(16), paid_n=r.num(4), refused_n=r.num(4)),
             low=r.num(8), window=r.take(STREAM_WINDOW // 8))
    s["used"] = list(range(1, s["low"])) + [s["low"] + i for i in range(STREAM_WINDOW)
                                             if s["window"][i // 8] >> (i % 8) & 1]
    mask = _read_stream_extension(r, s["terms"], state=True)
    s["remaining_allocations"] = None
    if mask & STREAM_STATE_ALLOCATION_MASK:
        buyer, seller = r.num(16), r.num(16)
        assert s["done"] and not s["handover_sent"], "allocation caps on a live or handed-over Stream"
        assert buyer <= s["terms"]["deal_money"] and seller <= s["terms"]["handover_backing"]
        s["remaining_allocations"] = dict(buyer=buyer, seller=seller)
    r.end()
    return s


def multisig_wallet_identity(owner, nonce, migrate_boosts=False):
    assert len(owner) == 64 and len(nonce) == 32
    return blake3(b"tee.market.wallet.identity.v1\0" + owner + nonce + bytes([bool(migrate_boosts)]))


def sandbox_funding_wallet(wallet_state):
    """Immutable V2 lease payer identity, independent of the current operating key."""
    if not isinstance(wallet_state, dict):
        wallet_state = decode_wallet(wallet_state)
    authority = wallet_state["multisig"]
    owner = bytes.fromhex(authority["owner"])
    nonce = bytes.fromhex(authority["deployment_nonce"])
    migrate = wallet_state["migrate_boosts"]
    wallet_id = multisig_wallet_identity(owner, nonce, migrate).hex()
    assert wallet_id == wallet_state["key"]
    return dict(deployment_nonce=nonce.hex(), migrate_boosts=migrate, owner=owner.hex(), wallet_id=wallet_id)


def sandbox_fund_args():
    """V2 lease principal: attach exactly rent; native receiver reserve is separate."""
    return abi_bytes(b"{}")


def decode_wallet(raw):
    authority = None
    if raw and raw[0] == ROLE_WALLET | 0x80:
        at = 1 + SHARED_LEN
        assert len(raw) >= at + 32 + 106, "truncated multisig Wallet"
        operational = raw[at:at+32]
        nonce = raw[at+32:at+64]
        owner = raw[at+64:at+128]
        generation = int.from_bytes(raw[at+128:at+136], "little")
        current, module_current = raw[at+136:at+138]
        assert owner[:32] != bytes(32) and owner[32:] != bytes(32)
        assert current in (0, 1) and module_current in (0,1) and (generation > 0 or operational == bytes(32))
        authority = {"owner": owner.hex(), "deployment_nonce": nonce.hex(),
                     "operational_key": operational.hex(), "disabled": operational == bytes(32),
                     "registration_current": bool(current), "key_generation": generation, "module_current": bool(module_current)}
        raw = bytes([ROLE_WALLET]) + raw[1:at] + bytes(32) + raw[at+138:]
    r = Reader(raw)
    assert r.num(1) == ROLE_WALLET
    w = {"shared": r.take(SHARED_LEN), "key": r.take(32).hex(), "nonce": r.num(8),
         "registration": r.option(lambda: _registration(r)),
         # W6, W3: the machine of a deployment answer, the machine a `none` registration proved, each with its
         # nitro_epoch, and a deployment module's registration.
         "machine": r.option(lambda: (r.take(32).hex(), r.num(8))),
         "proven_hw": r.option(lambda: (r.take(32).hex(), r.num(8))),
         "module": r.option(lambda: {"operator": r.take(32).hex(), "release_id": r.take(32).hex(),
                                     "nitro_epoch": r.num(8)}),
         "boosts_at": r.num(8), "boosts_portions": [r.num(4) for _ in range(3)], "boosts_epoch": r.num(8),
         "boosts_offers": r.num(4), "boosts_deals": r.num(4), "boosts_counts_due": bool(r.num(1))}
    w["boosts_purchase_receipts"] = 0
    w["migrate_boosts"] = False
    w["pending_deployment"] = w["paid_deployment"] = None
    if r.pos < len(raw):
        w["boosts_purchase_receipts"] = r.num(1)
        limit = MAX_CATALOG_LEVEL
        assert w["boosts_purchase_receipts"] <= limit - 72, "invalid Boosts receipt bound"
        if r.pos < len(raw):
            w["pending_deployment"] = r.option(lambda: dict(
                nonce=r.num(8), destination=r.address(), order=r.option(lambda: r.num(8)),
                early=r.option(lambda: _paid_deployment(r)), conflict=bool(r.num(1))))
            w["paid_deployment"] = r.option(lambda: _paid_deployment(r))
            if r.pos < len(raw):
                assert r.num(1) == 1, "invalid Wallet migration choice"
                w["migrate_boosts"] = True
            else:
                assert w["pending_deployment"] or w["paid_deployment"], "empty deployment suffix"
        else:
            assert w["boosts_purchase_receipts"], "empty receipt suffix"
    r.end()
    if authority is not None:
        owner = bytes.fromhex(authority["owner"])
        nonce = bytes.fromhex(authority["deployment_nonce"])
        identity = multisig_wallet_identity(owner, nonce, w["migrate_boosts"])
        k1 = K1(w["shared"][:32], w["shared"][32:32+IDS_LEN], root_account=w["shared"][32+IDS_LEN:])
        assert identity != bytes(32) and owner != address(k1.wallet(identity))
        assert not authority["registration_current"] or (not authority["disabled"] and w["registration"] is not None)
        assert not authority["module_current"] or (not authority["disabled"] and w["module"] is not None)
        w["key"] = identity.hex()
        w["multisig"] = authority
    return w


def _paid_deployment(r):
    return dict(operator=r.take(32).hex(), order=r.num(8), provider=r.take(16), machine_id_sha256=r.take(32).hex(),
                deployed_at=r.num(8), hw_identity=r.take(32).hex(), nitro_epoch=r.num(8))


def decode_code_store(raw, cursor=False, admitted_daughters=False):
    """The stored publications; with `cursor`, also the next admission to send: a release index and an
    item of it (0 its module, i its miner release i - 1), which a free self-call works through. With
    `admitted_daughters`, the admitted Sandbox daughter releases instead."""
    r = Reader(raw)
    role = r.num(1)
    assert role & ~0x40 == ROLE_CATALOG_CODE_STORE
    r.take(LEGACY_SHARED_LEN)
    if role & 0x40:
        assert any(r.take(32)), "invalid CodeStore anchor"
    flags = r.num(1)
    assert flags in (0, 1, 2, 3), "invalid CodeStore flags"
    # bit 0 is the persistent code_locked flag (K4). Bit 1 selects the
    # same-size sorted Pending index, whose existing count is now a footer.
    indexed = bool(flags & 2)
    if indexed:
        assert len(raw) <= 4_194_304, "CodeStore state exceeds 4 MiB"

    def release():
        snapshot = r.take(32).hex()
        module = (r.take(32).hex(), r.data())
        miners = r.vec(lambda: (r.num(1), r.take(32).hex(), r.data()))
        return {"snapshot_hash": snapshot, "module": module, "miner_releases": miners, "csp_ids": r.data(),
                "adapter_digests": r.vec(lambda: r.take(32).hex())}

    releases = r.vec(release)
    next_admission = (r.num(4), r.num(4))
    retired = r.vec(lambda: (r.take(32).hex(), r.num(8)))  # K3: retired miner releases and their retire_at
    # Older snapshots could omit the daughter section entirely. The indexed
    # format always includes the daughter vector and its pending-count footer.
    assert not indexed or r.pos < len(raw), "missing indexed daughter section"
    daughters = [] if r.pos == len(raw) else _daughters(r, indexed=indexed)
    r.end()
    if admitted_daughters:
        return daughters
    return (releases, next_admission, retired) if cursor else releases


def _daughters(r, indexed=False):
    """K3: the daughter releases after the retired ones, with their hosting profiles and the operators' order
    contracts that may order them (X3); the certifications that wait for their receipt are read past."""
    def profile():
        row = {"profile_sha256": r.take(32).hex(), "provider_id": r.data().decode(), "route": r.num(1),
               "platform": r.num(1), "launch": r.num(1), "adapter_release_id": r.take(32).hex()}
        r.option(r.data), r.option(lambda: r.take(32))  # the CSP id and the miner release of a direct VLEK row
        return row

    def order():
        return {"order_contract": address_text(r.take(64)), "profile_sha256": r.take(32).hex(),
                "binding": r.take(32).hex()}

    def release():
        return {"release_id": r.take(32).hex(), "platform": r.num(1), "manifest_sha256": r.take(32).hex(),
                "binding": r.take(32).hex(), "vlek_miner_release": r.option(lambda: r.take(32).hex()),
                "retire_at": r.option(lambda: r.num(8)), "notified": r.num(4), "profiles": r.vec(profile),
                "orders": r.vec(order)}

    releases = r.vec(release)
    record_bytes = 64 + 8 + 8 + 32 + 32
    if not indexed:
        r.vec(lambda: r.take(record_bytes))
        return releases

    # The footer allows the contract to locate the fixed-width table without
    # scanning the existing variable-width releases. Do not trust its count
    # until it agrees exactly with the bytes remaining after those releases.
    remaining = len(r.raw) - r.pos
    assert remaining >= 4, "truncated indexed pending footer"
    count = int.from_bytes(r.raw[-4:], "little")
    assert remaining - 4 == count * record_bytes, "invalid indexed pending count or length"
    previous = None
    for _ in range(count):
        # Address compares as the complete wire bytes; order and generation
        # compare numerically, not by their little-endian wire representation.
        key = (bytes(r.take(64)), r.num(8), r.num(8))
        assert previous is None or previous < key, "indexed pending keys must be sorted and unique"
        previous = key
        r.take(32 + 32)  # digest and answer remain private to the pending record
    assert r.num(4) == count
    return releases


def serving_module(releases):
    """K3: the serving module release of the publications and its generation, the count of its changes."""
    modules = [release["module"][0] for release in releases]
    return modules[-1], sum(at == 0 or module != modules[at - 1] for at, module in enumerate(modules))


def decode_parameters(raw):
    r = Reader(raw)
    assert r.num(1) == ROLE_PARAMETERS
    assert r.num(1) == 6, "parameters state version"
    r.take(SHARED_LEN)
    p = {"tuning": r.data(), "market_json": r.data(), "market": _market_values(r)}
    r.end()
    return p


def decode_tvs1(raw):
    """Read the verifier state with the K1 ids and the K4 lock flag."""
    version = raw[36:40]
    sizes = {b"TVS3": IDS_LEN, b"TVS4": IDS_LEN, b"TVS5": CONFIGURED_INIT_LEN, b"TVS6": CONFIGURED_INIT_LEN,
             b"TVS7": IDS_LEN, b"TVS8": CONFIGURED_INIT_LEN}
    assert int.from_bytes(raw[:4], "little") == len(raw) - 4 and version in sizes, raw[:40]
    owner = raw[40:104]
    gosh = owner[32:]
    assert owner[:32] == gosh == raw[4:36]
    at = 104 + sizes[version]
    k1 = K1.from_shared_init(gosh, raw[104:at])
    template = {"code_store": k1.code_store(), "ids": k1.ids}
    assert raw[at] in (0, 1), "invalid code_locked"
    code_locked = bool(raw[at])
    at += 1
    challenge_s, registration_s = int.from_bytes(raw[at:at + 4], "little"), int.from_bytes(raw[at + 4:at + 8], "little")
    at += 16
    if version not in (b"TVS3", b"TVS5"):
        sequence = int.from_bytes(raw[at:at + 8], "little")
        assert 0 < sequence < 1 << 56, "invalid notification sequence"
        at += 8

    def count():
        nonlocal at
        c = int.from_bytes(raw[at:at + 4], "little")
        at += 4
        return c

    if version in (b"TVS7", b"TVS8"):
        receipts = count()
        at += 153 * receipts  # module_receipt::Receipt::BYTES
    release_count = count()
    release_bytes = count()
    at += 4 * release_count
    uki_entries = count()
    at += 8 * uki_entries
    release_end = at + release_bytes
    admitted = []
    for _ in range(release_count):
        release, size = raw[at:at + 32].hex(), int.from_bytes(raw[at + 32:at + 36], "little")
        admitted.append((release, json.loads(raw[at + 36:at + 36 + size])))
        at += 36 + size
    assert at == release_end
    cache = {}
    for _ in range(count()):
        cache_hash = raw[at:at + 32].hex()
        assert cache_hash not in cache, "duplicate verifier cache key"
        cache[cache_hash] = int.from_bytes(raw[at + 32:at + 40], "little")
        at += VERIFIER_CACHE_HEADER_BYTES + int.from_bytes(raw[at + 40:at + VERIFIER_CACHE_HEADER_BYTES], "little")
    challenges = []
    for _ in range(count()):
        r = raw[at:at + 116]
        code = int.from_bytes(r[112:116], "little")
        challenges.append({"caller": address_text(r[:64]), "nonce": r[64:96], "issued_at": int.from_bytes(r[96:104], "little"),
                           "expires_at": int.from_bytes(r[104:112], "little"), "code": None if code == 0xFFFFFFFF else code})
        at += 116
    assert at == len(raw), (at, len(raw))
    return {"template": template, "challenge_s": challenge_s, "registration_s": registration_s, "admitted": admitted,
            "challenges": challenges, "cache": cache, "code_locked": code_locked}


def amount(p, inp, cached, out, write_short=0, write_long=0):
    """Calculate one chat fixture's actual billed line usage with a single floor."""
    counts=(inp-cached-write_short-write_long,cached,write_short,write_long,out)
    assert all(c>=0 for c in counts)
    return sum(c*rate_find(p,kind,0,0,inp)[1]["price"] for kind,c in enumerate(counts) if c)//1_000_000


def reserve(p,max_tokens=None):
    """Opening deposit: one million tokens at maximum token-line price."""
    return max((l["price"] for l in rate_lines(p) if l["kind"]<=14),default=0)


def commission(money, commission_bp=50):
    return -(-money * commission_bp // 10_000)


def rent_fee(price_list=None, *, minute_reports=True):
    base = RENT_BYTES if price_list is None else 1300+len(rates(price_list))
    return (base + (MINUTE_STREAM_STATE_BYTES if minute_reports else 0)) * STREAM_RENT_RESERVE_S


def wallet_opened_fuel(price_list):
    lines = rate_lines(price_list)
    cached = sum(line["kind"] == 1 for line in lines)
    units = 500_000 + 5_000 * len(lines) + 12_000 * cached
    return -(-units // 1_000_000) * FEE_UNIT


def stream_deploy_fuel(price_list):
    lines = rate_lines(price_list)
    cached = sum(line["kind"] == 1 for line in lines)
    units = 500_000 + 9_000 * len(lines) + 16_000 * cached
    return -(-units // 1_000_000) * FEE_UNIT


def stream_deploy_route(price_list=None):
    return (STREAM_DEPLOY_ROUTE if price_list is None else
            stream_deploy_fuel(price_list) + DELIVERY_FEE)


def stream_opening_routes(price_list=None):
    return (STREAM_OPENING_ROUTES if price_list is None else
            2 * (wallet_opened_fuel(price_list) + DELIVERY_FEE))


def deal_network_fee(price_list=None, *, minute_reports=True):
    return (INIT_FEE + CALLBACK_FEE + stream_deploy_route(price_list) + stream_opening_routes(price_list)
            + rent_fee(price_list, minute_reports=minute_reports) + PAYOUT_FEE + STREAM_TERMINAL_ROUTES)


def invoice_keep():
    """SHELL an invoice leaves in the stream for its close (economics::invoice_keep)."""
    return PAYOUT_FEE + STREAM_TERMINAL_ROUTES


def request_network_fee():
    return PAYOUT_FEE


def offer_rent(offer_lifetime_s):
    """G8/B2 reserve two offer lifetimes of native byte-second rent."""
    return OFFER_LEN * offer_lifetime_s * 2


def offer_deal_fee(price_list=None, *, minute_reports=True):
    """Minimum backing for an offer slot at the actual list footprint."""
    return deal_network_fee(price_list, minute_reports=minute_reports)


def first_book_report_funding(price_list=None, *, covered=False):
    """One worst-case signed row, at most one tier per distinct rate key."""
    if price_list is None:
        return invoice_report_funding(1, 5, 5, 5, _coverage_work({"lines":[{"kind":k,"size":0,"variant":0} for k in range(5)]},covered))
    lines = rate_lines(price_list)
    keys = {(l["kind"], l["size"], l["variant"]) for l in lines}
    return invoice_report_funding(1, len(keys), len(lines), len(keys), _coverage_work(price_list,covered)+_first_large_arithmetic_work(lines))


def min_order_money(worst_reserve, price_list=None, commission_bp=50, *, minute_reports=True, covered=False):
    """Deal funding including one required report, separate from slot backing."""
    if type(worst_reserve) is not int or not 0 <= worst_reserve < 2**128:
        raise ValueError("invalid opening reserve")
    if type(commission_bp) is not int or not 0 <= commission_bp <= 10_000:
        raise ValueError("invalid commission basis points")
    positive = worst_reserve > 0 if price_list is None else any(l["price"] > 0 for l in rate_lines(price_list))
    payout_funding = request_network_fee() if positive else 0
    opening = (deal_network_fee(price_list, minute_reports=minute_reports) + worst_reserve
               + commission(worst_reserve, commission_bp) + payout_funding
               + first_book_report_funding(price_list,covered=covered))
    if opening >= 2**128:
        raise ValueError("opening quote overflows u128")
    return opening


def wallet_cost(fuel=MESSAGE_FUEL, size=None):
    """Gross cost including both outbound deliveries and the callback (W1)."""
    outer = FUEL if size is None else external_fuel(size)
    return outer + 2 * DELIVERY_FEE + CALLBACK_FEE + fuel


def module_answer_cost():
    """D2, G6: a delivery also carries the route of the module's answer to its end."""
    return (wallet_cost(deploy_answer_fuel()) + call_paid("tee.deploy_answer_v2", 0, phase="fresh_delivery")
            + MODULE_TERMINAL_ROUTE)


def seller_budget(slots):
    # G6: challenge, preparation, registration, listing and handover.
    return (wallet_cost() + VERIFIER_FEE + VERIFIER_PREPARE_VALUE + 2 * wallet_cost(SNP_VERIFY_FUEL)
            + call_paid("tee.verify", 0) + slots * offer_deal_fee() + wallet_cost() + BOOK_FEE
            + slots * wallet_cost())


def buyer_budget(principal=0):
    return min_order_money(principal) + book_call_funding("market.order") + 2 * wallet_cost()


def manual_order_quote(worst_reserve, price_list, rows, commission_bp=50, *, minute_reports=True, covered=False):
    """One deal-funded opening, allowing for the exact first invoice once.

    ``opening`` and ``total`` are the same Book order value before Book
    overhead. ``invoice_report`` is the known first-report cost for display,
    never a second caller attachment. Minimum B4 funding is still protected.
    """
    opening = min_order_money(worst_reserve, price_list, commission_bp, minute_reports=minute_reports, covered=covered)
    report = book_report_funding(price_list, rows, covered=covered)
    opening += max(0, report - first_book_report_funding(price_list,covered=covered))
    if opening >= 2**128:
        raise ValueError("manual order quote overflows u128")
    return dict(opening=opening, invoice_report=report, total=opening)


def payout(p, balance, inp, cached, out, *, report_funding):
    """Seller payout from existing deal balance after prior work.

    Set aside this deal-funded report route before seller payment/commission.
    Invoice/refusal carries no separate value.
    """
    return min(amount(p, inp, cached, out),
               max(0, balance - invoice_keep() - report_funding - PAYOUT_FEE))


def _word(raw, i):
    return int.from_bytes(raw[8 * i:8 * i + 8], "little")


def _target(raw, i):
    """The Cap'n Proto pointer in word i: (kind, first word, size word)."""
    p = _word(raw, i)
    offset = (p & 0xFFFFFFFF) >> 2
    if offset & (1 << 29):
        offset -= 1 << 30
    return p & 3, i + 1 + offset, p >> 32


def _bytes(raw, i):
    kind, at, size = _target(raw, i)
    assert kind == 1 and size & 7 == 2, (i, kind, size)
    return raw[8 * at:8 * at + (size >> 3)]


def _struct(raw, i):
    kind, at, size = _target(raw, i)
    assert kind == 0, (i, kind)
    return at, size & 0xFFFF, size >> 16


def _value(raw, i):
    at, data, ptrs = _struct(raw, i)
    word = _word(raw, at) if data else 0
    tag = word & 0xFFFF
    if tag == 1:
        return bool(word & (1 << 16))
    if tag == 2:
        return _word(raw, at + 1) if data > 1 else 0
    if ptrs == 0 or _word(raw, at + data) == 0:
        return 0 if tag == 4 else b""
    kind, inner, size = _target(raw, at + data)
    if kind == 1:
        return _bytes(raw, at + data)
    words, pointers = size & 0xFFFF, size >> 16
    if tag == 8:
        assert (words, pointers) == (0, 2), (words, pointers)
        return _bytes(raw, inner) + _bytes(raw, inner + 1)
    return sum(_word(raw, inner + k) << (64 * k) for k in range(words))


def decode_event(raw):
    """A committed event as the local stand lists it."""
    at, data, ptrs = _struct(raw, 0)
    assert (data, ptrs) == (4, 6), (data, ptrs)
    name = _bytes(raw, at + 7).rstrip(b"\0").decode()
    kind, first, size = _target(raw, at + 8)
    topics = []
    if _word(raw, at + 8):
        assert kind == 1 and size & 7 == 6
        topics = [_bytes(raw, first + k) for k in range(size >> 3)]
    kind, tag, _ = _target(raw, at + 9)
    assert kind == 1
    count = (_word(raw, tag) & 0xFFFFFFFF) >> 2
    sdata, sptrs = (_word(raw, tag) >> 32) & 0xFFFF, _word(raw, tag) >> 48
    fields = {}
    for k in range(count):
        e = tag + 1 + k * (sdata + sptrs) + sdata
        fields[_bytes(raw, e).rstrip(b"\0").decode()] = _value(raw, e + 1)
    return {"emitter": address_text(_bytes(raw, at + 4) + _bytes(raw, at + 5)), "class": _word(raw, at + 3),
            "kind": _word(raw, at + 2) & 0xFFFF,
            "name": name, "topics": [address_text(t) for t in topics], "fields": fields}


def decode_book_created(event):
    """Project a book from its tee.book.created event (B13)."""
    fields = event["fields"]
    if fields.keys() != {"flags", "model_hash", "model_name"}:
        raise ValueError("invalid tee.book.created fields")
    model_hash, flags = fields["model_hash"], fields["flags"]
    if not isinstance(model_hash, bytes) or len(model_hash) != 32:
        raise ValueError("invalid tee.book.created model hash")
    if type(flags) is not int or not 0 <= flags < 2**64:
        raise ValueError("invalid tee.book.created flags")
    name = canonical_model_name(fields["model_name"])
    if hashlib.sha256(name).digest() != model_hash:
        raise ValueError("invalid tee.book.created model name/hash")
    return dict(address=event["emitter"], model_hash=model_hash.hex(), flags=flags, model_name=name.decode("ascii"))


def root_params(reward_adjustment=0, reward_sum=0, reward_period=520_000, min_reward_period=520_000,
                reward_last_time=0, calc_reward_num=0, network_start=0):
    """`mining_root.set_params`: TVM `setConfig` fields plus the network start."""
    return abi_bytes(u(reward_sum, 16) + u(reward_adjustment, 16) + u(reward_period, 4) + u(min_reward_period, 4)
                     + u(reward_last_time, 4) + u(calc_reward_num, 4) + u(network_start, 4))



# NACKL vote (specs/TEE_Boosts_NACKL_Vote.md) and B §5 Boosts code gating.
VOTE_PERIOD_S = 604_800
MIN_BALLOT = 1_000_000_000
# Nonrefundable creation fee for one proposal contract.
PROPOSAL_CREATION_FEE = _market_constant("PROPOSAL_CREATION_FEE")
PROPOSAL_DEPLOY_FUNDING = PROPOSAL_CREATION_FEE // 2
PROPOSAL_CREATION_ATTACHMENT = PROPOSAL_CREATION_FEE + INIT_FEE + 2 * MINING_ROUTE
BOOSTS_PROPOSE_ATTACHMENT = PROPOSAL_CREATION_ATTACHMENT + MINING_ROUTE + CALLBACK_FEE
VOTE_FINALIZE_FUNDING = 2 * ROOT_FEE + ROOT_REPLY + 2 * (MINING_ROUTE + CALLBACK_FEE)
PROVIDER_PROPOSE_FUEL = _market_constant("PROPOSE_RECEIVER_FUEL")
PROVIDER_POPULATION_FUEL = _market_constant("POPULATION_RECEIVER_FUEL")
PROVIDER_DECISION_FUEL = _market_constant("DECISION_RECEIVER_FUEL")
PROVIDER_PROPOSE_ATTACHMENT = BOOSTS_PROPOSE_ATTACHMENT + PROVIDER_PROPOSE_FUEL - MINING_FUEL
PROVIDER_FINALIZE_FUNDING = VOTE_FINALIZE_FUNDING + (PROVIDER_POPULATION_FUEL-MINING_FUEL) + (PROVIDER_DECISION_FUEL-MINING_FUEL)
# Explicit early finalize uses only the existing decision route and native callback.
PROVIDER_EARLY_FINALIZE_FUNDING = ROOT_FEE + PROVIDER_DECISION_FUEL + DELIVERY_FEE + CALLBACK_FEE
ACTION_ADMIT, ACTION_REMOVE = 1, 2
CHOICE_YES, CHOICE_NO = 1, 2


def root_propose(endpoint, action, choice, wallet_key, amount, request_id=0):
    """Boosts proposes using only its recognized locked first ballot."""
    return abi_bytes(data(endpoint.encode("ascii")) + u(action, 1) + u(choice, 1) + wallet_key + u(amount, 16) + u(request_id, 8))


boosts_propose = root_propose


def proposal_authorization_class(proposal_id):
    return int.from_bytes(blake3(b"tee.mining_root.proposal_authorized/" + u(proposal_id, 8))[:8], "little")


def mining_vote(proposal, choice, wallet_key, locked=0):
    return abi_bytes(u(proposal, 8) + u(choice, 1) + wallet_key + u(locked, 16))


def boosts_vote(proposal, child, choice, amount, wallet_key):
    """`boosts.vote`: `amount` solely from the recognized lock; attach no NACKL."""
    return abi_bytes(u(proposal, 8) + address(child) + u(choice, 1) + u(amount, 16) + wallet_key)


def boosts_vote_reclaim(proposal, wallet_key):
    return abi_bytes(u(proposal, 8) + wallet_key)


def vote_finalize():
    return abi_bytes(b"")


def vote_reclaim(proposal, wallet_key, choice, locked, amount):
    return abi_bytes(u(proposal, 8) + wallet_key + u(choice, 1) + u(locked, 16) + u(amount, 16))


def vote_result(proposal, choice, locked, amount, accepted):
    """`boosts.vote_result` / `boosts.reclaim_result` from the proposal."""
    return abi_bytes(u(proposal, 8) + u(choice, 1) + u(locked, 16) + u(amount, 16) + u(int(accepted), 1))


def root_eligibility_list(model, flags=0):
    """`mining_root.eligibility_list`, sent by the canonical Book only."""
    return abi_bytes(model + u(flags, 8))


def root_set_boosts_codes(codes):
    return abi_bytes(u(len(codes), 4) + b"".join(codes))


def root_activate_market(retired_level0, fresh_ids, approved_codes, initial_providers=None):
    """Owner-authorized drained-market transition; no reward enable.

    The optional exact list is solely the bound Shellnet setup. The contract
    checks the canonical endpoint syntax, unique list and original target.
    """
    assert len(fresh_ids) == IDS_LEN and approved_codes and all(len(c)==32 for c in approved_codes)
    body = u(retired_level0, 8) + fresh_ids + u(len(approved_codes), 4) + b"".join(approved_codes)
    if initial_providers is not None:
        providers = [provider_bytes(endpoint) for endpoint in initial_providers]
        if not providers or len(set(providers)) != len(providers):
            raise ValueError("the initial Shellnet provider list must have unique endpoints")
        body += u(len(providers), 4) + b"".join(data(endpoint) for endpoint in providers)
    return abi_bytes(body)


def root_set_boost_public_key(public_key):
    assert len(public_key) == 32
    return abi_bytes(public_key)


def tvm_account(workchain, account_id):
    assert len(account_id) == 32
    return workchain.to_bytes(4, "little", signed=True) + account_id


def migration_ownership_message(network, multifactor, root, wallet, boosts, challenge):
    """The AVM Wallet and the TVM Multifactor authorize this same service request."""
    assert len(network) == len(challenge) == 32 and len(multifactor) == 36
    return (b"tee.market/tvm-boosts-migration/v1\0" + network + multifactor
            + address(root) + address(wallet) + address(boosts) + challenge)


def boosts_migration_record(wallet_key, wallet_package_id, wallet_init_hash, source_network, multifactor,
                            popit_game, tvm_boost, source_state, database_revision, bridge_reference,
                            level, boost_count, required_nackl):
    assert all(len(value) == 32 for value in (wallet_key, wallet_package_id, wallet_init_hash, source_network,
                                             source_state, database_revision, bridge_reference))
    assert len(multifactor) == len(popit_game) == len(tvm_boost) == 36
    assert 0 <= level < MAMABOARD_LEVELS
    return (wallet_key + wallet_package_id + wallet_init_hash + source_network + multifactor + popit_game
            + tvm_boost + source_state + database_revision + bridge_reference + u(level, 1)
            + u(boost_count, 16) + u(required_nackl, 16))


def boosts_migration_signing_bytes(root, wallet, boosts, record):
    assert len(record) == 365
    return b"tee.market/boosts-migration-record/v1\0" + address(root) + address(wallet) + address(boosts) + record


def boosts_migration_set(record, signature):
    assert len(record) == 365 and len(signature) == 64
    return abi_bytes(record + signature)


def _migration_data(reader):
    def account():
        return dict(workchain=int.from_bytes(reader.take(4), "little", signed=True), account_id=reader.take(32))

    record = dict(source_network=reader.take(32), multifactor=account(), popit_game=account(),
                  tvm_boost=account(), source_state=reader.take(32), database_revision=reader.take(32),
                  bridge_reference=reader.take(32), level=reader.num(1), boost_count=reader.num(16),
                  required_nackl=reader.num(16))
    assert record["level"] < MAMABOARD_LEVELS, "invalid migration level"
    return record

# Deployment fixtures read the catalog's Rust seed values.
_catalog = (Path(__file__).resolve().parent.parent / "crates/tee-market-api/src/mamaboard.rs").read_text()
_mamaboard_prices = re.search(r"pub const PRICES:.*?= &\[(.*?)\];", _catalog, re.S).group(1)
MAMABOARD_PRICES = tuple(int(price.strip()) for price in _mamaboard_prices.split(",") if price.strip())
_mamaboard_chances = re.search(r"pub const CHANCES_PPB:.*?= &\[(.*?)\];", _catalog, re.S).group(1)
MAMABOARD_CHANCES = tuple(int(chance.strip().replace("_", "")) for chance in _mamaboard_chances.split(",") if chance.strip())
CHANCE_ONE = 1_000_000_000
CERTAIN_LEVEL = 72
INITIAL_RESET = 72
MAMABOARD_RESETS = tuple(max(INITIAL_RESET, level - 2) if level > CERTAIN_LEVEL else 0
                         for level in range(1, len(MAMABOARD_CHANCES) + 1))
MAMABOARD_LEVELS = len(MAMABOARD_PRICES) + 1
MAMABOARD_VECTOR_SIZE = 200
CATALOG_SERIES_LEVELS = 24
CATALOG_SERIES_BYTES = CATALOG_SERIES_LEVELS * 13
MAX_CATALOG_SERIES = (MAMABOARD_VECTOR_SIZE - 1) // CATALOG_SERIES_LEVELS
MAX_CATALOG_LEVEL = MAX_CATALOG_SERIES * CATALOG_SERIES_LEVELS
CATALOG_EVENT = "tee.mamaboard.series"
CATALOG_EVENT_CLASS = method_id(CATALOG_EVENT)
assert len(MAMABOARD_PRICES) == len(MAMABOARD_CHANCES)
BOOSTS_BUY_FUNDING = _market_constant("BOOSTS_BUY_FUNDING")
BOOSTS_BUY_ATTACHMENT = BOOSTS_BUY_FUNDING + 2 * (ROOT_LEVEL_TRANSITION_ROUTE + CALLBACK_FEE)


def _catalog_series_valid(series, levels):
    return (1 <= series <= MAX_CATALOG_SERIES and len(levels) == CATALOG_SERIES_LEVELS
            and all(0 < price < 2**64 and 0 <= chance <= CHANCE_ONE
                    and 0 <= reset < (series - 1) * CATALOG_SERIES_LEVELS + i
                    and ((series - 1) * CATALOG_SERIES_LEVELS + i > CERTAIN_LEVEL or chance == CHANCE_ONE)
                    for i, (price, chance, reset) in enumerate(levels, 1)))


def decode_catalog_series(series, raw):
    """Decode the complete 24-level payload of one series."""
    if not isinstance(raw, bytes) or len(raw) != CATALOG_SERIES_BYTES:
        raise ValueError("invalid catalog snapshot length")
    r = Reader(raw)
    levels = [(r.num(8), r.num(4), r.num(1)) for _ in range(CATALOG_SERIES_LEVELS)]
    if not _catalog_series_valid(series, levels):
        raise ValueError("invalid catalog series")
    return levels


def catalog_set_series(series, levels):
    """Body of the multisig's mamaboard.set_series message."""
    if not _catalog_series_valid(series, levels):
        raise ValueError("invalid catalog series")
    return abi_bytes(u(series, 1) + b"".join(u(price, 8) + u(chance, 4) + u(reset, 1) for price, chance, reset in levels))


def decode_catalog_event(event):
    """Return the series number and snapshot from either event format."""
    if event["name"] != CATALOG_EVENT or event["topics"]:
        raise ValueError("invalid catalog event")
    fields = event["fields"]
    if fields.keys() == {"levels"}:
        series = event["class"]
    elif fields.keys() == {"levels", "series"} and event["class"] == CATALOG_EVENT_CLASS:
        series = fields["series"]
        if type(series) is not int:
            raise ValueError("invalid catalog series")
    else:
        raise ValueError("invalid catalog event fields")
    return series, decode_catalog_series(series, fields["levels"])


def decode_catalog(raw):
    r = Reader(raw)
    assert r.num(1) == ROLE_MAMABOARD_CATALOG
    gosh = r.take(32).hex()
    locked = r.num(1)
    count, remainder = divmod(len(raw) - r.pos, CATALOG_SERIES_BYTES)
    assert locked in (0, 1) and not remainder and 4 <= count <= MAX_CATALOG_SERIES
    series = {i: decode_catalog_series(i, r.take(CATALOG_SERIES_BYTES)) for i in range(1, count + 1)}
    return dict(gosh=gosh, code_locked=bool(locked), series=series)


def boosts_buy_args(levels, expected_level, expected_generation, wallet_key=bytes(32)):
    """wallet.send -> own Boosts, fuel=0; a new transition needs BOOSTS_BUY_ATTACHMENT.
    The wallet overwrites the key; buy from the expected level and generation."""
    if (not 0 < levels <= MAX_CATALOG_LEVEL
            or not 0 <= expected_level < MAX_CATALOG_LEVEL
            or not 0 <= expected_generation <= 0xffff_ffff
            or len(wallet_key) != 32):
        raise ValueError("invalid mamaboard purchase")
    return abi_bytes(bytes(wallet_key) + u(levels, 1) + u(expected_level, 1)
                     + u(expected_generation, 4))


def decode_mining_root(raw, _allow_pending=False):
    """Legacy Root or fresh event-authority Root with bounded pending receipts."""
    if raw and raw[0] in (ROLE_MINING_ROOT | ROLE_VOTES | 0x40,
                           ROLE_MINING_ROOT | ROLE_VOTES | 0x60,
                           ROLE_MINING_ROOT | ROLE_VOTES | 0x50,
                           0xee, 0xfe):
        assert len(raw) >= 30
        footer=Reader(raw[-30:])
        assert footer.take(4)==b"PJ02"
        count,last_id,held=footer.num(2),footer.num(8),footer.num(16)
        footer.end()
        assert len(raw)<=4*1024*1024 and len(raw)>30+count*291
        prefix=raw[:len(raw)-30-count*291]
        lazy=raw[0] in (0xee, 0xfe)
        anchored=raw[0] in (ROLE_MINING_ROOT | ROLE_VOTES | 0x50, 0xfe)
        archived=None
        if anchored:
            a=Reader(prefix[-433:]); assert a.take(4)==b"ANCH"
            fresh_ids,root_account=a.take(IDS_LEN),a.take(32)
            retired,old_epoch,has_gated,gated,old_next,block,when=(a.num(8),a.num(8),a.num(1),a.num(8),a.num(8),a.num(8),a.num(4)); a.end()
            assert has_gated in (0,1) and (has_gated or gated==0)
            assert retired < 2**63 and old_epoch <= block//1000*1000
            prefix=prefix[:-433]
            original=prefix[1:1+LEGACY_SHARED_LEN]
            old=K1(original[:32], original[32:]); active=K1(original[:32],fresh_ids,root_account=root_account)
            assert address(old.mining_root())[32:]==root_account and old.packages['mining_root']==active.packages['mining_root']
            assert fresh_ids!=old.ids and all(any(fresh_ids[i:i+32]) for i in range(0,IDS_LEN,32))
            archived=dict(original_shared=original, retired_level0=retired, old_epoch_start=old_epoch, old_gated_from=gated if has_gated else None, old_next_id=old_next, cutover_block=block, cutover_time=when)
        state=decode_mining_root(bytes([ROLE_MINING_ROOT|ROLE_VOTES])+prefix[1:], _allow_pending=lazy)
        for tap in state["taps"]:
            values=tap["coefficients"]
            if values[-1]==2**64-1:
                assert lazy and not any(values[MAMABOARD_LEVELS:-1])
                assert all(n<2**63 for n in values[:MAMABOARD_LEVELS])
                tap["coefficients"]=None
                tap["coefficients_ready"]=False
                tap["frozen_population"]=values[:MAMABOARD_LEVELS]
            elif lazy:
                tap["coefficients_ready"]=True

        if archived is not None:
            assert state['epoch_start'] >= archived['old_epoch_start']
            assert state['votes']['next_id'] >= archived['old_next_id']
            state['shared']=active.shared()
            state['market_anchor']=archived
            # Preserve exact historical reward bytes for readback even while
            # fresh reward processing is explicitly disabled.
            state['reward_raw']=prefix[1+LEGACY_SHARED_LEN+1:1+LEGACY_SHARED_LEN+1+52]
        assert not state["votes"]["listed"], "fresh Root must not retain provider list"
        state["provider_pending"]=dict(count=count,last_id=last_id,held=held)
        return state
    r = Reader(raw)
    assert r.num(1) == ROLE_MINING_ROOT | ROLE_VOTES
    levels = MAMABOARD_LEVELS
    state = {"shared": r.take(LEGACY_SHARED_LEN)}
    code_locked = r.num(1)
    assert code_locked in (0, 1), "invalid code_locked"
    state["code_locked"] = bool(code_locked)
    state["reward"] = dict(reward_sum=r.num(16), reward_adjustment=r.num(16), reward_period=r.num(4),
                           min_reward_period=r.num(4), reward_last_time=r.num(4), calc_reward_num=r.num(4),
                           network_start=r.num(4))
    state["epoch_start"] = r.num(8)
    state["taps"] = [dict(epoch=r.num(8), basic_reward=r.num(16),
                          taps=[r.num(8) for _ in range(levels)],
                          coefficients=[r.num(8) for _ in range(200)]) for _ in range(r.num(2))]
    assert _allow_pending or all(t["coefficients"][-1] != 2**64-1 for t in state["taps"])
    counts = [int.from_bytes(r.take(8), "little", signed=True) for _ in range(levels)]
    state["levels"] = dict(enumerate(counts))
    section = Reader(r.take(r.num(4)))
    state["votes"] = decode_votes(section)
    section.end()
    assert r.take(4) == b"FACT"
    state["vote_code"] = r.take(136)
    assert r.take(4) == b"LOCK"
    state["total_locked"] = r.num(16)
    assert r.take(4) == b"RCFG"
    configured = r.num(1)
    assert configured in (0, 1), "invalid reward configuration flag"
    state["reward_configured"] = bool(configured)
    if not configured:
        state["reward"] = None
    assert r.take(4) == b"PCUT"
    n = r.num(1)
    assert n <= 7
    cuts = []
    for _ in range(n):
        epoch = r.num(8)
        assert epoch % 1000 == 0 and (not cuts or cuts[-1]["epoch"] + 1000 == epoch)
        cuts.append(dict(epoch=epoch, levels=[int.from_bytes(r.take(8), "little", signed=True) for _ in range(levels)]))
    state["population"] = cuts
    if r.pos != len(raw):
        assert r.take(4) == b"RPSE"
        cap = r.num(16)
        assert configured and state["reward"]["reward_adjustment"] == 0 and cap > 0
        state["paused_reward_cap"] = cap
    r.end()
    return state


def decode_provider_eligibility(raw):
    """Read PE03 durable history for tools; not a substitute for native ring proof."""
    r=Reader(raw)
    assert r.take(4)==b"PE03" and len(raw)<=4*1024*1024
    root,package,provider=r.address(),r.take(32),r.take(32)
    revision,count=r.num(8),r.num(4)
    assert 0<count<=revision and len(raw)==144+8*count
    history=[]
    for i in range(count):
        block,time=r.num(4),r.num(4)
        assert not history or (block>=history[-1]["block"] and time>=history[-1]["time"])
        history.append(dict(revision=i+1,admitted=i%2==0,block=block,time=time))
    r.end()
    return dict(root=root,package=package.hex(),provider=provider.hex(),
                governance_revision=revision,admitted=bool(count%2),history=history)


def miner_reward(basic_reward, amount, b, d):
    """One portion's NACKL, TVM `CALCMINERREWARD`: `basic_reward` and `amount`
    are narrowed to `u64` first; `b` is the level's coefficient and `d` the
    epoch denominator of a `tee.mining_root.share` event. An `i128` overflow
    refuses the whole request on the root, so it never reaches an event."""
    if d == 0:
        return 0
    return (basic_reward % 2**64) * (amount % 2**64) * b // d


# Boosts portion counts with this bit carry each portion's provider id (B §5).
BOOSTS_WORK_PROVIDER = 0x8000
BOOSTS_WORK_CODE = 0x4000
ROLE_VOTES = 0x80


def decode_votes(r):
    """Eligibility and only the proposal nonce and open count; no slot list."""
    listed = []
    for _ in range(r.num(4)):
        item = dict(endpoint=r.take(32), admitted_epoch=r.num(8), admitted_at=r.num(4))
        epoch, at = r.option(lambda: r.num(8)), r.option(lambda: r.num(4))
        assert (epoch is None) == (at is None), "invalid removal"
        item["removed"] = None if epoch is None else (epoch, at)
        listed.append(item)
    proposals = Reader(r.take(r.num(4)))
    next_id, open_proposals = 0, 0
    if proposals.raw:
        next_id = proposals.num(8)
        open_proposals = proposals.num(8)
        proposals.end()
    out = dict(listed=listed, next_id=next_id, open_proposals=open_proposals, boosts_codes=[])
    if r.pos < len(r.raw):
        out["boosts_codes"] = [dict(code=r.take(32), from_epoch=r.num(8), from_time=r.num(4))
                               for _ in range(r.num(1))]
        assert 1 <= len(out["boosts_codes"]) <= 2, "invalid Boosts code list"
    return out


def decode_mining_vote(raw):
    r = Reader(raw)
    assert r.num(1) == ROLE_MINING_VOTE, "not a mining vote"
    state = dict(ids=r.take(IDS_LEN), root_account=r.take(32), endpoint=r.data(), action=r.num(1), closes_at=r.num(4))
    state["initial_ballot"] = r.option(lambda:dict(request_id=r.num(8),wallet_key=r.take(32),choice=r.num(1),amount=r.num(16)))
    state.update(id=r.num(8), yes=r.num(16), no=r.num(16), held=r.num(16))
    decided = r.num(1)
    assert decided in (0, 1), "invalid decision flag"
    state["decided"] = bool(decided)
    state["awaiting_population"] = bool(r.num(1))
    state["callback_attempt"] = r.num(8)
    state["population"] = r.option(lambda:r.num(16))
    state.update(result_dispatched=bool(r.num(1)), awaiting_result=bool(r.num(1)), result_applied=bool(r.num(1)))
    r.end()
    return state


def decode_boosts(raw):
    r = Reader(raw)
    assert r.num(1) == ROLE_BOOSTS
    state = dict(wallet=address_text(r.take(64)), mining_root=address_text(r.take(64)),
                 offers=r.num(4), deals=r.num(4), since=r.num(8), accrued=r.num(16), balance=r.num(16),
                 level=r.num(1), locked=r.num(16))
    state["wallet_key"] = r.option(lambda: r.take(32))
    state["root_level"] = r.option(lambda: r.num(1))
    state["epoch_start"], state["epoch_start_old"] = r.num(8), r.num(8)
    for k in ("taps", "old_taps"):
        n = r.num(2)
        assert n & BOOSTS_WORK_PROVIDER, "unsupported providerless portions"
        state[k + "_code"] = r.take(32) if n & BOOSTS_WORK_CODE else bytes(32)
        state[k] = [dict(level=r.num(1), amount=r.num(16), provider=r.take(32))
                    for _ in range(n & ~(BOOSTS_WORK_PROVIDER | BOOSTS_WORK_CODE))]
    state["catalog"] = r.address()
    state["purchases"] = []
    count = r.num(1)
    assert count <= MAMABOARD_LEVELS - 1 - CERTAIN_LEVEL, "invalid purchase receipt count"
    for _ in range(count):
        packed = r.num(1)
        purchase = dict(before=packed & 127, root_sent=not bool(packed & 128), balance=r.num(16), price=r.num(8))
        assert CERTAIN_LEVEL <= purchase["before"] < MAMABOARD_LEVELS - 1, "invalid purchase receipt level"
        assert not state["purchases"] or state["purchases"][-1]["before"] < purchase["before"], "unordered purchase receipts"
        state["purchases"].append(purchase)
    state["generation"] = r.num(4)
    flag = r.num(1)
    assert flag in (0, 1), "invalid failed attempt flag"
    state["failure"] = None
    if flag:
        generation, packed = r.num(4), r.num(1)
        state["failure"] = dict(generation=generation, before=packed & 127, root_sent=not bool(packed & 128), balance=r.num(16), price=r.num(8), reset=r.num(1))
        assert state["failure"]["generation"] < state["generation"], "invalid failed attempt generation"
        assert CERTAIN_LEVEL <= state["failure"]["before"] < MAMABOARD_LEVELS - 1, "invalid failed attempt level"
        assert state["failure"]["reset"] <= state["failure"]["before"], "invalid reset level"
    state["credited_through"] = r.num(8)
    state["votes"], state["pending_votes"] = [], []

    def vote_record():
        v = dict(id=r.num(8), proposal=r.address(), choice=r.num(1), locked=r.num(16), free=r.num(16))
        assert v["locked"] + v["free"] > 0, "empty vote record"
        return v

    if raw[r.pos:r.pos + 4] == b"\xff\xff\xff\xff":
        r.num(4)
        state["votes"] = [vote_record() for _ in range(r.num(2))]
        assert len({(v["id"], v["choice"]) for v in state["votes"]}) == len(state["votes"]), "repeated vote record"
        for _ in range(r.num(2)):
            record, reclaim, callback_id = vote_record(), r.num(1), r.num(8)
            assert reclaim in (0, 1, 2, 3), "invalid reclaim flag"
            if reclaim == 3:
                known = next((v for v in state["votes"] if (v["id"], v["choice"]) ==
                              (record["id"], record["choice"])), None)
                if known is None:
                    state["votes"].append(record)
                else:
                    assert known["proposal"] == record["proposal"], "conflicting vote proposal"
                    known["locked"] += record["locked"]
                    known["free"] += record["free"]
            elif reclaim != 2:
                state["pending_votes"].append(dict(record=record, reclaim=bool(reclaim), callback_id=callback_id))
    state["migration"] = None
    if raw[r.pos:r.pos + 4] == b"MIG1":
        r.take(4)
        state["migration"] = _boosts_migration_state(r)
    assert raw[r.pos:r.pos + 4] == b"ELVL", "missing membership"
    assert state["wallet_key"] is not None, "missing constructor key"
    if raw[r.pos:r.pos + 4] == b"ELVL":
        r.take(4)
        def effective():
            v = dict(epoch=r.num(8), level=r.num(1))
            assert v["epoch"] % 1000 == 0 and v["level"] < MAMABOARD_LEVELS
            return v
        def pending():
            packed_epoch = r.num(8)
            v = dict(sent_epoch=packed_epoch & ~1, level=r.num(1), unlocked=r.num(16), imported=r.num(16))
            if packed_epoch & 1:
                assert v["level"] == v["unlocked"] == v["imported"] == 0
                v["initial_join"] = True
            assert v["sent_epoch"] % 1000 == 0 and v["level"] < MAMABOARD_LEVELS
            assert not (v["unlocked"] and v["imported"])
            return v
        state["membership"] = dict(previous=r.option(effective), effective=r.option(effective),
                                   pending=r.option(pending), unlocked=r.num(16), imported=r.num(16))
        prev, cur = state["membership"]["previous"], state["membership"]["effective"]
        assert prev is None or cur is not None and prev["epoch"] < cur["epoch"]
    assert r.pos == len(raw)
    return state


def _boosts_migration_state(r):
    key, phase = r.take(32), r.num(1)
    phases = {1: "awaiting_data", 2: "pending", 3: "active", 4: "cancelled", 5: "awaiting_key"}
    assert phase in phases, "invalid Boosts migration phase"
    key = key if any(key) else None
    if phase == 5:
        assert key is None, "unexpected migration key while awaiting publication"
    if phase in (1, 2, 3):
        assert key is not None, "missing captured migration key"
    if phase in (2, 3):
        data = _migration_data(r)
    else:
        assert r.take(269) == bytes(269), "nonzero unused migration fields"
        data = None
    return dict(key=key, phase=phases[phase], data=data)
