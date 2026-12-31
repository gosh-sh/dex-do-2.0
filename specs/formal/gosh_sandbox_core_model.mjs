import assert from "node:assert/strict";

// Bounded traces for the candidate at 3b10ffe5. The previous projection and
// its historical evidence remain at this path in that tree. Monetary values
// below are fixture units, and original identities stand for authenticated
// native inputs. See the separate assertions in checkStep and trace.

const customer = "customer-wallet";
const seller = "selected-seller-wallet";
const foreign = "other-wallet";
const processor = "inference-seller-wallet";
const book = "original-book";
const stream = "original-stream";
const orderingWallet = "original-ordering-wallet";
const terms = { seller, customer, rent: 3, duration: 2, order: "funded-order" };
const r2Message = "original-paid-r2";
const certificationMessage = "original-certified-recording";
const releaseMessage = "closed-order-release";
const opening = "committed-delivery";
const artifact = "customer-output";
const demand = {
  order: terms.order, vmSource: terms.order, derivedAddress: terms.order,
  eventClass: "created", topicOrder: terms.order, packageTopic: "pinned-package",
  initResult: "committed", finalizedEvent: true, finalizedView: true,
  package: "pinned-package", selection: "pinned-selected-code", descriptor: "pinned-descriptor",
  owner: customer, fixedSeller: seller, initBody: "original-order-init",
};

function eligibleDemand(candidate, actor, read, requiredFunding) {
  return read?.order === terms.order && read.vmSource === read.order &&
    read.derivedAddress === read.order && read.eventClass === "created" &&
    read.topicOrder === read.order && read.packageTopic === read.package &&
    read.package === demand.package && read.selection === demand.selection &&
    read.descriptor === demand.descriptor && read.finalizedEvent && read.finalizedView &&
    read.initResult === "committed" && read.initBody === demand.initBody &&
    read.owner === terms.customer && read.fixedSeller === terms.seller && actor === read.fixedSeller &&
    candidate.phase === "pending" && candidate.balance >= terms.rent + requiredFunding;
}

function initial(route) {
  return {
    route, now: 0, order: { phase: "uninitialized", balance: 0, delivery: null },
    allocation: { held: false, wallet: null, r2: null, create: null, resources: [], boot: false,
      certified: null, r7: null, release: null, disposal: false, absent: false, signed: null },
    guest: { phase: "dormant", channel: null, attempts: 0, workload: "idle", kernelResult: null, installed: [], data: null, poweroff: false,
      effective: null, clockReady: false, authorityCurrent: false, terminalCutoff: null },
    obtained: null, upload: null, covered: false, payments: {}, b6: {}, native: {}, trace: [],
  };
}

function stop(guest) {
  if (guest.phase === "dormant" || guest.phase === "live") {
    guest.phase = "stopping";
    guest.channel = null;
  }
}

// S3/P13: observed effective time and current authority are not a native
// wall-time upper bound. An observed terminal retirement can only tighten.
function observedGate(g, order) {
  return g.effective !== null && g.clockReady && g.authorityCurrent &&
    g.effective < order.end && (g.terminalCutoff === null || g.effective < g.terminalCutoff);
}
function stopAtKnown(g, order) {
  if (g.effective !== null && ((order.delivery !== null && g.effective >= order.end) ||
      (g.terminalCutoff !== null && g.effective >= g.terminalCutoff))) stop(g);
}

function executeOrder(s, input) {
  const { action, actor, fee, id, actual = "committed" } = input;
  const order = s.order;
  const a = s.allocation;
  const phase = order.phase;
  const before = order.balance;
  const available = before - fee;
  const amount = action === "deliver" ? terms.rent :
    action === "close" || action === "sweep" ? available : 0;
  const pendingCancel = action === "close" && phase === "pending";
  const authorized = {
    init: phase === "uninitialized" && actor === customer && input.original === terms.order &&
      input.pinned === true && available >= terms.rent + input.requiredFunding,
    deliver: phase === "pending" && actor === seller && a.signed === input.opening &&
      a.signed !== null && !a.disposal && available >= terms.rent &&
      (s.route === "direct" || a.r7 === "recorded"),
    close: (pendingCancel && actor === customer && available >= terms.rent) ||
      (phase === "active" && (actor === customer || s.now >= order.end)),
    sweep: phase === "closed" && actor === customer && available > 0,
    release: phase === "closed" && s.route === "module" && a.r7 === "recorded" &&
      input.target === r2Message && a.release === null,
  }[action];

  if (actual === "unknown") return { status: "unknown" };
  if (id in s.native) return { status: "duplicate" };
  if (fee > before) return { status: "refused" };

  order.balance = available;
  const commit = authorized && actual === "committed";
  const effect = { status: commit ? "committed" : "refused", id, action, actor, phase, before, fee,
    amount: 0, principal: 0, recipient: null, outbound: null, at: s.now };
  s.native[id] = { source: terms.order, effect };
  if (!commit) return effect;

  order.balance -= amount;
  effect.amount = amount;
  effect.outbound = amount > 0 ? `w2:${id}` : null;
  effect.principal = action === "deliver" || pendingCancel ? terms.rent : 0;
  effect.recipient = action === "deliver" ? seller : amount > 0 ? customer : null;
  if (action === "init") order.phase = "pending";
  if (action === "deliver") {
    order.phase = "active";
    order.delivery = a.signed;
    order.end = s.now + terms.duration;
  }
  if (action === "close") order.phase = "closed";
  if (action === "release") a.release = { id, target: input.target, accepted: false };
  return effect;
}

function apply(s, input) {
  const { type, actor } = input;
  const order = s.order;
  const a = s.allocation;
  const g = s.guest;
  const pending = order.phase === "pending";
  const live = g.phase === "live" && g.channel === order.delivery && observedGate(g, order) &&
    a.resources.includes("machine") && actor === customer && input.opening === order.delivery;
  const accepted = { status: "accepted" };
  const denied = { status: "denied" };
  switch (type) {
    case "credit":
      order.balance += input.amount;
      return accepted;
    case "order":
      return executeOrder(s, input);
    case "admit":
      if (!eligibleDemand(order, actor, input.read, input.requiredFunding) || a.held || a.absent ||
          input.occupied >= input.capacity) return denied;
      a.held = true;
      return accepted;
    case "walletInit":
      if (s.route !== "module" || !a.held || !pending || a.wallet !== null ||
          actor !== orderingWallet || input.result !== "committed") return denied;
      a.wallet = actor;
      return accepted;
    case "submitR2":
      if (s.route !== "module" || !a.held || !pending || a.r2 !== null ||
          actor !== orderingWallet || a.wallet !== actor || input.id !== r2Message) return denied;
      a.r2 = { id: input.id, result: "unknown" };
      return accepted;
    case "externalPaidR2":
      if (s.route !== "module" || order.phase !== "uninitialized" || a.r2 !== null ||
          input.id !== r2Message || actor !== orderingWallet) return denied;
      a.wallet = actor;
      a.r2 = { id: input.id, result: "paid" };
      return accepted;
    case "r2Result":
      if (a.r2?.id !== input.id || a.r2.result !== "unknown" || input.result === "unknown") {
        return denied;
      }
      a.r2.result = input.result;
      return accepted;
    case "create":
      if (!eligibleDemand(order, seller, input.read, input.requiredFunding) ||
          !a.held || a.create !== null || a.disposal ||
          (s.route === "module" && a.r2?.result !== "paid")) return denied;
      a.create = { id: input.id, result: "unknown" };
      return accepted;
    case "allocation":
      if (a.create?.id !== input.id || a.create.result !== "unknown" || input.scope !== terms.order) {
        return denied;
      }
      a.create.result = input.resources.length ? "allocated" : "absent";
      a.resources = [...input.resources];
      return accepted;
    case "boot":
      if (!pending || !a.resources.includes("machine") || a.disposal || g.phase !== "dormant" ||
          input.original !== terms.order || input.release !== "admitted-k3" ||
          input.allocation !== a.create?.id ||
          (s.route === "module" && (input.r2 !== r2Message || a.r2?.result !== "paid")) ||
          (s.route === "direct" && input.r2 !== null)) return denied;
      a.boot = true;
      return accepted;
    case "certify":
      if (s.route !== "module" || !a.boot || a.disposal ||
          input.cause !== r2Message || input.message !== certificationMessage) return denied;
      a.certified = input.message;
      return accepted;
    case "record":
      if (!a.certified || a.r7 !== null || input.cause !== a.certified) return denied;
      a.r7 = "recorded";
      return accepted;
    case "prepare":
      if (!pending || actor !== seller || !a.boot || a.disposal || a.signed !== null ||
          g.phase !== "dormant" || (s.route === "module" && a.r7 !== "recorded")) return denied;
      a.signed = input.opening;
      return accepted;
    case "acceptRelease":
      if (!a.release || a.release.id !== input.cause || a.release.target !== input.order ||
          actor !== terms.order || a.r7 !== "recorded" || a.release.accepted) return denied;
      a.release.accepted = true;
      return accepted;
    case "dispose":
      if (!a.held || a.disposal) return denied;
      if (s.route === "module") {
        if (actor !== orderingWallet || a.r2?.result !== "paid" || input.cause !== r2Message) {
          return denied;
        }
        if (a.r7 === "recorded" && !a.release?.accepted) return denied;
        if (a.r7 === null) a.r7 = "frozen";
      } else if (actor !== seller || (order.phase !== "closed" && (!pending || a.signed))) {
        return denied;
      }
      a.disposal = true;
      return accepted;
    case "deleteObservation":
      if (!a.disposal || input.scope !== terms.order || input.result !== "absent" ||
          !a.resources.includes(input.resource)) return denied;
      a.resources = a.resources.filter(item => item !== input.resource);
      return accepted;
    case "absence":
      if (!a.disposal || input.scope !== terms.order || a.create?.result === "unknown" ||
          a.resources.length || a.absent) return denied;
      a.held = false;
      a.absent = true;
      return accepted;
    case "startWorkload":
      if (g.phase !== "dormant" || g.workload !== "idle" || order.phase !== "active" ||
          actor !== customer || input.opening !== order.delivery || !observedGate(g, order) ||
          !a.boot || !a.resources.includes("machine")) return denied;
      g.workload = "starting";
      return accepted;
    case "finishStart":
      if (g.workload !== "starting" || !["dormant", "stopping"].includes(g.phase) ||
          !["running", "no-context"].includes(input.result)) return denied;
      g.workload = input.result === "running" ? "running" : "idle";
      return accepted;
    case "noWorkloadTerminal":
      if (g.phase !== "stopping" || g.workload !== "idle" || g.attempts !== 0) return denied;
      g.phase = "terminal";
      g.kernelResult = "not-needed";
      g.poweroff = true;
      return accepted;
    case "session":
      if (g.phase !== "dormant" || g.workload !== "running" || order.phase !== "active" || actor !== customer ||
          input.opening !== order.delivery || input.qualification !== "live-evidence" ||
          !observedGate(g, order) || !a.resources.includes("machine")) return denied;
      g.phase = "live";
      g.channel = input.opening;
      return accepted;
    case "work":
      if (!live) return denied;
      g.data = artifact;
      return { status: "private", output: "ordinary-output" };
    case "install":
      if (!live || input.scope !== "workspace" || g.installed.includes(input.package)) return denied;
      g.installed.push(input.package);
      return { status: "private" };
    case "run":
      if (!live || !g.installed.includes(input.package) || input.scope !== "workspace") return denied;
      g.data = artifact;
      return { status: "private", output: "opaque-workload-output" };
    case "remove":
      if (!live || !g.installed.includes(input.package)) return denied;
      g.installed = g.installed.filter(item => item !== input.package);
      return { status: "private" };
    case "retrieve":
      if (!live || g.data !== input.bytes) return denied;
      s.obtained = { bytes: input.bytes, owner: actor };
      return { status: "private", bytes: input.bytes };
    case "time":
      s.now += 1; // actual native time, not necessarily yet observed
      return accepted;
    case "observeClock":
      if (!a.boot || !["dormant","live"].includes(g.phase)) return denied;
      if (input.result === "valid") {
        g.effective = Math.max(g.effective ?? 0, s.now);
        g.clockReady = true;
        g.authorityCurrent = true; // independently authenticated current view
      } else if (input.result === "contradictory") {
        g.clockReady = false;
        g.authorityCurrent = false;
      } else if (input.result === "unopenable-policy") {
        g.authorityCurrent = false; // no current K4 opening; existing cutoff is unchanged
      } else if (input.result !== "outage") return denied;
      stopAtKnown(g, order);
      return accepted;
    case "elapsed":
      if (g.effective === null || !["dormant","live"].includes(g.phase)) return denied;
      g.effective++;
      stopAtKnown(g, order);
      return accepted;
    case "retirementCutoff":
      if (!a.boot || !["dormant","live"].includes(g.phase) || !input.authenticated ||
          !Number.isSafeInteger(input.cutoff) || input.cutoff < 0) return denied;
      g.terminalCutoff = Math.min(g.terminalCutoff ?? Infinity, input.cutoff);
      stopAtKnown(g, order);
      return accepted;
    case "observeStop":
      if (!a.resources.includes("machine") || (input.reason === "closed" && order.phase !== "closed")) return denied;
      stop(g);
      return accepted;
    case "teardown":
      if (g.phase !== "stopping" || g.workload !== "running" || g.attempts >= 2 ||
          !["confirmed", "failed"].includes(input.result)) return denied;
      g.attempts++;
      g.kernelResult = input.result;
      if (input.result === "confirmed") { g.phase = "terminal"; g.workload = "idle"; }
      else if (g.attempts === 2) g.phase = "machine-error";
      g.poweroff = g.phase !== "stopping";
      return accepted;
    case "upload":
      if (s.obtained?.bytes !== input.bytes || s.obtained.owner !== actor || s.upload) return denied;
      s.upload = { bytes: input.bytes, owner: actor, status: "unknown" };
      return accepted;
    case "storageResult":
      if (s.upload?.bytes !== input.bytes || s.upload.owner !== actor ||
          s.upload.status !== "unknown" || input.observation !== "confirmed-storage") return denied;
      s.upload.status = "confirmed";
      return accepted;
    case "cover":
      if (!live || input.book !== book || input.stream !== stream) return denied;
      s.covered = true;
      return accepted;
    case "s3":
      if (!s.covered || input.stream !== stream || input.id in s.payments) return denied;
      s.payments[input.id] = input;
      return accepted;
    case "b6": {
      const paid = s.payments[input.cause];
      if (!paid || input.sender !== paid.stream || input.cause in s.b6) return denied;
      if (input.result === "unknown") return { status: "unknown" };
      // payoutFunding is the approved fixed G6 outgoing funding, not a route price.
      const free = input.balance - input.keep - input.protected - input.b10 - input.payoutFunding;
      const eligible = paid.paid === paid.due && paid.paid > 0 && [1, 6].includes(paid.status) &&
        paid.tokens > 0 && 2 * paid.price < 3 * input.historicalK &&
        input.historicalSellers.some(wallet => wallet !== paid.processor) &&
        paid.buyer !== seller && paid.processor !== seller && paid.buyer !== paid.processor;
      const b9 = eligible && input.result === "committed"
        ? Math.max(0, Math.min(Math.floor(input.commission * paid.bp / 10000), free)) : 0;
      const effects = input.result === "committed" && input.b10 > 0 ? [{ kind: "B10", amount: input.b10 }] : [];
      if (b9 > 0) effects.push({ kind: "B9", amount: b9, recipient: seller });
      s.b6[input.cause] = { status: input.result, effects };
      return s.b6[input.cause];
    }
    default:
      throw new Error(`unmodeled action ${type}`);
  }
}

// Independent FR-01/02/03/04/05/06/07/10/11/12 projections and exact fixture
// oracles below are applied to effects and old/new state, not guard results.
function checkStep(before, after, input, effect) {
  if (!before.allocation.held && after.allocation.held) {
    assert.deepEqual(input.read, demand, "FR-01 original authenticated demand");
    assert.equal(input.actor, terms.seller, "FR-01 fixed seller admission");
    assert.ok(input.occupied < input.capacity, "FR-02 admission-time capacity");
  }
  if (input.type === "order" && effect.id) {
    assert.equal(after.order.balance + effect.fee + effect.amount, before.order.balance, "FR-05 debit");
    assert.ok(effect.outbound === null || effect.outbound !== effect.id, "FR-05 original outbound ID");
    if (effect.status === "refused") {
      assert.deepEqual({ ...after.order, balance: before.order.balance }, before.order, "FR-05 atomic refusal");
      assert.equal(effect.amount, 0, "FR-05 no outgoing effect");
      assert.deepEqual(after.allocation, before.allocation, "FR-05 no release on refusal");
    }
    if (effect.status === "committed" && effect.action === "deliver") {
      assert.equal(effect.recipient, terms.seller, "FR-03 fixed seller");
      assert.equal(effect.amount, terms.rent, "FR-04 full paid term");
      assert.equal(after.order.delivery, before.allocation.signed, "FR-03 original opening");
      assert.equal(after.order.end, before.now + terms.duration, "FR-03 paid end");
    }
    if (effect.status === "committed" && effect.action === "close" && before.order.phase === "pending") {
      assert.equal(effect.principal, terms.rent, "FR-04 original principal");
      assert.equal(effect.recipient, terms.customer, "FR-04 original customer");
      assert.equal(effect.amount, before.order.balance - effect.fee, "FR-04 aggregate cancellation");
    }
  }
  if (effect.status === "private") {
    assert.equal(before.guest.phase, "live", "FR-06 live authority");
    assert.equal(before.guest.channel, before.order.delivery, "FR-06 actual delivery");
    assert.notEqual(before.guest.effective, null, "FR-06 first valid observation");
    assert.equal(before.guest.clockReady, true, "FR-06 P13 ready");
    assert.equal(before.guest.authorityCurrent, true, "FR-06 current authority");
    assert.ok(before.guest.effective < before.order.end, "FR-06 observed paid cutoff");
    assert.ok(before.guest.terminalCutoff === null || before.guest.effective < before.guest.terminalCutoff, "FR-06 observed retirement cutoff");
    assert.equal(input.actor, terms.customer, "FR-06 exact customer");
  }
  if (input.type === "observeClock" && input.result === "unopenable-policy" && effect.status === "accepted") {
    assert.equal(after.guest.authorityCurrent, false, "D2 withhold new sensitive action");
    assert.equal(after.guest.terminalCutoff, before.guest.terminalCutoff, "D2 unknown opening does not invent a cutoff");
  }
  if (before.guest.effective !== null)
    assert.ok(after.guest.effective !== null && after.guest.effective >= before.guest.effective, "P13 nonregression");
  if (before.guest.terminalCutoff !== null)
    assert.ok(after.guest.terminalCutoff !== null && after.guest.terminalCutoff <= before.guest.terminalCutoff, "S3 retirement cannot extend");
  if (["stopping","terminal","machine-error"].includes(before.guest.phase))
    assert.ok(["stopping","terminal","machine-error"].includes(after.guest.phase), "S3 no stopped authority reacquisition");
  if (before.allocation.held && !after.allocation.held) {
    assert.equal(before.allocation.resources.length, 0, "FR-02 original resources reconciled");
    assert.notEqual(before.allocation.create?.result, "unknown", "FR-07 unknown create retains slot");
    assert.ok(after.allocation.absent, "FR-07 authenticated absence");
  }
  if (["terminal", "machine-error"].includes(before.guest.phase))
    assert.deepEqual(after.guest, before.guest, "S6 final local phase absorbing");
  if (after.guest.phase === "terminal") {
    assert.equal(after.guest.workload, "idle", "S6 no workload contexts");
    assert.equal(after.guest.channel, null, "S6 routes closed");
    if (before.guest.phase !== "terminal") {
      assert.equal(before.guest.phase, "stopping");
      if (after.guest.attempts === 0) {
        assert.equal(before.guest.workload, "idle", "S6 zero attempts requires independent idle state");
        assert.equal(after.guest.kernelResult, "not-needed");
      } else {
        assert.equal(before.guest.workload, "running");
        assert.equal(after.guest.kernelResult, "confirmed");
        assert.equal(after.guest.attempts, before.guest.attempts + 1);
      }
    }
  }
  if (after.guest.phase === "machine-error") {
    assert.equal(after.guest.attempts, 2, "S6 one retry");
    assert.equal(after.guest.channel, null, "S6 routes closed");
  }
  if (after.upload?.status === "confirmed") {
    assert.equal(after.upload.bytes, after.obtained.bytes, "FR-12 customer holds bytes");
  }
}

function trace(name, route, steps, verify) {
  let state = initial(route);
  for (const [input, expected] of steps) {
    const next = structuredClone(state);
    const effect = apply(next, input);
    assert.equal(effect.status, expected, `${name}/${input.type}`);
    checkStep(state, next, input, effect);
    next.trace.push({ input, effect });
    state = next;
  }
  const principal = Object.values(state.native).filter(({ effect }) => effect.principal > 0);
  assert.ok(principal.length <= 1, "FR-04 at most one original principal disposition");
  verify(state);
  return name;
}

const orderCall = (action, actor, fee, id, fields = {}) =>
  [{ type: "order", action, actor, fee, id, ...fields }, fields.expect ?? "committed"];
const provision = [
  [{ type: "credit", amount: 7 }, "accepted"],
  orderCall("init", customer, 1, "init", { original: terms.order, pinned: true, requiredFunding: 1 }),
];
const admit = [{ type: "admit", actor: seller, read: demand, occupied: 0, capacity: 1,
  requiredFunding: 1 }, "accepted"];
const launch = [
  [{ type: "create", id: "original-create", read: demand, requiredFunding: 1 }, "accepted"],
  [{ type: "allocation", id: "original-create", scope: terms.order,
    resources: ["machine", "image", "disk"] }, "accepted"],
];
const boot = r2 => [{ type: "boot", original: terms.order, release: "admitted-k3",
  allocation: "original-create", r2 }, "accepted"];
const prepare = [{ type: "prepare", actor: seller, opening }, "accepted"];
const deliver = orderCall("deliver", seller, 1, "rent", { opening });
const guest = type => ({ type, actor: customer, opening });
const direct = [...provision, admit, ...launch, boot(null), prepare];
const walletInit = [{ type: "walletInit", actor: orderingWallet, result: "committed" }, "accepted"];
const submitR2 = [{ type: "submitR2", actor: orderingWallet, id: r2Message }, "accepted"];
const commitR2 = [{ type: "r2Result", id: r2Message, result: "paid" }, "accepted"];
const paidR2 = [
  [{ ...submitR2[0] }, "denied"], walletInit, submitR2,
  [launch[0][0], "denied"],
  commitR2,
];
const moduleStart = [...provision, admit, ...paidR2, ...launch, boot(r2Message),
  [{ type: "certify", cause: r2Message, message: certificationMessage }, "accepted"]];
const paid = { type: "s3", id: "original-b6", stream, buyer: customer, processor, due: 4, paid: 4,
  status: 6, tokens: 1, price: 4, bp: 2500 };
const b6 = { type: "b6", cause: paid.id, sender: stream, commission: 8, keep: 2,
  protected: 2, b10: 1, balance: 8, payoutFunding: 2, historicalK: 3, historicalSellers: [foreign],
  result: "committed" };

const cases = [
  trace("A07/A08: cancel wins with residual and a later ordinary credit", "direct", [
    ...direct,
    orderCall("deliver", foreign, 0, "wrong-seller", { opening, expect: "refused" }),
    orderCall("close", customer, 1, "cancel"),
    orderCall("deliver", seller, 0, "late-rent", { opening, expect: "refused" }),
    [{ type: "credit", amount: 2 }, "accepted"],
    orderCall("sweep", customer, 1, "sweep"),
  ], s => {
    assert.equal(s.native.cancel.effect.amount, 5);
    assert.equal(s.native.cancel.effect.principal, 3);
    assert.equal(s.native.sweep.effect.principal, 0);
    assert.equal(s.native.sweep.effect.amount, 1);
  }),
  trace("A07/A12: native rollback charges fee and first session misses cutoff", "direct", [
    ...direct,
    orderCall("deliver", seller, 1, "native-abort", { opening, actual: "refused", expect: "refused" }),
    deliver,
    [{ type: "time" }, "accepted"], [{ type: "time" }, "accepted"],
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "denied"],
    [guest("work"), "denied"],
  ], s => assert.equal(s.guest.phase, "stopping")),
  trace("S6: no started workload permits zero-attempt terminal, not provider absence", "direct", [
    ...direct, deliver,
    [{ type: "observeStop", reason: "assignment-invalid" }, "accepted"],
    [{ type: "teardown", result: "confirmed" }, "denied"],
    [{ type: "noWorkloadTerminal" }, "accepted"],
    [guest("work"), "denied"],
  ], s => { assert.equal(s.guest.phase, "terminal"); assert.equal(s.guest.attempts, 0); assert.equal(s.allocation.absent, false); }),
  trace("S6: stop races unresolved start; successful late launch must be torn down", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "observeStop", reason: "assignment-invalid" }, "accepted"],
    [{ type: "noWorkloadTerminal" }, "denied"],
    [{ type: "teardown", result: "confirmed" }, "denied"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ type: "noWorkloadTerminal" }, "denied"],
    [{ type: "teardown", result: "confirmed" }, "accepted"],
    [guest("work"), "denied"],
  ], s => { assert.equal(s.guest.phase, "terminal"); assert.equal(s.guest.attempts, 1); }),
  trace("S6: stop races unresolved start; proved no contexts permits zero attempts", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "observeStop", reason: "assignment-invalid" }, "accepted"],
    [{ type: "noWorkloadTerminal" }, "denied"],
    [{ type: "finishStart", result: "no-context" }, "accepted"],
    [{ type: "noWorkloadTerminal" }, "accepted"],
    [guest("work"), "denied"],
  ], s => { assert.equal(s.guest.phase, "terminal"); assert.equal(s.guest.attempts, 0); }),
  trace("A03/A06: wrong identity, exhausted capacity and untrusted locator", "direct", [
    ...provision,
    ...[
      { vmSource: foreign }, { derivedAddress: foreign }, { eventClass: "foreign-event" },
      { topicOrder: foreign }, { packageTopic: "foreign-package" }, { finalizedEvent: false },
      { finalizedView: false }, { initResult: "uninitialized" }, { selection: "foreign-code" },
      { descriptor: "foreign-descriptor" }, { owner: foreign }, { initBody: "other-init" },
      { fixedSeller: foreign },
    ].map(changes => [{ ...admit[0], read: { ...demand, ...changes } }, "denied"]),
    [{ ...admit[0], actor: foreign }, "denied"],
    [{ ...admit[0], occupied: 1 }, "denied"],
    admit, ...launch,
    [{ ...boot(null)[0], original: "foreign-order" }, "denied"],
    [{ ...boot(null)[0], release: "foreign-k3" }, "denied"],
    [{ ...boot(null)[0], r2: r2Message }, "denied"],
    boot(null),
  ], s => assert.ok(s.allocation.boot)),
  trace("A04/A05: an external paid R2 does not authorize creation for a phantom order", "module", [
    [{ type: "externalPaidR2", actor: orderingWallet, id: r2Message }, "accepted"],
    [{ ...admit[0], read: { ...demand, initResult: "uninitialized" } }, "denied"],
    [launch[0][0], "denied"],
  ], s => assert.equal(s.allocation.held, false)),
  trace("A04/A05: original R2 resolves after cancellation without a new create", "module", [
    ...provision, admit, walletInit, submitR2,
    orderCall("close", customer, 1, "cancel"),
    commitR2,
    [launch[0][0], "denied"],
    [{ type: "dispose", actor: orderingWallet, cause: r2Message }, "accepted"],
    [{ type: "absence", scope: terms.order }, "accepted"],
  ], s => {
    assert.equal(s.allocation.create, null);
    assert.equal(s.allocation.r7, "frozen");
  }),
  trace("A09/A10: record wins, original CLOSED release required", "module", [
    ...moduleStart,
    [{ type: "record", cause: r2Message }, "denied"],
    [{ type: "record", cause: certificationMessage }, "accepted"],
    prepare, deliver,
    [{ type: "dispose", actor: orderingWallet, cause: r2Message }, "denied"],
    orderCall("close", customer, 1, "close"),
    orderCall("release", customer, 1, releaseMessage, { target: r2Message, expect: "refused" }),
    [{ type: "credit", amount: 2 }, "accepted"],
    orderCall("release", customer, 1, "funded-release", { target: r2Message }),
    [{ type: "acceptRelease", cause: "funded-release", actor: terms.order, order: "foreign" }, "denied"],
    [{ type: "acceptRelease", cause: "funded-release", actor: terms.order, order: r2Message }, "accepted"],
    [{ type: "dispose", actor: orderingWallet, cause: r2Message }, "accepted"],
  ], s => assert.equal(s.native.close.effect.principal, 0)),
  trace("A10/A11: freeze wins and a late create keeps the slot charged", "module", [
    ...provision, admit, ...paidR2, launch[0],
    [{ type: "dispose", actor: orderingWallet, cause: r2Message }, "accepted"],
    [{ type: "absence", scope: terms.order }, "denied"],
    launch[1],
    [{ type: "record", cause: certificationMessage }, "denied"],
    ...["machine", "image", "disk"].map(resource => [{ type: "deleteObservation",
      scope: terms.order, resource, result: "absent" }, "accepted"]),
    [{ type: "absence", scope: terms.order }, "accepted"],
  ], s => {
    assert.equal(s.allocation.r7, "frozen");
    assert.equal(s.allocation.held, false);
  }),
  trace("A10: authenticated freeze wins against an already prepared recording", "module", [
    ...moduleStart,
    [{ type: "dispose", actor: orderingWallet, cause: r2Message }, "accepted"],
    [{ type: "record", cause: certificationMessage }, "denied"],
    [{ type: "prepare", actor: seller, opening }, "denied"],
  ], s => {
    assert.ok(s.allocation.certified);
    assert.equal(s.allocation.r7, "frozen");
  }),
  trace("S3/P13: native ahead, absent/contradictory authority and known cutoff", "direct", [
    ...direct, deliver,
    [{ ...guest("session"), qualification: "live-evidence" }, "denied"],
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "accepted"],
    [{ type: "time" }, "accepted"], [{ type: "time" }, "accepted"],
    [{ type: "observeClock", result: "outage" }, "accepted"],
    [guest("work"), "private"], // no unsupported actual-time upper-bound theorem
    [{ type: "observeClock", result: "contradictory" }, "accepted"],
    [guest("work"), "denied"],
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("work"), "denied"],
  ], s => assert.equal(s.guest.phase, "stopping")),
  trace("S3 D2: unopenable current K4 policy withholds work without changing cutoff", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "accepted"],
    [{ type: "retirementCutoff", cutoff: 1, authenticated: true }, "accepted"],
    [{ type: "observeClock", result: "unopenable-policy" }, "accepted"],
    [guest("work"), "denied"],
    [{ type: "observeClock", result: "outage" }, "accepted"],
    [guest("work"), "denied"],
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("work"), "private"],
    [{ type: "elapsed" }, "accepted"],
    [guest("work"), "denied"],
  ], s => { assert.equal(s.guest.terminalCutoff, 1); assert.equal(s.guest.phase, "stopping"); }),
  trace("S3/P13: earlier known retirement, stale extension and elapsed equality", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "accepted"],
    [{ type: "retirementCutoff", cutoff: 1, authenticated: true }, "accepted"],
    [{ type: "retirementCutoff", cutoff: 3, authenticated: true }, "accepted"],
    [guest("work"), "private"],
    [{ type: "elapsed" }, "accepted"],
    [guest("work"), "denied"],
  ], s => { assert.equal(s.guest.phase, "stopping"); assert.equal(s.guest.terminalCutoff, 1); }),
  trace("S6/X5/X8: confined opaque output, teardown failure, customer S3", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "accepted"],
    [{ ...guest("run"), scope: "workspace", package: "tool" }, "denied"],
    [{ ...guest("install"), scope: "workspace", package: "tool" }, "private"],
    [{ ...guest("run"), scope: "workspace", package: "tool" }, "private"],
    [{ ...guest("retrieve"), bytes: artifact }, "private"],
    [{ type: "observeStop", reason: "assignment-invalid" }, "accepted"],
    [{ ...guest("retrieve"), bytes: artifact }, "denied"],
    [{ type: "teardown", result: "failed" }, "accepted"],
    [{ type: "teardown", result: "failed" }, "accepted"],
    [{ type: "upload", actor: customer, bytes: artifact }, "accepted"],
    [{ type: "storageResult", actor: customer, bytes: artifact, observation: "request-sent" }, "denied"],
    [{ type: "storageResult", actor: customer, bytes: artifact, observation: "confirmed-storage" }, "accepted"],
  ], s => {
    assert.equal(s.guest.phase, "machine-error");
    assert.equal(s.allocation.absent, false);
    assert.equal(s.upload.status, "confirmed");
  }),
  trace("A15/X7: actual B6 after B10, native refusal, capped S3", "direct", [
    ...direct, deliver,
    [{ type: "observeClock", result: "valid" }, "accepted"],
    [guest("startWorkload"), "accepted"],
    [{ type: "finishStart", result: "running" }, "accepted"],
    [{ ...guest("session"), qualification: "live-evidence" }, "accepted"],
    [{ ...guest("cover"), book, stream }, "accepted"],
    [paid, "accepted"],
    [{ ...b6, sender: foreign }, "denied"],
    [{ ...b6, result: "unknown" }, "unknown"],
    [b6, "committed"], [b6, "denied"],
    [{ ...paid, id: "capped", paid: 1 }, "accepted"],
    [{ ...b6, cause: "capped" }, "committed"],
    [{ ...paid, id: "refused" }, "accepted"],
    [{ ...b6, cause: "refused", result: "refused" }, "refused"],
  ], s => {
    assert.deepEqual(s.b6[paid.id].effects, [
      { kind: "B10", amount: 1 }, { kind: "B9", amount: 1, recipient: seller },
    ]);
    assert.deepEqual(s.b6.capped.effects, [{ kind: "B10", amount: 1 }]);
    assert.deepEqual(s.b6.refused.effects, []);
  }),
];

for (const name of cases) console.log(name);
