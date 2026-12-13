// ADR-0053 (+ the 2026-11 forwarded-session amendment) — Quint model of the
// SSH signing oracle's pure policy core, src/kow/sshagent/policy.py
// decide_sign().
//
// Why a model and not only tests. decide_sign answers one question — "do we
// put this private key to work on these bytes?" — over a product of six
// independent inputs (key match, username pin, service, session-bind match,
// host pin, forwarding, plus the two opt-outs). The Python suite enumerates
// that product once; this model re-states the SAFETY PROPERTIES separately
// from the control flow that implements them, and checks them against a
// random walk. A refactor that reorders the gates and still satisfies every
// example test can still break an invariant here.
//
// Checked two ways:
//   1. `quint test --main=sshSignTests specs/ssh_sign.qnt` — the named
//      scenarios (the attack, the opt-in, the near-misses).
//   2. `quint run --main=sshSignSpec --invariant=allSshGates specs/ssh_sign.qnt`
//      — random exploration of the request space against every invariant.
//
// Scope: the pure verdict. Wire parsing, SO_PEERCRED admission, the vault
// fetch and the G6 audit ordering are execution-layer concerns covered by
// tests/test_sshagent*.py, not modelled here.

module ssh_sign_model {
  // ── Types ────────────────────────────────────────────────────────────
  // pins == Set() means "pins nothing" (only reachable alongside
  // allowUnbound, which config validation enforces).
  // users == Set() means "any username" (Python's None).
  type Binding = {
    name: str,
    pubKey: str,
    pins: Set[str],
    users: Set[str],
    allowUnbound: bool,
    allowForwarded: bool
  }

  // method is "publickey" or "hostbound". hostKey == "" means the field is
  // absent, which is the only legal shape for plain publickey.
  type Userauth = {
    sessionId: str,
    user: str,
    service: str,
    method: str,
    pubKey: str,
    hostKey: str
  }

  type SessionBind = { hostKey: str, sessionId: str, forwarding: bool }

  // haveMatch records whether a verified session-bind matched this request's
  // session id; matchedForwarded is only meaningful when it did.
  type Verdict = {
    allowed: bool,
    reason: str,
    bindingName: str,
    matchedHostKey: str,
    matchedForwarded: bool,
    haveMatch: bool
  }

  pure val PERMITTED_SERVICE = "ssh-connection"

  // ── Pure helpers (mirror policy.py) ──────────────────────────────────
  pure def keyMatches(bs: List[Binding], key: str): List[Binding] =
    bs.select(b => b.pubKey == key)

  pure def bindsFor(binds: List[SessionBind], sessionId: str): List[SessionBind] =
    binds.select(sb => sb.sessionId == sessionId)

  pure def userPermitted(b: Binding, user: str): bool =
    b.users == Set() or b.users.contains(user)

  pure def noVerdict(reason: str, name: str): Verdict =
    { allowed: false, reason: reason, bindingName: name,
      matchedHostKey: "", matchedForwarded: false, haveMatch: false }

  // ── decide_sign() — the gates, in production order ───────────────────
  // uaPresent == false models a data blob that did not parse as an RFC 4252
  // publickey userauth request (the oracle refuses to sign what it cannot
  // read).
  // connForwarded is the CONNECTION-scoped fact: some verified session-bind on
  // this agent connection declared itself a forwarding binding. The OpenSSH
  // extension's flag "indicates whether this binding is for a forwarding
  // (true) or for an authentication attempt (false)", and the REMOTE host's
  // relayed bind reports false — so reading forwarding off the matched session
  // alone would miss the attack entirely. Modelled as a separate input for
  // exactly that reason.
  pure def decideSign(
    bs: List[Binding], key: str, ua: Userauth, uaPresent: bool,
    binds: List[SessionBind], connForwarded: bool
  ): Verdict = {
    val matches = keyMatches(bs, key)
    if (matches.length() == 0) noVerdict("unknown_key", "")
    else if (matches.length() > 1) noVerdict("duplicate_public_key_binding", "")
    else {
      val b = matches[0]
      // WHO: refuse anything we would not endorse for ANY destination.
      if (not(uaPresent)) noVerdict("not_userauth", b.name)
      else if (ua.pubKey != key) noVerdict("userauth_key_mismatch", b.name)
      else if (not(userPermitted(b, ua.user))) noVerdict("user_not_permitted", b.name)
      else if (ua.service != PERMITTED_SERVICE)
        noVerdict("userauth_service_not_permitted", b.name)
      else if (connForwarded and not(b.allowForwarded))
        // Connection-scoped, ahead of the session match: the asker is a
        // remote host, so allowed_uids no longer describes who is using the
        // key. Also closes the unbound opt-out on a forwarded connection.
        // The destination is looked up for REPORTING only (so the audit
        // record names the box the hop aimed at); it cannot change the
        // verdict. Mirrors the `aimed_at` lookup in policy.py.
        val aimed = bindsFor(binds, ua.sessionId)
        if (aimed.length() == 0)
          { allowed: false, reason: "forwarded_session_refused", bindingName: b.name,
            matchedHostKey: "", matchedForwarded: false, haveMatch: false }
        else
          { allowed: false, reason: "forwarded_session_refused", bindingName: b.name,
            matchedHostKey: aimed[0].hostKey, matchedForwarded: aimed[0].forwarding,
            haveMatch: true }
      else {
        val mb = bindsFor(binds, ua.sessionId)
        if (mb.length() == 0)
          // No destination proof. Signing anyway is the loud opt-out.
          if (b.allowUnbound)
            { allowed: true, reason: "sign_allowed_unbound_session", bindingName: b.name,
              matchedHostKey: "", matchedForwarded: false, haveMatch: false }
          else noVerdict("no_session_bind", b.name)
        else {
          val m = mb[0]
          // WHERE / WHO-IS-ASKING. Forwarding first: it describes the
          // requester, not the destination.
          if (m.forwarding and not(b.allowForwarded))
            { allowed: false, reason: "forwarded_session_refused", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: true, haveMatch: true }
          else if (not(b.pins.contains(m.hostKey)))
            { allowed: false, reason: "host_key_not_pinned", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
          else if (ua.method == "hostbound" and ua.hostKey != m.hostKey)
            { allowed: false, reason: "hostbound_host_key_mismatch", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
          else
            { allowed: true, reason: "sign_allowed", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
        }
      }
    }
  }
}

// ── The pre-amendment oracle, kept as a NEGATIVE CONTROL. ────────────────
// Identical to decideSign with the forwarding gate deleted — which is
// literally what the first draft of this oracle did. CI asserts this module VIOLATES
// noForwardedWithoutOptIn (the `must_violate` convention in
// .github/workflows/specs.yml). If it ever verifies clean, the invariant has
// gone vacuous and the real check above is worthless.
module ssh_sign_nogate {
  import ssh_sign_model.*

  pure def decideSignNoGate(
    bs: List[Binding], key: str, ua: Userauth, uaPresent: bool,
    binds: List[SessionBind], connForwarded: bool
  ): Verdict = {
    val matches = keyMatches(bs, key)
    if (matches.length() == 0) noVerdict("unknown_key", "")
    else if (matches.length() > 1) noVerdict("duplicate_public_key_binding", "")
    else {
      val b = matches[0]
      if (not(uaPresent)) noVerdict("not_userauth", b.name)
      else if (ua.pubKey != key) noVerdict("userauth_key_mismatch", b.name)
      else if (not(userPermitted(b, ua.user))) noVerdict("user_not_permitted", b.name)
      else if (ua.service != PERMITTED_SERVICE)
        noVerdict("userauth_service_not_permitted", b.name)
      else {
        val mb = bindsFor(binds, ua.sessionId)
        if (mb.length() == 0)
          if (b.allowUnbound)
            { allowed: true, reason: "sign_allowed_unbound_session", bindingName: b.name,
              matchedHostKey: "", matchedForwarded: false, haveMatch: false }
          else noVerdict("no_session_bind", b.name)
        else {
          val m = mb[0]
          // THE BUG: forwarding is observed and ignored.
          if (not(b.pins.contains(m.hostKey)))
            { allowed: false, reason: "host_key_not_pinned", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
          else if (ua.method == "hostbound" and ua.hostKey != m.hostKey)
            { allowed: false, reason: "hostbound_host_key_mismatch", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
          else
            { allowed: true, reason: "sign_allowed", bindingName: b.name,
              matchedHostKey: m.hostKey, matchedForwarded: m.forwarding, haveMatch: true }
        }
      }
    }
  }
}

// ── Random-exploration harness ───────────────────────────────────────────
module sshSignSpec {
  import ssh_sign_model.*

  pure val KEYS = Set("k_fleet", "k_other")
  pure val HOSTKEYS = Set("hk_mainframe", "hk_vps", "hk_evil")
  pure val USERS = Set("ansible", "root")
  pure val SERVICES = Set("ssh-connection", "ssh-userauth")
  pure val METHODS = Set("publickey", "hostbound")
  pure val SESSIONS = Set("s1", "s2")

  // Two bindings: the strict default, and a deliberate jump-host opt-in.
  // Both pin hk_mainframe only, so hk_vps and hk_evil are unpinned.
  pure val BINDINGS: List[Binding] = [
    { name: "FLEET", pubKey: "k_fleet", pins: Set("hk_mainframe"),
      users: Set("ansible"), allowUnbound: false, allowForwarded: false },
    { name: "JUMP", pubKey: "k_other", pins: Set("hk_mainframe"),
      users: Set(), allowUnbound: false, allowForwarded: true }
  ]

  var lastUa: Userauth
  var lastUaPresent: bool
  var lastKey: str
  var lastBinds: List[SessionBind]
  var lastConnFwd: bool
  var lastVerdict: Verdict

  pure val UA0: Userauth = { sessionId: "s1", user: "ansible",
    service: "ssh-connection", method: "publickey", pubKey: "k_fleet", hostKey: "" }

  action init = all {
    lastUa' = UA0,
    lastUaPresent' = true,
    lastKey' = "k_fleet",
    lastBinds' = [],
    lastConnFwd' = false,
    lastVerdict' = decideSign(BINDINGS, "k_fleet", UA0, true, [], false),
  }

  action step = {
    nondet key = oneOf(KEYS)
    nondet uaKey = oneOf(KEYS)
    nondet user = oneOf(USERS)
    nondet service = oneOf(SERVICES)
    nondet method = oneOf(METHODS)
    nondet session = oneOf(SESSIONS)
    nondet uaHost = oneOf(HOSTKEYS.union(Set("")))
    nondet present = oneOf(Set(true, false))
    // One session-bind, every shape: which session, which host, forwarded or
    // not, or no bind at all.
    nondet bindSession = oneOf(SESSIONS)
    nondet bindHost = oneOf(HOSTKEYS)
    nondet forwarded = oneOf(Set(true, false))
    nondet haveBind = oneOf(Set(true, false))
    nondet connFwd = oneOf(Set(true, false))
    val ua: Userauth = { sessionId: session, user: user, service: service,
      method: method, pubKey: uaKey, hostKey: uaHost }
    val binds: List[SessionBind] =
      if (haveBind) [{ hostKey: bindHost, sessionId: bindSession, forwarding: forwarded }]
      else []
    all {
      lastUa' = ua,
      lastUaPresent' = present,
      lastKey' = key,
      lastBinds' = binds,
      lastConnFwd' = connFwd,
      lastVerdict' = decideSign(BINDINGS, key, ua, present, binds, connFwd),
    }
  }

  // ── Invariants. Each recomputes its property from the INPUTS, not from
  // decideSign's control flow — that independence is the whole point. ────

  // THE AMENDMENT'S PROPERTY. kow never signs for a forwarded session
  // unless that binding opted in. This is the ChatGPT-Desktop class of
  // attack, stated as one line of logic.
  val noForwardedWithoutOptIn =
    (lastVerdict.allowed and
     (lastConnFwd or (lastVerdict.haveMatch and lastVerdict.matchedForwarded)))
      implies keyMatches(BINDINGS, lastKey)[0].allowForwarded

  // A signature is only ever produced toward a PINNED host key, or with the
  // explicit unbound opt-out (which pins nothing by construction).
  val allowedImpliesPinnedOrUnbound =
    lastVerdict.allowed implies (
      if (lastVerdict.haveMatch)
        keyMatches(BINDINGS, lastKey)[0].pins.contains(lastVerdict.matchedHostKey)
      else keyMatches(BINDINGS, lastKey)[0].allowUnbound
    )

  // Identity gates hold on every allowed verdict: the blob parsed, it names
  // the same key we are signing with, the username is permitted, and the
  // service is the one an SSH login uses.
  val allowedImpliesIdentityChecked =
    lastVerdict.allowed implies (
      lastUaPresent and
      lastUa.pubKey == lastKey and
      keyMatches(BINDINGS, lastKey).length() == 1 and
      userPermitted(keyMatches(BINDINGS, lastKey)[0], lastUa.user) and
      lastUa.service == PERMITTED_SERVICE
    )

  // Hostbound userauth: the host key inside the signed bytes equals the host
  // key the session was cryptographically bound to.
  val hostboundConsistent =
    (lastVerdict.allowed and lastUa.method == "hostbound" and lastVerdict.haveMatch)
      implies lastUa.hostKey == lastVerdict.matchedHostKey

  // An unknown or ambiguous key never names a binding — a refusal must not
  // disclose which binding it might have been.
  val refusalNamesNothingOnKeyFailure =
    (lastVerdict.reason == "unknown_key" or
     lastVerdict.reason == "duplicate_public_key_binding")
      implies lastVerdict.bindingName == ""

  // Nothing is allowed without a reason drawn from the closed allow set.
  val allowedReasonsAreClosed =
    lastVerdict.allowed implies
      (lastVerdict.reason == "sign_allowed" or
       lastVerdict.reason == "sign_allowed_unbound_session")

  val allSshGates = and {
    noForwardedWithoutOptIn,
    allowedImpliesPinnedOrUnbound,
    allowedImpliesIdentityChecked,
    hostboundConsistent,
    refusalNamesNothingOnKeyFailure,
    allowedReasonsAreClosed,
  }
}

// ── Named scenarios: the report, the opt-in, and the near-misses. ────────
module sshSignTests {
  import ssh_sign_model.*

  pure val STRICT: Binding = { name: "FLEET", pubKey: "k", pins: Set("hk_mainframe"),
    users: Set(), allowUnbound: false, allowForwarded: false }
  pure val JUMP: Binding = { name: "JUMP", pubKey: "k", pins: Set("hk_mainframe"),
    users: Set(), allowUnbound: false, allowForwarded: true }
  pure val UNBOUND: Binding = { name: "LEGACY", pubKey: "k", pins: Set(),
    users: Set(), allowUnbound: true, allowForwarded: false }

  pure val UA: Userauth = { sessionId: "s1", user: "ansible",
    service: "ssh-connection", method: "publickey", pubKey: "k", hostKey: "" }

  pure def localBind(h: str): SessionBind =
    { hostKey: h, sessionId: "s1", forwarding: false }
  pure def fwdBind(h: str): SessionBind =
    { hostKey: h, sessionId: "s1", forwarding: true }

  // The attack: a forwarded socket asks for a signature toward a host the
  // binding DOES pin. Refused anyway.
  run forwardedTowardPinnedHostIsRefusedTest =
    assert(decideSign([STRICT], "k", UA, true, [fwdBind("hk_mainframe")], false)
             == { allowed: false, reason: "forwarded_session_refused", bindingName: "FLEET",
                  matchedHostKey: "hk_mainframe", matchedForwarded: true, haveMatch: true })

  // THE REPORTED ATTACK, in its real protocol shape: the connection is
  // serving a forward, and the remote relays a bind that truthfully says it
  // is NOT forwarding. A per-session reading signs this. kow refuses.
  run relayedLocalBindOnForwardedConnectionIsRefusedTest =
    assert(decideSign([STRICT], "k", UA, true, [localBind("hk_mainframe")], true).reason
             == "forwarded_session_refused")

  // The latch also closes the unbound opt-out, which would otherwise be a
  // free pass for any forwarded connection.
  run latchOverridesUnboundOptOutTest =
    assert(decideSign([UNBOUND], "k", UA, true, [], true).reason
             == "forwarded_session_refused")

  // Same request, same host, local session: signs.
  run localTowardPinnedHostSignsTest =
    assert(decideSign([STRICT], "k", UA, true, [localBind("hk_mainframe")], false).allowed)

  // Sanity: the opt-out alone does sign when the connection is clean.
  run unboundOptOutSignsOnCleanConnectionTest =
    assert(decideSign([UNBOUND], "k", UA, true, [], false).allowed)

  // The deliberate opt-in signs for the forwarded session.
  run optInSignsForwardedTest =
    assert(decideSign([JUMP], "k", UA, true, [fwdBind("hk_mainframe")], true).allowed)

  // The opt-in does NOT widen the destination set.
  run optInStillHonoursThePinTest =
    assert(decideSign([JUMP], "k", UA, true, [fwdBind("hk_evil")], true).reason
             == "host_key_not_pinned")

  // Precedence: forwarding is reported ahead of an unpinned host.
  run forwardingReportedBeforePinTest =
    assert(decideSign([STRICT], "k", UA, true, [fwdBind("hk_evil")], false).reason
             == "forwarded_session_refused")

  // A forwarded bind for ANOTHER session must not taint this request.
  run otherSessionsForwardingDoesNotLeakTest =
    assert(decideSign([STRICT], "k", UA, true,
             [{ hostKey: "hk_mainframe", sessionId: "s2", forwarding: true },
              localBind("hk_mainframe")], false).allowed)
}

// The negative-control harness: same universe and same invariant, driven by
// the gate-less oracle. MUST produce a counterexample.
module sshSignBuggy {
  import ssh_sign_model.*
  import ssh_sign_nogate.*

  pure val KEYS = Set("k_fleet", "k_other")
  pure val HOSTKEYS = Set("hk_mainframe", "hk_vps")
  pure val SESSIONS = Set("s1", "s2")

  pure val BINDINGS: List[Binding] = [
    { name: "FLEET", pubKey: "k_fleet", pins: Set("hk_mainframe"),
      users: Set(), allowUnbound: false, allowForwarded: false }
  ]

  pure val UA0: Userauth = { sessionId: "s1", user: "ansible",
    service: "ssh-connection", method: "publickey", pubKey: "k_fleet", hostKey: "" }

  var lastKey: str
  var lastConnFwd: bool
  var lastVerdict: Verdict

  action init = all {
    lastKey' = "k_fleet",
    lastConnFwd' = false,
    lastVerdict' = decideSignNoGate(BINDINGS, "k_fleet", UA0, true, [], false),
  }

  action step = {
    nondet session = oneOf(SESSIONS)
    nondet bindHost = oneOf(HOSTKEYS)
    nondet forwarded = oneOf(Set(true, false))
    val ua: Userauth = { sessionId: session, user: "ansible",
      service: "ssh-connection", method: "publickey", pubKey: "k_fleet", hostKey: "" }
    val binds: List[SessionBind] =
      [{ hostKey: bindHost, sessionId: session, forwarding: forwarded }]
    all {
      lastKey' = "k_fleet",
      lastConnFwd' = forwarded,
      lastVerdict' = decideSignNoGate(BINDINGS, "k_fleet", ua, true, binds, forwarded),
    }
  }

  val noForwardedWithoutOptIn =
    (lastVerdict.allowed and
     (lastConnFwd or (lastVerdict.haveMatch and lastVerdict.matchedForwarded)))
      implies keyMatches(BINDINGS, lastKey)[0].allowForwarded
}

// ── Stateful connection model: the LATCH itself under verification. ──────
//
// The modules above take `connForwarded` as a free input, so they verify the
// DECISION given the latch. They cannot catch a server that forgets to set
// the latch, clears it, or scopes it wrongly — which is precisely the part
// that was implemented wrongly first time round (Oracle review, 2026-11-09).
//
// This module models one agent connection as a state machine over ordered
// actions (bind / sign), DERIVES the latch as a write-once OR of verified
// forwarding binds, and asserts the property over signatures actually
// emitted. `sshLatchBuggy` below clears the latch and must violate it.
module sshLatch {
  import ssh_sign_model.*

  pure val HOSTKEYS = Set("hk_mainframe", "hk_evil")
  pure val SESSIONS = Set("s1", "s2")

  pure val STRICT: Binding = { name: "FLEET", pubKey: "k", pins: Set("hk_mainframe"),
    users: Set(), allowUnbound: false, allowForwarded: false }

  pure def uaFor(session: str): Userauth =
    { sessionId: session, user: "ansible", service: "ssh-connection",
      method: "publickey", pubKey: "k", hostKey: "" }

  var binds: List[SessionBind]
  var latch: bool
  // Observable history, which is what the property is about: did a signature
  // ever leave kow on a connection that had served a forward.
  var signedWhileForwarded: bool
  var signedAtAll: bool

  action init = all {
    binds' = [],
    latch' = false,
    signedWhileForwarded' = false,
    signedAtAll' = false,
  }

  // One step = one client message. All nondets live at the top of `step`
  // (the pattern in specs/decide.qnt): `nondet` inside an `any {}` branch is
  // not reliably resolved by the simulator, which silently pinned the latch
  // to false and made an earlier version of this model vacuous.
  action step = {
    nondet isBind = oneOf(Set(true, false))
    nondet host = oneOf(HOSTKEYS)
    nondet session = oneOf(SESSIONS)
    nondet forwarding = oneOf(Set(true, false))
    nondet signSession = oneOf(SESSIONS)
    val sb: SessionBind = { hostKey: host, sessionId: session, forwarding: forwarding }
    // The verdict for a sign step, from the real decision function fed the
    // DERIVED latch.
    val v = decideSign([STRICT], "k", uaFor(signSession), true, binds, latch)
    all {
      // Bounded, like MAX_BINDINGS_PER_CONNECTION.
      binds' = if (isBind and binds.length() < 4) binds.append(sb) else binds,
      // THE LATCH: write-once OR, never cleared.
      latch' = if (isBind and binds.length() < 4) latch or forwarding else latch,
      signedAtAll' = if (isBind) signedAtAll else signedAtAll or v.allowed,
      signedWhileForwarded' =
        if (isBind) signedWhileForwarded
        else signedWhileForwarded or (v.allowed and latch),
    }
  }

  // THE PROPERTY, over signatures actually emitted.
  val noSignatureAfterForward =
    signedWhileForwarded implies STRICT.allowForwarded

  // Non-vacuity witnesses, asserted as must_violate in CI: a model that can
  // neither sign nor latch would satisfy the property by doing nothing.
  val neverSigns = not(signedAtAll)
  val latchNeverSet = not(latch)

  val allLatchProps = and { noSignatureAfterForward }
}

// Negative control: last-write-wins instead of write-once, so a local bind
// after a forwarding bind launders the connection. MUST violate.
module sshLatchBuggy {
  import ssh_sign_model.*

  pure val SESSIONS = Set("s1", "s2")

  pure val STRICT: Binding = { name: "FLEET", pubKey: "k", pins: Set("hk_mainframe"),
    users: Set(), allowUnbound: false, allowForwarded: false }

  pure def uaFor(session: str): Userauth =
    { sessionId: session, user: "ansible", service: "ssh-connection",
      method: "publickey", pubKey: "k", hostKey: "" }

  var binds: List[SessionBind]
  var latch: bool
  var signedWhileForwarded: bool

  action init = all {
    binds' = [],
    latch' = false,
    signedWhileForwarded' = false,
  }

  action step = {
    nondet isBind = oneOf(Set(true, false))
    nondet session = oneOf(SESSIONS)
    nondet forwarding = oneOf(Set(true, false))
    nondet signSession = oneOf(SESSIONS)
    val sb: SessionBind = { hostKey: "hk_mainframe", sessionId: session,
                            forwarding: forwarding }
    val v = decideSign([STRICT], "k", uaFor(signSession), true, binds, latch)
    all {
      binds' = if (isBind and binds.length() < 4) binds.append(sb) else binds,
      // THE BUG: the flag tracks only the most recent bind.
      latch' = if (isBind and binds.length() < 4) forwarding else latch,
      // History, not the current flag — which is what the buggy latch forgets.
      signedWhileForwarded' =
        if (isBind) signedWhileForwarded
        else signedWhileForwarded
             or (v.allowed and binds.select(b => b.forwarding).length() > 0),
    }
  }

  val noSignatureAfterForward =
    signedWhileForwarded implies STRICT.allowForwarded
}
