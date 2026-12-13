"""ADR-0053 amendment — the forwarded-session gate.

Why this file exists, in one paragraph. A client can forward kow's agent
socket to a remote machine (`ssh -A`, or a desktop tool that does it for you
without asking — the 2026-11 ChatGPT Desktop report). The far end can then
ask kow to sign, so the *requester* is no longer the local uid kow admitted,
and `allowed_uids` stops describing who is using the key. kow always SAW
this: OpenSSH's `session-bind@openssh.com` carries an is-forwarding flag, and
kow recorded it. It did not act on it. Now it refuses by default, and
`allow_forwarded_sessions` is the deliberate, audited opt-in.

Coverage here is deliberately layered:

  * an exhaustive truth table over the pure verdict (policy),
  * a brute-forced invariant over the whole input space (a model check in
    Python, mirroring specs/ssh_sign.qnt),
  * socket-level end-to-end cases that speak the real agent protocol with
    real keys and real signatures, including the attack's exact shape,
  * config defaults, because the default IS the security property.
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from kow.audit import AuditWriter
from kow.sshagent import keys as sshkeys
from kow.sshagent.config import SshBindingSpec, SshSpec
from kow.sshagent.policy import (
    PERMITTED_SERVICE,
    REASON_FORWARDED_SESSION,
    REASON_HOST_NOT_PINNED,
    REASON_HOSTBOUND_MISMATCH,
    REASON_NO_SESSION_BIND,
    REASON_SIGN_ALLOWED,
    REASON_SIGN_ALLOWED_UNBOUND,
    REASON_USER_NOT_PERMITTED,
    ResolvedSshBinding,
    decide_sign,
)
from kow.sshagent.server import (
    SSH_AGENT_FAILURE,
    SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENT_SUCCESS,
    SSH_AGENTC_EXTENSION,
    SSH_AGENTC_SIGN_REQUEST,
    SshAgentServer,
)
from kow.sshagent.sessionbind import SessionBinding
from kow.sshagent.userauth import METHOD_HOSTBOUND, METHOD_PUBLICKEY, UserauthRequest
from kow.sshagent.wire import Reader, put_string, put_uint32
from tests.test_sshagent import (  # reuse the proven protocol helpers
    AgentConn,
    StubClient,
    _ed25519_pem,
    _openssh_pub_line,
    _session_bind_payload,
    _userauth_blob,
)

# ---------------------------------------------------------------- helpers


def _binding(**over) -> ResolvedSshBinding:
    defaults = {
        "name": "B",
        "key_secret": "KEY",
        "public_key_blob": b"pub",
        "pinned_host_key_blobs": (b"host1",),
        "users": None,
        "allow_unbound_sessions": False,
        "allow_forwarded_sessions": False,
    }
    return ResolvedSshBinding(**{**defaults, **over})


def _ua(**over) -> UserauthRequest:
    defaults = {
        "session_id": b"sid",
        "username": "ansible",
        "service": PERMITTED_SERVICE,
        "method": METHOD_PUBLICKEY,
        "pubkey_alg": b"ssh-ed25519",
        "pubkey_blob": b"pub",
        "host_key_blob": None,
    }
    return UserauthRequest(**{**defaults, **over})


def _bind(*, forwarding: bool, host: bytes = b"host1", sid: bytes = b"sid") -> SessionBinding:
    return SessionBinding(host_key_blob=host, session_id=sid, is_forwarding=forwarding)


_LOCAL = _bind(forwarding=False)
_FWD = _bind(forwarding=True)


# ---------------------------------------------------------------- policy table


@pytest.mark.parametrize(
    ("binding", "ua", "binds", "allowed", "reason"),
    [
        # THE REGRESSION THIS SHIPS FOR: forwarded, no opt-in -> refused.
        (_binding(), _ua(), (_FWD,), False, REASON_FORWARDED_SESSION),
        # Deliberate opt-in, destination pinned -> allowed.
        (_binding(allow_forwarded_sessions=True), _ua(), (_FWD,), True, REASON_SIGN_ALLOWED),
        # Opt-in does NOT weaken the host pin.
        (
            _binding(allow_forwarded_sessions=True, pinned_host_key_blobs=(b"other",)),
            _ua(),
            (_FWD,),
            False,
            REASON_HOST_NOT_PINNED,
        ),
        # Opt-in does NOT weaken hostbound cross-checking.
        (
            _binding(allow_forwarded_sessions=True),
            _ua(method=METHOD_HOSTBOUND, host_key_blob=b"evil"),
            (_FWD,),
            False,
            REASON_HOSTBOUND_MISMATCH,
        ),
        # PRECEDENCE: forwarding is reported ahead of an unpinned host, because
        # "a remote hop is using your key" is the more urgent operator fact.
        (
            _binding(pinned_host_key_blobs=(b"other",)),
            _ua(),
            (_FWD,),
            False,
            REASON_FORWARDED_SESSION,
        ),
        # Identity checks still come FIRST: a request kow would never endorse
        # for any destination is refused on its own terms.
        (
            _binding(users=("root",)),
            _ua(),
            (_FWD,),
            False,
            REASON_USER_NOT_PERMITTED,
        ),
        # No regression on the normal local path.
        (_binding(), _ua(), (_LOCAL,), True, REASON_SIGN_ALLOWED),
        # A forwarded bind for a DIFFERENT session must not taint this one.
        (
            _binding(),
            _ua(session_id=b"mine"),
            (_bind(forwarding=True, sid=b"theirs"), _bind(forwarding=False, sid=b"mine")),
            True,
            REASON_SIGN_ALLOWED,
        ),
        # ...nor leak into the unbound opt-out path (no bind matches at all).
        (
            _binding(allow_unbound_sessions=True, pinned_host_key_blobs=()),
            _ua(session_id=b"mine"),
            (_bind(forwarding=True, sid=b"theirs"),),
            True,
            REASON_SIGN_ALLOWED_UNBOUND,
        ),
        # A forwarded session with NO matching bind is still just unbound.
        (_binding(), _ua(session_id=b"nomatch"), (_FWD,), False, REASON_NO_SESSION_BIND),
    ],
)
def test_forwarding_verdicts(binding, ua, binds, allowed, reason) -> None:
    """Per-bind shapes, with the connection latch CLEAR. These pin the
    belt-and-braces path: a bind that itself claims to be a forwarding bind
    and carries the request's session id (not something stock OpenSSH sends,
    but a hostile client may)."""
    d = decide_sign((binding,), b"pub", ua, binds)
    assert (d.allowed, d.reason) == (allowed, reason)


@pytest.mark.parametrize(
    ("binding", "binds", "allowed", "reason"),
    [
        # The LATCH is the real defence: the connection served a forward, so
        # nothing on it signs — even a bind that reports itself local, which
        # is exactly what the remote host's own ssh relays.
        (_binding(), (_LOCAL,), False, REASON_FORWARDED_SESSION),
        # ...including when the remote never relayed any usable bind at all.
        (_binding(), (), False, REASON_FORWARDED_SESSION),
        # ...and it overrides the unbound opt-out, which would otherwise be a
        # free pass on a forwarded connection.
        (
            _binding(allow_unbound_sessions=True, pinned_host_key_blobs=()),
            (),
            False,
            REASON_FORWARDED_SESSION,
        ),
        # The deliberate opt-in still works, pin enforced as usual.
        (_binding(allow_forwarded_sessions=True), (_LOCAL,), True, REASON_SIGN_ALLOWED),
        (
            _binding(allow_forwarded_sessions=True, pinned_host_key_blobs=(b"other",)),
            (_LOCAL,),
            False,
            REASON_HOST_NOT_PINNED,
        ),
    ],
)
def test_connection_latch_verdicts(binding, binds, allowed, reason) -> None:
    """The connection-scoped gate: `connection_forwarded=True` means some
    verified bind on this agent connection declared itself a forwarding
    binding. Stock OpenSSH marks the FORWARDING connection, while the remote
    relays its own bind with the flag false — so the latch, not the matched
    record, is what stops the attack."""
    d = decide_sign((binding,), b"pub", _ua(), binds, True)
    assert (d.allowed, d.reason) == (allowed, reason)


def test_latched_denial_still_names_the_destination() -> None:
    """Connection-scoped verdict, session-scoped forensics."""
    d = decide_sign((_binding(),), b"pub", _ua(), (_LOCAL,), True)
    assert d.reason == REASON_FORWARDED_SESSION
    assert d.matched_bind is _LOCAL  # reported, not consulted


def test_denial_carries_the_destination_for_forensics() -> None:
    """A forwarded refusal must name the host the key was aimed at, so the
    operator can see WHICH box the remote hop tried to reach."""
    d = decide_sign((_binding(),), b"pub", _ua(), (_FWD,), True)
    assert not d.allowed
    assert d.matched_bind is _FWD
    assert d.matched_bind.host_key_blob == b"host1"


def test_host_not_pinned_denial_reports_session_bound_truthfully() -> None:
    """Pre-amendment this denial reported session_bound=false on a session
    that WAS bound. Fixed as part of carrying the match through denials."""
    d = decide_sign((_binding(pinned_host_key_blobs=(b"other",)),), b"pub", _ua(), (_LOCAL,))
    assert (d.allowed, d.reason) == (False, REASON_HOST_NOT_PINNED)
    assert d.matched_bind is _LOCAL


# ---------------------------------------------------------------- model check


def test_exhaustive_invariant_allowed_implies_local_or_optin() -> None:
    """Brute-force the whole decision space and assert the ONE property this
    change exists to guarantee: kow never signs for a forwarded session
    unless that binding opted in. Mirrors the `noForwardedWithoutOptIn`
    invariant in specs/ssh_sign.qnt — same claim, two checkers."""
    space = itertools.product(
        (False, True),  # allow_forwarded_sessions
        (False, True),  # allow_unbound_sessions
        ((b"host1",), (b"other",), ()),  # pins
        (None, ("ansible",), ("root",)),  # users
        (METHOD_PUBLICKEY, METHOD_HOSTBOUND),  # method
        (PERMITTED_SERVICE, "ssh-userauth"),  # service
        (True, False),  # session is forwarded
        (True, False),  # a bind matches this session id
        (True, False),  # CONNECTION latch: a forward was seen on this socket
    )
    checked = 0
    for (
        fwd_ok,
        unbound_ok,
        pins,
        users,
        method,
        service,
        forwarded,
        matches,
        conn_fwd,
    ) in space:
        binding = _binding(
            allow_forwarded_sessions=fwd_ok,
            allow_unbound_sessions=unbound_ok,
            pinned_host_key_blobs=pins,
            users=users,
        )
        ua = _ua(
            method=method,
            service=service,
            host_key_blob=b"host1" if method == METHOD_HOSTBOUND else None,
        )
        sid = b"sid" if matches else b"elsewhere"
        binds = (_bind(forwarding=forwarded, sid=sid),)
        d = decide_sign((binding,), b"pub", ua, binds, conn_fwd)
        checked += 1
        touched_forward = conn_fwd or (d.matched_bind is not None and d.matched_bind.is_forwarding)
        if d.allowed and touched_forward:
            assert fwd_ok, (
                "INVARIANT VIOLATED: signed on a forwarded agent connection "
                f"without allow_forwarded_sessions (reason={d.reason})"
            )
    assert checked == 2 * 2 * 3 * 3 * 2 * 2 * 2 * 2 * 2


# ---------------------------------------------------------------- socket e2e


def _make_server(tmp_path: Path, *, allow_forwarded: bool):
    """A live server with one binding pinned to one host key."""
    pem, client_key = _ed25519_pem()
    host_key = ed25519.Ed25519PrivateKey.generate()
    spec = SshSpec(
        socket_path=str(tmp_path / "agent.sock"),
        allowed_uids=[os.getuid()],
        bindings={
            "FLEET": SshBindingSpec(
                key_secret="SSH_KEY",
                host_keys=[_openssh_pub_line(host_key)],
                allow_forwarded_sessions=allow_forwarded,
            )
        },
    )
    audit_path = tmp_path / "audit.jsonl"
    server = SshAgentServer(spec, StubClient({"SSH_KEY": pem}), AuditWriter(str(audit_path)))
    server.start()
    return server, spec, client_key, host_key, audit_path


def _events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def _bind_and_sign(conn: AgentConn, host_key, pub_blob: bytes, *, forwarding: bool):
    """Do the real two-step: session-bind, then a sign request for it."""
    session_id = os.urandom(32)
    bound = conn.rpc(
        bytes([SSH_AGENTC_EXTENSION])
        + put_string(b"session-bind@openssh.com")
        + _session_bind_payload(host_key, session_id, forwarding=forwarding)
    )
    assert bound == bytes([SSH_AGENT_SUCCESS])
    data = _userauth_blob(session_id, pub_blob)
    resp = conn.rpc(
        bytes([SSH_AGENTC_SIGN_REQUEST]) + put_string(pub_blob) + put_string(data) + put_uint32(0)
    )
    return resp, data


def test_e2e_forwarded_session_is_refused_by_default(tmp_path: Path) -> None:
    """The shipped attack, end to end: a forwarded socket asks kow to sign for
    a host the binding DOES pin, and kow refuses anyway."""
    server, spec, client_key, host_key, audit_path = _make_server(tmp_path, allow_forwarded=False)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            resp, _ = _bind_and_sign(conn, host_key, pub_blob, forwarding=True)
            assert resp == bytes([SSH_AGENT_FAILURE])
        finally:
            conn.close()
    finally:
        server.stop()

    denied = [e for e in _events(audit_path) if e["type"] == "ssh_sign_denied"]
    assert len(denied) == 1
    ev = denied[0]
    assert ev["reason"] == REASON_FORWARDED_SESSION
    assert ev["forwarded"] is True
    assert ev["session_bound"] is True
    # Forensics: the record names the box the remote hop aimed at.
    assert ev["dest_host_key_fpr"] == sshkeys.fingerprint(sshkeys.public_blob(host_key))
    assert ev["reason"] == REASON_FORWARDED_SESSION
    assert ev["binding_name"] == "FLEET"
    # The bind itself was recorded as forwarded too.
    bound = [e for e in _events(audit_path) if e["type"] == "ssh_session_bound"]
    assert bound[0]["forwarding"] is True


def test_e2e_forwarded_session_signs_with_explicit_opt_in(tmp_path: Path) -> None:
    """The escape hatch works, produces a REAL verifiable signature, and says
    so in the audit stream."""
    server, spec, client_key, host_key, audit_path = _make_server(tmp_path, allow_forwarded=True)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            resp, data = _bind_and_sign(conn, host_key, pub_blob, forwarding=True)
            r = Reader(resp)
            assert r.byte() == SSH_AGENT_SIGN_RESPONSE
            signature = r.string()
            r.expect_end()
            assert sshkeys.verify_signature(pub_blob, signature, data)
        finally:
            conn.close()
    finally:
        server.stop()

    allowed = [e for e in _events(audit_path) if e["type"] == "ssh_sign_allowed"]
    assert len(allowed) == 1
    assert allowed[0]["forwarded"] is True
    assert allowed[0]["reason"] == REASON_SIGN_ALLOWED


def test_e2e_clean_connection_signs_then_latches_shut(tmp_path: Path) -> None:
    """One connection, in order: a local session signs; then a forwarding bind
    arrives; then NOTHING on that connection signs again — not even a fresh,
    honestly-local session. The latch is the defence, because the remote host
    relays its own bind with the forwarding flag FALSE."""
    server, spec, client_key, host_key, audit_path = _make_server(tmp_path, allow_forwarded=False)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            ok, data = _bind_and_sign(conn, host_key, pub_blob, forwarding=False)
            r = Reader(ok)
            assert r.byte() == SSH_AGENT_SIGN_RESPONSE
            assert sshkeys.verify_signature(pub_blob, r.string(), data)

            # The forwarding bind: kow is now serving a remote host.
            bad, _ = _bind_and_sign(conn, host_key, pub_blob, forwarding=True)
            assert bad == bytes([SSH_AGENT_FAILURE])

            # THE ATTACK'S REAL SHAPE: the remote's ssh relays a session-bind
            # of its own, truthfully marked NOT forwarding, and asks to sign.
            # A per-session reading would allow this. The latch refuses it.
            relayed, _ = _bind_and_sign(conn, host_key, pub_blob, forwarding=False)
            assert relayed == bytes([SSH_AGENT_FAILURE])
        finally:
            conn.close()
    finally:
        server.stop()

    evs = _events(audit_path)
    assert [e["forwarded"] for e in evs if e["type"] == "ssh_sign_allowed"] == [False]
    denied = [e for e in evs if e["type"] == "ssh_sign_denied"]
    assert len(denied) == 2
    assert {e["reason"] for e in denied} == {REASON_FORWARDED_SESSION}
    assert all(e["forwarded"] is True for e in denied)


def test_e2e_latch_is_per_connection_not_per_server(tmp_path: Path) -> None:
    """A tainted connection must not poison the listener. A legitimate local
    caller that opens its own connection still works — otherwise one `ssh -A`
    would wedge Ansible until a restart."""
    server, spec, client_key, host_key, _ = _make_server(tmp_path, allow_forwarded=False)
    try:
        pub_blob = sshkeys.public_blob(client_key)
        tainted = AgentConn(spec.socket_path)
        try:
            bad, _ = _bind_and_sign(tainted, host_key, pub_blob, forwarding=True)
            assert bad == bytes([SSH_AGENT_FAILURE])
        finally:
            tainted.close()

        fresh = AgentConn(spec.socket_path)
        try:
            ok, data = _bind_and_sign(fresh, host_key, pub_blob, forwarding=False)
            r = Reader(ok)
            assert r.byte() == SSH_AGENT_SIGN_RESPONSE
            assert sshkeys.verify_signature(pub_blob, r.string(), data)
        finally:
            fresh.close()
    finally:
        server.stop()


def test_e2e_forwarded_denial_is_byte_identical_to_other_denials(tmp_path: Path) -> None:
    """G5 in the agent dialect: the new refusal must not be distinguishable
    from an ordinary one, or it becomes a probe for 'is this host pinned'."""
    server, spec, client_key, host_key, _ = _make_server(tmp_path, allow_forwarded=False)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            forwarded_deny, _ = _bind_and_sign(conn, host_key, pub_blob, forwarding=True)
            unknown_key = conn.rpc(
                bytes([SSH_AGENTC_SIGN_REQUEST])
                + put_string(b"nope")
                + put_string(b"data")
                + put_uint32(0)
            )
            not_userauth = conn.rpc(
                bytes([SSH_AGENTC_SIGN_REQUEST])
                + put_string(pub_blob)
                + put_string(b"arbitrary")
                + put_uint32(0)
            )
            assert forwarded_deny == unknown_key == not_userauth == bytes([SSH_AGENT_FAILURE])
        finally:
            conn.close()
    finally:
        server.stop()


def test_e2e_forwarded_path_leaks_no_key_material(tmp_path: Path) -> None:
    """Hard constraint 1 on the new code path: fingerprints only."""
    import base64

    server, spec, client_key, host_key, audit_path = _make_server(tmp_path, allow_forwarded=True)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            _bind_and_sign(conn, host_key, pub_blob, forwarding=True)
        finally:
            conn.close()
    finally:
        server.stop()
    raw = audit_path.read_text()
    assert "PRIVATE KEY" not in raw
    assert base64.b64encode(pub_blob).decode()[:24] not in raw
    assert base64.b64encode(sshkeys.public_blob(host_key)).decode()[:24] not in raw


def test_e2e_identities_still_served_under_the_gate(tmp_path: Path) -> None:
    """The gate must not change what kow advertises — only what it signs.
    (A client that cannot see the key never gets far enough to be refused,
    which would be a confusing failure mode for a legitimate local caller.)"""
    server, spec, client_key, _host_key, _ = _make_server(tmp_path, allow_forwarded=False)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            ans = conn.rpc(bytes([11]))  # REQUEST_IDENTITIES
            r = Reader(ans)
            assert r.byte() == 12  # IDENTITIES_ANSWER
            assert r.uint32() == 1
            assert r.string() == sshkeys.public_blob(client_key)
        finally:
            conn.close()
    finally:
        server.stop()


# ---------------------------------------------------------------- config


def test_default_is_deny_forwarded() -> None:
    """The default IS the security property; assert it explicitly so nobody
    can flip it without a failing test."""
    spec = SshBindingSpec(key_secret="K", host_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEu4"])
    assert spec.allow_forwarded_sessions is False


def test_opt_in_is_spelled_exactly_once() -> None:
    """A near-miss key must fail the load rather than silently mean false."""
    with pytest.raises(ValueError):
        SshBindingSpec(
            key_secret="K",
            host_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEu4"],
            allow_forwarded_session=True,  # singular typo
        )


def test_config_round_trip_through_yaml(tmp_path: Path) -> None:
    """The flag survives the real top-level config loader, not just the
    sub-model."""
    import yaml

    from kow.config import load_config

    host_line = _openssh_pub_line(ed25519.Ed25519PrivateKey.generate())
    secrets_file = tmp_path / "static.json"
    secrets_file.write_text(json.dumps({"K": "v"}))
    secrets_file.chmod(0o600)
    cfg = {
        "version": 1,
        "secrets": {},
        "audit": {"path": str(tmp_path / "audit.jsonl")},
        "backend": {
            "type": "static",
            "config": {"type": "static", "path": str(secrets_file)},
        },
        "ssh": {
            "socket_path": str(tmp_path / "a.sock"),
            "allowed_uids": [os.getuid()],
            "bindings": {
                "STRICT": {"key_secret": "K", "host_keys": [host_line]},
                "JUMP": {
                    "key_secret": "K",
                    "host_keys": [host_line],
                    "allow_forwarded_sessions": True,
                },
            },
        },
    }
    path = tmp_path / "bindings.yaml"
    path.write_text(yaml.safe_dump(cfg))
    loaded = load_config(str(path))
    assert loaded.ssh is not None
    assert loaded.ssh.bindings["STRICT"].allow_forwarded_sessions is False
    assert loaded.ssh.bindings["JUMP"].allow_forwarded_sessions is True


# ---------------------------------------------------------- known limitation


def test_silent_relay_is_not_detected_documented_limitation(tmp_path: Path) -> None:
    """PINS A LIMITATION, not a guarantee (Oracle review, 2026-11-09).

    The gate reads a marker the CLIENT chooses to send. A hostile local
    process at an allowed uid can relay the agent socket to a remote host and
    simply never send a forwarding bind — it just passes the remote's own
    (honest, non-forwarding) bind and sign request through. kow signs.

    This is not a regression and not a new hole: it is the same-uid attacker
    of `docs/architecture.md` T-3, who can equally use the key directly. The
    bound that survives is the host pin — a relay can still only authenticate
    to hosts the binding pins, and it must complete a real handshake with one
    of them to obtain a verifiable session-bind. The gate defends against
    COOPERATIVE forwarders (stock OpenSSH, and therefore the desktop tools
    that shell out to it), which is the reported attack class.

    If this test ever starts failing, someone has strengthened the model —
    update the ADR's limitation paragraph rather than deleting this test.
    """
    server, spec, client_key, host_key, audit_path = _make_server(tmp_path, allow_forwarded=False)
    try:
        conn = AgentConn(spec.socket_path)
        try:
            pub_blob = sshkeys.public_blob(client_key)
            # The relay forwards only what the remote sent: a truthful local
            # bind and a sign request. No forwarding bind is ever sent.
            resp, data = _bind_and_sign(conn, host_key, pub_blob, forwarding=False)
            r = Reader(resp)
            assert r.byte() == SSH_AGENT_SIGN_RESPONSE
            assert sshkeys.verify_signature(pub_blob, r.string(), data)
        finally:
            conn.close()
    finally:
        server.stop()
    allowed = [e for e in _events(audit_path) if e["type"] == "ssh_sign_allowed"]
    assert allowed and allowed[0]["forwarded"] is False, (
        "a silent relay is indistinguishable from a local caller; the audit "
        "record must at least say forwarded=false rather than claim otherwise"
    )
