"""ADR-0054 — fixtures ↔ Quint model conformance + model invariant gates.

Drift control for specs/*.qnt: every ADR-0013 policy fixture is replayed
against the model's ``decideV``/``executeV`` (a generated Quint test), and
the models' invariants are re-checked. A fixture the model disagrees with
fails this test — the spec cannot silently diverge from the corpus that
also drives the real addon (tests/test_policy_fixtures.py).

Requires the quint CLI (node). Local runs without it SKIP (matching the
graceful-degradation convention of the heavy pre-commit tools); CI sets
KOW_REQUIRE_QUINT=1 so absence there is a hard failure, never a silent
green.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).parent.parent
# Applied to EVERY quint invocation including the --version probe (Oracle r2
# C1): a cold npx/bunx cache downloads the package during the probe, and
# lifecycle scripts must already be disabled there, not only in run_quint.
_NO_SCRIPTS_ENV = {**os.environ, "npm_config_ignore_scripts": "true"}
FIXTURE_DIR = REPO / "tests" / "fixtures" / "policy"
SPECS = REPO / "specs"
GENERATED = SPECS / "generated"

pytestmark = pytest.mark.specs


@cache
def quint_cmd() -> tuple[str, ...] | None:
    """Resolve a working quint invocation, or None if unavailable.

    Order: explicit KOW_QUINT override, a `quint` binary on PATH, then
    npx/bunx with the version pinned to what specs/ were authored against.
    """
    candidates: list[tuple[str, ...]] = []
    if os.environ.get("KOW_QUINT"):
        candidates.append(tuple(os.environ["KOW_QUINT"].split()))
    if shutil.which("quint"):
        candidates.append(("quint",))
    for runner in ("npx", "bunx"):
        if shutil.which(runner):
            candidates.append((runner, "-y", "@informalsystems/quint@0.32.0"))
    for cmd in candidates:
        try:
            probe = subprocess.run(  # noqa: S603 — fixed argv, no shell
                [*cmd, "--version"],
                capture_output=True,
                timeout=120,
                env=_NO_SCRIPTS_ENV,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return cmd
    return None


def require_quint() -> tuple[str, ...]:
    cmd = quint_cmd()
    if cmd is None:
        if os.environ.get("KOW_REQUIRE_QUINT") == "1":
            pytest.fail("KOW_REQUIRE_QUINT=1 but no working quint CLI found")
        pytest.skip("quint CLI not available (set KOW_QUINT or install node)")
    return cmd


def run_quint(*args: str) -> subprocess.CompletedProcess[bytes]:
    # _NO_SCRIPTS_ENV: no package lifecycle code ever executes (Oracle C8).
    return subprocess.run(  # noqa: S603 — fixed argv, no shell
        [*require_quint(), *args],
        capture_output=True,
        timeout=600,
        cwd=REPO,
        env=_NO_SCRIPTS_ENV,
    )


# ── fixture → model translation ────────────────────────────────────────────


def _q(s: str) -> str:
    """A Quint string literal (JSON escaping is a superset of Quint's)."""
    return json.dumps(s)


def _cfg_expr(fix: dict[str, Any]) -> str:
    cfg = yaml.safe_load(fix["config"])
    secrets = []
    for name, spec in cfg.get("secrets", {}).items():
        bindings = []
        for b in spec.get("bindings", []):
            methods = ", ".join(_q(m) for m in b.get("methods", []))
            # Oracle C7: the model's path scope is exact-segment, weaker than
            # production prefix matching. Refuse loudly rather than translate
            # unfaithfully — upgrade decide.qnt when the first such fixture
            # lands.
            if b.get("paths"):
                raise AssertionError(
                    f"fixture binds paths: {b['paths']} — decide.qnt models "
                    "path scopes as exact segments; upgrade the model before "
                    "translating this fixture"
                )
            paths = ""
            bindings.append(
                f"{{ host: {_q(b['host'])}, methods: Set({methods}), pathPrefixes: Set({paths}) }}"
            )
        secrets.append(
            f"{{ name: {_q(name)}, placeholder: {_q(spec['placeholder'])}, "
            f"bindings: [{', '.join(bindings)}] }}"
        )
    deny = "true" if cfg.get("unmatched_destination_policy") == "deny" else "false"
    return f"{{ secrets: [{', '.join(secrets)}], unmatchedDeny: {deny} }}"


def _target_headers(inject: dict[str, Any]) -> list[str]:
    """Every header targeted by an inject tree (handles composite children)."""
    found: list[str] = []
    if "header" in inject:
        found.append(str(inject["header"]))
    for child in inject.get("children", []) or []:
        found.extend(_target_headers(child))
    return found


def _req_expr(fix: dict[str, Any]) -> str:
    cfg = yaml.safe_load(fix["config"])
    req = fix["request"]
    headers = {k.lower(): v for k, v in (req.get("headers", {}) or {}).items()}
    # Oracle C6: production matches a placeholder only inside its CONFIGURED
    # target header (policy.build_header_index) — a placeholder loitering in
    # an unrelated header must NOT count as present.
    present = []
    for spec in cfg.get("secrets", {}).values():
        targets = [h.lower() for h in _target_headers(spec.get("inject", {}))]
        if not targets:
            raise AssertionError(
                "fixture secret has no header-targeting inject — extend "
                "_target_headers before adding this fixture to the corpus"
            )
        if any(spec["placeholder"] in headers.get(h, "") for h in targets):
            present.append(spec["placeholder"])
    phs = ", ".join(_q(p) for p in present)
    return (
        f"{{ host: {_q(req['host'])}, connectHost: {_q(req.get('connect', ''))}, "
        f"method: {_q(req.get('method', 'GET').upper())}, "
        f"path: {_q(req.get('path', '/'))}, placeholders: Set({phs}) }}"
    )


def _expected_expr(fix: dict[str, Any]) -> str:
    exp = fix["expect"]
    # Execution-layer reasons carry an exception suffix the model abstracts
    # away ("secret_unavailable:BackendUnavailableError" → "secret_unavailable").
    reason = (exp.get("reason") or "").split(":")[0]
    return (
        f"{{ decision: {_q(exp['decision'])}, reason: {_q(reason)}, "
        f"secretName: {_q(exp.get('secret_name', ''))}, "
        f"status: {exp.get('status') or 0}, "
        f"injected: {'true' if exp.get('injected', False) else 'false'} }}"
    )


def generate_conformance_module() -> Path:
    """Emit one Quint val per fixture + an invariant conjoining them all."""
    checks: list[str] = []
    names: list[str] = []
    for path in sorted(FIXTURE_DIR.glob("*.yaml")):
        fix = yaml.safe_load(path.read_text())
        up = "false" if fix.get("backend", {}).get("fail", False) else "true"
        name = "fx_" + path.stem.replace("-", "_")
        names.append(name)
        checks.append(
            f"  // {path.name} (pins: {fix.get('pins', [])})\n"
            f"  val {name} = executeV({_cfg_expr(fix)}, {_req_expr(fix)}, {up})\n"
            f"    == {_expected_expr(fix)}"
        )
    body = "\n".join(checks)
    conj = " and ".join(names)
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / "conformance.qnt"
    out.write_text(
        "// GENERATED by tests/test_spec_conformance.py — do not edit, do not commit.\n"
        "// One check per tests/fixtures/policy/*.yaml against the ADR-0054 model.\n"
        "module conformance {\n"
        '  import decide_model.* from "../decide"\n\n'
        f"{body}\n\n"
        f"  val allFixtures = {conj}\n\n"
        "  var probed: bool\n"
        "  action init = probed' = allFixtures\n"
        "  action step = probed' = probed\n"
        "  val fixturesHold = probed\n"
        "}\n"
    )
    return out


# ── tests ───────────────────────────────────────────────────────────────────


def test_fixture_conformance() -> None:
    """Every policy fixture's expected outcome matches the model's."""
    module = generate_conformance_module()
    proc = run_quint(
        "run",
        "--invariant=fixturesHold",
        "--max-samples=1",
        "--max-steps=1",
        str(module.relative_to(REPO)),
    )
    assert proc.returncode == 0, (
        "fixture/model drift — a policy fixture disagrees with specs/decide.qnt:\n"
        + proc.stdout.decode()
        + proc.stderr.decode()
    )


def test_decide_gate_invariants() -> None:
    """G3/G4/G5 gates + ADR-0055 note locality over random request space.

    A violation here is a genuine counterexample, never a flake: quint
    prints the trace — file it before touching the invariant.
    """
    proc = run_quint(
        "run",
        "--main=decideSpec",
        "--invariant=allGates",
        "--max-samples=500",
        "--max-steps=25",
        "specs/decide.qnt",
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_snapshot_race_witness_still_reproduces() -> None:
    """The addon.py two-write publish race stays pinned until fixed.

    When the addon moves to a single atomic snapshot swap, this witness
    starts failing BY DESIGN — delete snapshotCurrent + the witness and
    keep snapshotFixed as the checked contract.
    """
    proc = run_quint("test", "--main=snapshotCurrent", "specs/decide.qnt")
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_snapshot_fixed_design_is_coherent() -> None:
    proc = run_quint(
        "run",
        "--main=snapshotFixed",
        "--invariant=servedCoherent",
        "--max-samples=300",
        "--max-steps=15",
        "specs/decide.qnt",
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_rotation_protocol_safety() -> None:
    """ADR-0022 lease+CAS under randomized bounded exploration (not proof).

    quiescent consistency, §4 discard, version bound — including the
    per-request provider class where CAS write-backs actually collide.
    """
    proc = run_quint(
        "run",
        "--main=rotationStrict",
        "--invariant=allSafe",
        "--max-samples=800",
        "--max-steps=40",
        "specs/rotation.qnt",
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_rotation_invariant_is_falsifiable() -> None:
    """noStaleServe is not vacuous: the buggy variant that serves on a CAS
    conflict MUST violate it (Oracle C4 — a safety net you cannot trip
    protects nothing)."""
    proc = run_quint(
        "run",
        "--main=rotationBuggy",
        "--invariant=noStaleServe",
        "--max-samples=800",
        "--max-steps=40",
        "specs/rotation.qnt",
    )
    out = proc.stdout.decode() + proc.stderr.decode()
    assert proc.returncode != 0, (
        "rotationBuggy failed to violate noStaleServe — the invariant has "
        "gone vacuous; check buggyServeOnConflict reachability"
    )
    # Oracle r2 C2: any tool crash also exits nonzero — demand the actual
    # violation verdict, not merely failure.
    assert "[violation]" in out or "Invariant violated" in out, (
        "quint failed for a reason other than an invariant violation:\n" + out
    )


def test_rotation_witnesses() -> None:
    """All three instances: follower rejoin + double-leader (shared), CAS
    conflict (per-request strict), crash-brick terminal (revoking strict),
    forbidden serve (buggy)."""
    for main in ("rotationStrict", "rotationStrictRevoking", "rotationBuggy"):
        proc = run_quint("test", f"--main={main}", "specs/rotation.qnt")
        assert proc.returncode == 0, main + ":\n" + proc.stdout.decode() + proc.stderr.decode()


def test_addon_publish_pattern_tripwire() -> None:
    """Code↔model tether for the snapshot race (Oracle C5).

    The Quint witness pins the RACE DESIGN and cannot observe addon.py.
    This tripwire watches the two-write publish shape in the code: exactly
    two plain assignments to each of _header_index / _header_index_config
    (publish + _index_for rebuild). When this fails, the publish changed —
    re-derive specs/decide.qnt's snapshotRace (flip to snapshotFixed if the
    swap became atomic) and update this count. Green witness + changed code
    without this tripwire would be silent false assurance.
    """
    src = (REPO / "src" / "kow" / "addon.py").read_text()
    # The exact two-line publish sequences the model's publishWrite1/2 mirror
    # (index written FIRST, config second — the write order IS the race).
    publish_pair = "self._header_index = snap.header_index\n"
    publish_pair += "        self._header_index_config = snap.config"
    rebuild_pair = "self._header_index = build_header_index(config)\n"
    rebuild_pair += "            self._header_index_config = config"
    total_writes = src.count("self._header_index = ") + src.count("self._header_index_config = ")
    assert publish_pair in src and rebuild_pair in src and total_writes == 4, (
        "addon.py snapshot-publish shape changed (ordered pairs "
        f"{publish_pair in src}/{rebuild_pair in src}, writes={total_writes}, "
        "expected True/True/4) — re-derive specs/decide.qnt snapshotRace "
        "(reordered or synchronised writes change the race), then update "
        "this tripwire. A heuristic tether, not a semantic proof."
    )


# ── ADR-0053 SSH signing oracle ─────────────────────────────────────────────
#
# The drift gate below is the strongest link in this file: the EXPECTED values
# are not hand-written, they are computed by running the real
# kow.sshagent.policy.decide_sign. The generated Quint module then asserts the
# model returns the identical verdict. Any divergence between the shipped
# implementation and specs/ssh_sign.qnt fails CI, in either direction.

_SSH_KEY = b"k_fleet"
_SSH_OTHER_KEY = b"k_other"
_HK_PINNED = b"hk_mainframe"
_HK_UNPINNED = b"hk_evil"


def _ssh_cases() -> list[tuple[str, dict[str, Any]]]:
    """(name, scenario) pairs spanning the verdict space, forwarding included."""
    from kow.sshagent.userauth import METHOD_HOSTBOUND, METHOD_PUBLICKEY

    def case(
        *,
        allow_forwarded: bool = False,
        allow_unbound: bool = False,
        pins: tuple[bytes, ...] = (_HK_PINNED,),
        users: tuple[str, ...] | None = None,
        key: bytes = _SSH_KEY,
        ua_key: bytes = _SSH_KEY,
        ua_present: bool = True,
        user: str = "ansible",
        service: str = "ssh-connection",
        method: bytes = METHOD_PUBLICKEY,
        ua_host: bytes | None = None,
        bind: tuple[bytes, bool] | None = None,
        session: str = "s1",
        bind_session: str = "s1",
        conn_fwd: bool = False,
    ) -> dict[str, Any]:
        return locals()

    return [
        ("forwarded_refused", case(bind=(_HK_PINNED, True))),
        ("forwarded_opt_in", case(allow_forwarded=True, bind=(_HK_PINNED, True))),
        (
            "forwarded_opt_in_unpinned",
            case(allow_forwarded=True, bind=(_HK_UNPINNED, True)),
        ),
        ("forwarded_precedes_pin", case(bind=(_HK_UNPINNED, True))),
        ("forwarded_user_first", case(users=("root",), bind=(_HK_PINNED, True))),
        ("local_allowed", case(bind=(_HK_PINNED, False))),
        ("local_unpinned", case(bind=(_HK_UNPINNED, False))),
        ("no_bind", case(bind=None)),
        ("unbound_opt_in", case(allow_unbound=True, pins=(), bind=None)),
        ("unknown_key", case(key=_SSH_OTHER_KEY, ua_key=_SSH_OTHER_KEY, bind=None)),
        ("not_userauth", case(ua_present=False, bind=(_HK_PINNED, False))),
        ("key_mismatch", case(ua_key=_SSH_OTHER_KEY, bind=(_HK_PINNED, False))),
        ("bad_service", case(service="ssh-userauth", bind=(_HK_PINNED, False))),
        (
            "hostbound_ok",
            case(method=METHOD_HOSTBOUND, ua_host=_HK_PINNED, bind=(_HK_PINNED, False)),
        ),
        (
            "hostbound_mismatch",
            case(method=METHOD_HOSTBOUND, ua_host=_HK_UNPINNED, bind=(_HK_PINNED, False)),
        ),
        (
            "other_session_forwarding_ignored",
            case(session="s1", bind_session="s2", bind=(_HK_PINNED, True)),
        ),
        # The connection latch: the shape the real attack takes, where the
        # remote relays a bind that honestly reports itself NOT forwarding.
        ("latch_relayed_local_bind", case(conn_fwd=True, bind=(_HK_PINNED, False))),
        ("latch_no_bind", case(conn_fwd=True, bind=None)),
        (
            "latch_overrides_unbound",
            case(conn_fwd=True, allow_unbound=True, pins=(), bind=None),
        ),
        (
            "latch_opt_in_allows",
            case(conn_fwd=True, allow_forwarded=True, bind=(_HK_PINNED, False)),
        ),
        (
            "latch_opt_in_honours_pin",
            case(conn_fwd=True, allow_forwarded=True, bind=(_HK_UNPINNED, False)),
        ),
    ]


def _ssh_python_verdict(sc: dict[str, Any]) -> dict[str, Any]:
    """Run the REAL implementation and normalise its verdict to the model's
    record shape."""
    from kow.sshagent.policy import ResolvedSshBinding, decide_sign
    from kow.sshagent.sessionbind import SessionBinding
    from kow.sshagent.userauth import UserauthRequest

    binding = ResolvedSshBinding(
        name="FLEET",
        key_secret="K",
        public_key_blob=_SSH_KEY,
        pinned_host_key_blobs=sc["pins"],
        users=sc["users"],
        allow_unbound_sessions=sc["allow_unbound"],
        allow_forwarded_sessions=sc["allow_forwarded"],
    )
    ua = (
        UserauthRequest(
            session_id=sc["session"].encode(),
            username=sc["user"],
            service=sc["service"],
            method=sc["method"],
            pubkey_alg=b"ssh-ed25519",
            pubkey_blob=sc["ua_key"],
            host_key_blob=sc["ua_host"],
        )
        if sc["ua_present"]
        else None
    )
    binds: tuple[SessionBinding, ...] = ()
    if sc["bind"] is not None:
        host, fwd = sc["bind"]
        binds = (
            SessionBinding(
                host_key_blob=host,
                session_id=sc["bind_session"].encode(),
                is_forwarding=fwd,
            ),
        )
    d = decide_sign((binding,), sc["key"], ua, binds, sc["conn_fwd"])
    return {
        "allowed": d.allowed,
        "reason": d.reason,
        "bindingName": d.binding.name if d.binding is not None else "",
        "matchedHostKey": (
            d.matched_bind.host_key_blob.decode() if d.matched_bind is not None else ""
        ),
        "matchedForwarded": (d.matched_bind.is_forwarding if d.matched_bind is not None else False),
        "haveMatch": d.matched_bind is not None,
    }


def _ssh_quint_call(sc: dict[str, Any]) -> str:
    from kow.sshagent.userauth import METHOD_HOSTBOUND

    users = "Set()" if sc["users"] is None else "Set(" + ", ".join(_q(u) for u in sc["users"]) + ")"
    pins = "Set(" + ", ".join(_q(p.decode()) for p in sc["pins"]) + ")"
    binding = (
        f'{{ name: "FLEET", pubKey: {_q(_SSH_KEY.decode())}, pins: {pins}, '
        f"users: {users}, allowUnbound: {str(sc['allow_unbound']).lower()}, "
        f"allowForwarded: {str(sc['allow_forwarded']).lower()} }}"
    )
    method = "hostbound" if sc["method"] == METHOD_HOSTBOUND else "publickey"
    ua = (
        f"{{ sessionId: {_q(sc['session'])}, user: {_q(sc['user'])}, "
        f"service: {_q(sc['service'])}, method: {_q(method)}, "
        f"pubKey: {_q(sc['ua_key'].decode())}, "
        f"hostKey: {_q(sc['ua_host'].decode() if sc['ua_host'] else '')} }}"
    )
    if sc["bind"] is None:
        binds = "[]"
    else:
        host, fwd = sc["bind"]
        binds = (
            f"[{{ hostKey: {_q(host.decode())}, sessionId: {_q(sc['bind_session'])}, "
            f"forwarding: {str(fwd).lower()} }}]"
        )
    return (
        f"decideSign([{binding}], {_q(sc['key'].decode())}, {ua}, "
        f"{str(sc['ua_present']).lower()}, {binds}, "
        f"{str(sc['conn_fwd']).lower()})"
    )


def _ssh_expected_expr(v: dict[str, Any]) -> str:
    return (
        f"{{ allowed: {str(v['allowed']).lower()}, reason: {_q(v['reason'])}, "
        f"bindingName: {_q(v['bindingName'])}, "
        f"matchedHostKey: {_q(v['matchedHostKey'])}, "
        f"matchedForwarded: {str(v['matchedForwarded']).lower()}, "
        f"haveMatch: {str(v['haveMatch']).lower()} }}"
    )


def generate_ssh_conformance_module() -> Path:
    """Emit one Quint check per scenario, expectations taken from the real
    decide_sign()."""
    checks: list[str] = []
    names: list[str] = []
    for name, sc in _ssh_cases():
        verdict = _ssh_python_verdict(sc)
        val = "sx_" + name
        names.append(val)
        checks.append(
            f"  // {name}\n"
            f"  val {val} = {_ssh_quint_call(sc)}\n"
            f"    == {_ssh_expected_expr(verdict)}"
        )
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / "ssh_conformance.qnt"
    out.write_text(
        "// GENERATED by tests/test_spec_conformance.py — do not edit, do not commit.\n"
        "// Expectations are the OUTPUT of kow.sshagent.policy.decide_sign, so a\n"
        "// mismatch here is real implementation/model drift (ADR-0053).\n"
        "module ssh_conformance {\n"
        '  import ssh_sign_model.* from "../ssh_sign"\n\n' + "\n".join(checks) + "\n\n"
        f"  val allSshCases = {' and '.join(names)}\n\n"
        "  var probed: bool\n"
        "  action init = probed' = allSshCases\n"
        "  action step = probed' = probed\n"
        "  val sshCasesHold = probed\n"
        "}\n"
    )
    return out


def test_ssh_sign_implementation_matches_model() -> None:
    """Drift gate: the shipped decide_sign and specs/ssh_sign.qnt agree on
    every scenario, forwarding cases included."""
    module = generate_ssh_conformance_module()
    proc = run_quint(
        "run",
        "--invariant=sshCasesHold",
        "--max-samples=1",
        "--max-steps=1",
        str(module.relative_to(REPO)),
    )
    assert proc.returncode == 0, (
        "implementation/model drift — kow.sshagent.policy.decide_sign disagrees "
        "with specs/ssh_sign.qnt:\n" + proc.stdout.decode() + proc.stderr.decode()
    )


def test_ssh_sign_named_scenarios() -> None:
    """The attack, the opt-in and the near-misses, as model scenarios."""
    proc = run_quint("test", "--main=sshSignTests", "specs/ssh_sign.qnt")
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_ssh_sign_gate_invariants() -> None:
    """The safety properties over a random walk of the request space."""
    proc = run_quint(
        "run",
        "--main=sshSignSpec",
        "--invariant=allSshGates",
        "--max-samples=2000",
        "--max-steps=12",
        "specs/ssh_sign.qnt",
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_ssh_forwarding_invariant_is_falsifiable() -> None:
    """The gate-less 1.2.0 oracle MUST violate the forwarding invariant.

    Without this, `noForwardedWithoutOptIn` could be vacuously true and the
    check above would prove nothing.
    """
    proc = run_quint(
        "run",
        "--main=sshSignBuggy",
        "--invariant=noForwardedWithoutOptIn",
        "--max-samples=2000",
        "--max-steps=10",
        "specs/ssh_sign.qnt",
    )
    assert proc.returncode != 0, (
        "the forwarding invariant did NOT fail against the gate-less model — "
        "it is vacuous and proves nothing"
    )
    assert b"violation" in proc.stdout.lower() + proc.stderr.lower(), (
        "quint failed without reporting a violation (crash or typo, not a "
        "counterexample):\n" + proc.stdout.decode() + proc.stderr.decode()
    )


def test_ssh_latch_state_machine_safety() -> None:
    """The latch is maintained write-once across ordered bind/sign steps.

    The decision-level checks above feed the latch in as an input; this is the
    only check that the latch itself cannot be cleared or skipped.
    """
    proc = run_quint(
        "run",
        "--main=sshLatch",
        "--invariant=allLatchProps",
        "--max-samples=4000",
        "--max-steps=14",
        "specs/ssh_sign.qnt",
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


@pytest.mark.parametrize("invariant", ["neverSigns", "latchNeverSet"])
def test_ssh_latch_model_is_not_vacuous(invariant: str) -> None:
    """Both witnesses must be reachable, or the safety check above is
    satisfied by a model that simply never acts. An earlier version of this
    model WAS vacuous (nondet inside `any {}` pinned the latch false), which
    is why these witnesses exist.
    """
    proc = run_quint(
        "run",
        "--main=sshLatch",
        f"--invariant={invariant}",
        "--max-samples=4000",
        "--max-steps=12",
        "specs/ssh_sign.qnt",
    )
    assert proc.returncode != 0, (
        f"{invariant} was never violated — the latch model cannot reach that "
        "state, so its safety property proves nothing"
    )


def test_ssh_latch_write_once_is_falsifiable() -> None:
    """A last-write-wins latch (local bind after a forwarding bind launders
    the connection) MUST be caught by the safety property."""
    proc = run_quint(
        "run",
        "--main=sshLatchBuggy",
        "--invariant=noSignatureAfterForward",
        "--max-samples=4000",
        "--max-steps=14",
        "specs/ssh_sign.qnt",
    )
    assert proc.returncode != 0, (
        "the buggy last-write-wins latch passed — the latch property is too "
        "weak to catch a regression in latch maintenance"
    )
