"""ADR-0053 — end-to-end against REAL OpenSSH (sshd + ssh client).

Everything else in the SSH suite speaks the agent protocol the way kow
believes OpenSSH speaks it. This file removes that assumption: it starts a
throwaway `sshd` on loopback, points a real `ssh` client at kow's socket, and
asserts on exit codes.

It earns its keep. The first cut of the forwarded-session gate read the
is-forwarding flag off the session-bind that MATCHED the sign request. That
passes every hand-written protocol test and still fails in reality, because
stock OpenSSH marks the forwarding CONNECTION while the remote host relays
its own bind with the flag set to false. Only a real client exercises that
asymmetry.

Opt-in by design: set ``KOW_SSH_E2E=1``. It needs an sshd binary, binds a
loopback port, and spawns processes, so it does not belong in the default
unit run.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from kow.audit import AuditWriter
from kow.sshagent.config import SshBindingSpec, SshSpec
from kow.sshagent.policy import REASON_FORWARDED_SESSION, REASON_SIGN_ALLOWED
from kow.sshagent.server import SshAgentServer
from tests.test_sshagent import StubClient, _ed25519_pem, _openssh_pub_line

pytestmark = pytest.mark.openssh_e2e

_SSHD = shutil.which("sshd") or "/usr/sbin/sshd"
_SSH = shutil.which("ssh")

# Optional prefix for the ssh CLIENT. Some hosts ship a system-wide
# /etc/ssh/ssh_config.d drop-in owned by neither root nor the caller, and the
# client then refuses to run at all ("Bad owner or permissions") before any
# protocol work happens. There is no ssh flag to skip the system config, so a
# sandbox can supply e.g.
#   KOW_SSH_WRAPPER="bwrap --dev-bind / / --bind /tmp/empty /etc/ssh/ssh_config.d"
# to present a clean one. Unset in CI, where the system config is sane.
_WRAPPER = shlex.split(os.environ.get("KOW_SSH_WRAPPER", ""))

requires_openssh = pytest.mark.skipif(
    os.environ.get("KOW_SSH_E2E") != "1" or not Path(_SSHD).exists() or _SSH is None,
    reason="set KOW_SSH_E2E=1 and install OpenSSH (sshd + ssh) to run these",
)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_host_key(path: Path) -> ed25519.Ed25519PrivateKey:
    key = ed25519.Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    path.with_suffix(".pub").write_text(_openssh_pub_line(key) + "\n")
    return key


class Fixture:
    """A live kow agent + a live sshd, wired to each other."""

    def __init__(self, tmp: Path, *, allow_forwarded: bool) -> None:
        self.tmp = tmp
        self.port = _free_port()
        self.user = os.environ.get("USER") or "claude"

        # The brokered identity: kow holds the private key, sshd trusts the
        # public half. The key never exists as a file the client can read.
        pem, self.client_key = _ed25519_pem()
        self.authorized_keys = tmp / "authorized_keys"
        self.authorized_keys.write_text(_openssh_pub_line(self.client_key) + "\n")
        self.authorized_keys.chmod(0o600)

        self.host_key_path = tmp / "host_ed25519"
        self.host_key = _write_host_key(self.host_key_path)

        self.known_hosts = tmp / "known_hosts"
        self.known_hosts.write_text(f"[127.0.0.1]:{self.port} {_openssh_pub_line(self.host_key)}\n")

        self.audit_path = tmp / "audit.jsonl"
        self.spec = SshSpec(
            socket_path=str(tmp / "agent.sock"),
            allowed_uids=[os.getuid()],
            bindings={
                "E2E": SshBindingSpec(
                    key_secret="SSH_KEY",
                    host_keys=[_openssh_pub_line(self.host_key)],
                    users=[self.user],
                    allow_forwarded_sessions=allow_forwarded,
                )
            },
        )
        self.agent = SshAgentServer(
            self.spec, StubClient({"SSH_KEY": pem}), AuditWriter(str(self.audit_path))
        )

        self.sshd_config = tmp / "sshd_config"
        self.sshd_config.write_text(
            "\n".join(
                [
                    f"Port {self.port}",
                    "ListenAddress 127.0.0.1",
                    f"HostKey {self.host_key_path}",
                    f"AuthorizedKeysFile {self.authorized_keys}",
                    "PubkeyAuthentication yes",
                    "PasswordAuthentication no",
                    "KbdInteractiveAuthentication no",
                    "UsePAM no",
                    # The test runs unprivileged in a sandbox; sshd would
                    # otherwise refuse the key file's ownership/mode checks.
                    "StrictModes no",
                    "AllowAgentForwarding yes",
                    "PermitTTY yes",
                    f"PidFile {tmp / 'sshd.pid'}",
                    "LogLevel VERBOSE",
                    "",
                ]
            )
        )
        self.sshd_log = tmp / "sshd.log"
        self.sshd: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        self.agent.start()
        self.sshd = subprocess.Popen(  # noqa: S603 — fixed argv, no shell
            [_SSHD, "-D", "-f", str(self.sshd_config), "-E", str(self.sshd_log)],
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.sshd.poll() is not None:
                raise RuntimeError(
                    "sshd exited immediately:\n"
                    + (self.sshd_log.read_text() if self.sshd_log.exists() else "")
                )
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("sshd did not start listening in time")

    def stop(self) -> None:
        if self.sshd is not None:
            self.sshd.terminate()
            try:
                self.sshd.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.sshd.kill()
            self.sshd = None
        self.agent.stop()

    def ssh(self, *extra: str, remote_command: str = "true") -> subprocess.CompletedProcess:
        """Run the real ssh client against our sshd, using kow as the agent."""
        assert _SSH is not None
        argv = [
            *_WRAPPER,
            _SSH,
            "-p",
            str(self.port),
            "-o",
            f"IdentityAgent={self.spec.socket_path}",
            "-o",
            f"UserKnownHostsFile={self.known_hosts}",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            # No key files anywhere: if this authenticates, kow signed it.
            "-o",
            "IdentitiesOnly=no",
            *extra,
            f"{self.user}@127.0.0.1",
            remote_command,
        ]
        return subprocess.run(  # noqa: S603 — fixed argv, no shell
            argv, capture_output=True, timeout=90, check=False
        )

    def inner_ssh_command(self) -> str:
        """The command the REMOTE side runs to hop onwards using the forwarded
        agent. Same wrapper rationale as above; the remote is this host."""
        wrapper = (" ".join(shlex.quote(w) for w in _WRAPPER) + " ") if _WRAPPER else ""
        return (
            f"{wrapper}{_SSH} -p {self.port} -o StrictHostKeyChecking=no "
            f"-o UserKnownHostsFile=/dev/null -o BatchMode=yes "
            f"-o PasswordAuthentication=no -o ConnectTimeout=10 "
            f"{self.user}@127.0.0.1 true"
        )

    def preflight(self) -> None:
        """Fail fast and CLEARLY when the client cannot even parse its config,
        so a broken host does not masquerade as a policy failure."""
        assert _SSH is not None
        proc = subprocess.run(  # noqa: S603 — fixed argv, no shell
            [*_WRAPPER, _SSH, "-G", "127.0.0.1"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 and b"Bad owner or permissions" in proc.stderr:
            pytest.skip(
                "the ssh client refuses to start on this host: "
                f"{proc.stderr.decode().strip()} — set KOW_SSH_WRAPPER to "
                "present a clean /etc/ssh/ssh_config.d (see module docstring)"
            )
        assert proc.returncode == 0, f"ssh -G failed: {proc.stderr!r}"

    def events(self) -> list[dict]:
        if not self.audit_path.exists():
            return []
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


@pytest.fixture()
def strict(tmp_path: Path):
    fx = Fixture(tmp_path, allow_forwarded=False)
    fx.preflight()
    fx.start()
    try:
        yield fx
    finally:
        fx.stop()


@requires_openssh
def test_real_ssh_authenticates_through_kow(strict: Fixture) -> None:
    """The baseline that makes every other assertion meaningful: a real ssh
    client logs in with a key it never had, because kow signed for it."""
    proc = strict.ssh()
    assert proc.returncode == 0, (
        f"ssh failed\nstdout={proc.stdout!r}\nstderr={proc.stderr!r}\n"
        f"sshd log:\n{strict.sshd_log.read_text()}"
    )
    allowed = [e for e in strict.events() if e["type"] == "ssh_sign_allowed"]
    assert allowed, "kow recorded no signature for a successful login"
    assert allowed[0]["reason"] == REASON_SIGN_ALLOWED
    assert allowed[0]["forwarded"] is False
    assert allowed[0]["user"] == strict.user


@requires_openssh
def test_real_agent_forwarding_is_refused(strict: Fixture) -> None:
    """THE REPORTED ATTACK, with real OpenSSH on both ends.

    `ssh -A` exposes the agent to the remote host; the remote then tries to
    use it to authenticate onwards. The outer login still succeeds (kow signed
    for it, unforwarded), and the inner one fails because kow refuses to sign
    on the forwarded connection.
    """
    proc = strict.ssh("-A", remote_command=strict.inner_ssh_command())
    assert proc.returncode != 0, (
        "the forwarded agent authenticated onwards — the gate did NOT hold\n"
        f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
    )
    evs = strict.events()
    # The outer hop signed; the forwarded hop was refused.
    assert any(e["type"] == "ssh_sign_allowed" and e["forwarded"] is False for e in evs), (
        "the outer login should still have been signed"
    )
    refused = [
        e for e in evs if e["type"] == "ssh_sign_denied" and e["reason"] == REASON_FORWARDED_SESSION
    ]
    assert refused, (
        "no forwarded_session_refused audit record — kow did not see the "
        f"forwarded request at all. events={evs}"
    )
    assert all(e["forwarded"] is True for e in refused)


@requires_openssh
def test_real_agent_forwarding_works_with_opt_in(tmp_path: Path) -> None:
    """The escape hatch, proven against real OpenSSH: with
    allow_forwarded_sessions the onward hop authenticates."""
    fx = Fixture(tmp_path, allow_forwarded=True)
    fx.preflight()
    fx.start()
    try:
        proc = fx.ssh("-A", remote_command=fx.inner_ssh_command())
        assert proc.returncode == 0, (
            f"opt-in did not permit the forwarded hop\nstderr={proc.stderr!r}\n"
            f"sshd log:\n{fx.sshd_log.read_text()}"
        )
        assert any(
            e["type"] == "ssh_sign_allowed" and e["forwarded"] is True for e in fx.events()
        ), "expected a signature audited as forwarded"
    finally:
        fx.stop()
