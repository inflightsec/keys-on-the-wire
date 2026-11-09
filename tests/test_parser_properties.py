"""Property-based tests for the two parsers that read semi-trusted text.

``notes_binding.parse_notes_binding`` reads the Bitwarden ``notes`` field /
GSM annotation: anyone with vault write access controls it, and an exception
escaping the parser aborts the whole bindings reload instead of failing ONE
secret closed. ``template.KowTemplate`` compiles operator template source and
renders it over real secret values; its errors reach the proxy log, so a
secret value must never appear in a render error message.

Example-based cases live in ``test_bws_notes*.py``, ``test_template.py`` and
``test_sandbox_escape.py``; this file asserts the universal properties.
"""

from __future__ import annotations

import base64
import contextlib

import pytest
import yaml
from hypothesis import find, given, settings
from hypothesis import strategies as st

from kow.notes_binding import (
    _ACCEPTED_MARKERS,
    InvalidBinding,
    NoBinding,
    ParsedBinding,
    _NoAliasLoader,
    parse_notes_binding,
    stored_placeholder_from_note,
)
from kow.template import (
    MAX_RENDER_VALUE_LEN,
    KowTemplate,
    TemplateRenderError,
    UnsupportedTemplateError,
)

_OUTCOMES = (NoBinding, InvalidBinding, ParsedBinding)
_PLACEHOLDER = "KOW_PLACEHOLDER_TEST_0001"


def _parse(note: str | None) -> object:
    return parse_notes_binding(secret_name="TEST_SECRET", placeholder=_PLACEHOLDER, note=note)


# YAML-flavoured text: weighted towards the characters that change YAML
# structure, so generated bodies hit the scalar/list/mapping/error branches.
yamlish = st.text(
    alphabet=st.sampled_from(list("host: -[]{},'\"\n\t#&*!|>.ab1{secret}")) | st.characters(),
    max_size=80,
)

_note_keys = st.sampled_from(
    ["host", "hosts", "header", "format", "methods", "paths", "placeholder", "hots", "1", "true"]
)
_note_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.text(max_size=20)
    | st.sampled_from(["api.example.com", "Bearer {secret}", "X-Api-Key", "GET", "/v1/*"]),
    lambda inner: (
        st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=5), inner, max_size=2)
    ),
    max_leaves=6,
)
# Well-formed YAML mappings, so the post-parse branches (host shapes, scope,
# SecretSpec validation) get exercised, not just the YAML error path.
mapping_body = st.dictionaries(_note_keys, _note_values, max_size=5).map(
    lambda d: yaml.safe_dump(d, default_flow_style=None)
)
# Binding-shaped mappings: mostly-valid values, so generation reaches
# SecretSpec validation, multihost fan-out and ParsedBinding, not just the
# first InvalidBinding gate.
_hosts = st.sampled_from(["api.example.com", "API.Example.COM", "x.io", "bad host", ""])
binding_shaped = st.fixed_dictionaries(
    {"host": _hosts | st.lists(_hosts, min_size=1, max_size=3)},
    optional={
        "header": st.sampled_from(["Authorization", "X-Api-Key", "Bad Header"]),
        "format": st.sampled_from(["Bearer {secret}", "token {secret}", "{TEST_SECRET}", "Bearer"]),
        "methods": st.lists(st.sampled_from(["GET", "POST", "get", "BREW"]), max_size=3),
        "paths": st.lists(st.sampled_from(["/v1/*", "/**", "v1", "/"]), max_size=2),
    },
).map(yaml.safe_dump)
# Raw YAML lines PyYAML resolves to non-string types: unquoted dates (some
# invalid, which raise ValueError, not YAMLError, inside the constructor),
# integer/bool keys, malformed explicit tags (AttributeError, KeyError,
# IndexError), oversized ints, and deep flow nesting (RecursionError).
yaml_typed = st.one_of(
    st.dates().map(lambda d: f"host: {d.isoformat()}"),
    st.sampled_from(
        [
            "host: 2026-02-30",
            "host: [2026-13-01]",
            "host: 2026-01-01 25:00:00",
            "1: x\nhost: a.io",
            "true: y",
            "host: !!timestamp nope",
            "host: !!bool nope",
            "host: !!int ''",
            "host: !!float ''",
            "host: !!binary '%%%'",
            "host: 1" + "0" * 5000,
            "<<: {host: a.io}",
            "<<: 5",
            "host: a.io\nplaceholder: 0x" + "f" * 3600,
            "? 0x" + "f" * 3600 + "\n: v",
            "host: [a.io, 0x" + "f" * 3600 + "]",
        ]
    ),
)


def _merge_bomb(depth: int) -> str:
    """Each level merges the previous one twice: 2**depth expansion."""
    lines = ["a0: &a0 {k: v}"]
    lines += [f"a{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}]}}" for i in range(1, depth)]
    return "\n".join(lines) + "\nhost: x.io"


marker = st.sampled_from(_ACCEPTED_MARKERS)


@given(st.none() | st.text())
def test_notes_parser_is_total_on_arbitrary_text(note: str | None) -> None:
    assert isinstance(_parse(note), _OUTCOMES)


@given(
    marker,
    st.text(alphabet=" \t\n", max_size=3),
    yamlish | mapping_body | binding_shaped | yaml_typed,
)
@settings(max_examples=500)
def test_notes_parser_is_total_on_marked_bodies(m: str, gap: str, body: str) -> None:
    note = f"{m}\n{gap}{body}"
    assert isinstance(_parse(note), _OUTCOMES)
    # The second public entry point (kow env) reads the same note text.
    stored = stored_placeholder_from_note(note, secret_name="TEST_SECRET")
    assert stored is None or isinstance(stored, str)


@given(marker, binding_shaped)
def test_parsed_binding_is_stamped_for_this_secret(m: str, body: str) -> None:
    """A note that parses must bind THIS secret: its placeholder, and a header
    format carrying this secret's own substitution token."""
    result = _parse(f"{m}\n{body}")
    if isinstance(result, ParsedBinding):
        assert result.spec.placeholder == _PLACEHOLDER
        assert "{TEST_SECRET}" in result.spec.inject.format


def test_binding_shaped_strategy_reaches_parsed_binding() -> None:
    """Guard against a vacuous generator: binding_shaped itself must produce
    both single-host and multihost successful parses, or the stamping
    property above passes by never entering its branch."""
    for shape in (str, list):
        find(
            binding_shaped,
            lambda b, shape=shape: (
                isinstance(yaml.safe_load(b)["host"], shape)
                and isinstance(_parse(f"{_ACCEPTED_MARKERS[0]}\n{b}"), ParsedBinding)
            ),
            settings=settings(database=None),
        )


def test_alias_expansion_is_rejected_before_it_runs() -> None:
    """A 24-level merge bomb (under 700 bytes) took ~29s of CPU in the shared
    reload loop. The loader must refuse the first alias, before expansion;
    asserted on the loader's own error, not wall-clock time."""
    with pytest.raises(yaml.YAMLError, match="aliases are not allowed"):
        yaml.load(_merge_bomb(24), Loader=_NoAliasLoader)  # noqa: S506  # nosec B506
    assert isinstance(_parse(f"{_ACCEPTED_MARKERS[0]}\n{_merge_bomb(24)}"), InvalidBinding)


@given(yamlish | mapping_body)
def test_unmarked_note_never_binds(note: str) -> None:
    """ADR-0025: without the marker as the first non-blank line, a note is a
    human description and must never become (or break) a binding."""
    lines = note.splitlines()
    first = next((ln.strip() for ln in lines if ln.strip()), None)
    if first in _ACCEPTED_MARKERS:
        return
    assert isinstance(_parse(note), NoBinding)


# Template source built from real Jinja2 tokens, whitelisted and not, so
# generation reaches the AST validator instead of dying in the lexer.
_tpl_tokens = st.sampled_from(
    [
        "{{ ",
        " }}",
        "{% ",
        " %}",
        "A",
        "B",
        "x",
        "'lit'",
        " ~ ",
        " + ",
        "|",
        "(",
        ")",
        ",",
        "b64encode",
        "b64decode",
        "sha256",
        "urlencode",
        "hmac_sha256",
        "hmac_sha1",
        "totp",
        "__class__",
        ".",
        "[0]",
        "if",
        "for",
        "range",
        "lower",
        "Bearer ",
        ":",
    ]
)
template_source = st.lists(_tpl_tokens, max_size=12).map("".join)
# Syntactically valid expressions, allowed and forbidden, so generation reaches
# the AST validator (the sandbox) rather than dying in Jinja's lexer.
_FILTERS = ["b64encode", "b64decode", "sha256", "urlencode", "lower", "attr('x')"]
_FUNCS = ["hmac_sha256", "hmac_sha1", "totp", "range", "cycler"]
template_expr = st.recursive(
    st.sampled_from(["A", "B", "x", "'lit'", "1", "A.__class__", "A[0]"]),
    lambda e: st.one_of(
        st.tuples(e, e).map(lambda p: f"{p[0]} + {p[1]}"),
        st.tuples(e, e).map(lambda p: f"{p[0]} ~ {p[1]}"),
        st.tuples(e, st.sampled_from(_FILTERS)).map(lambda p: f"({p[0]}) | {p[1]}"),
        st.tuples(st.sampled_from(_FUNCS), e, e).map(lambda p: f"{p[0]}({p[1]}, {p[2]})"),
        e.map(lambda x: f"({x}).upper()"),
    ),
    max_leaves=6,
).map(lambda x: "Bearer {{ " + x + " }}")


@given(template_source | template_expr | st.text(max_size=60))
@settings(max_examples=500)
def test_template_compile_raises_only_unsupported(source: str) -> None:
    with contextlib.suppress(UnsupportedTemplateError):
        KowTemplate(source, ["A", "B"])


# Deep nesting is a fixed shape, so each depth runs once here rather than
# hundreds of times inside a Hypothesis loop. Depths straddle Python's
# recursion limit and compiler nesting limit, all under the size caps.
_DEPTHS = [50, 200, 500, 1000, 1500]


@pytest.mark.parametrize("depth", _DEPTHS)
def test_deeply_nested_note_fails_closed(depth: int) -> None:
    note = f"{_ACCEPTED_MARKERS[0]}\nhost: " + "[" * depth + "]" * depth
    assert isinstance(_parse(note), InvalidBinding)
    if depth > _NoAliasLoader._MAX_DEPTH:
        # Rejected by the depth cap, before Python's recursion limit is reached.
        with pytest.raises(yaml.YAMLError, match="nested too deeply"):
            yaml.load(note, Loader=_NoAliasLoader)  # noqa: S506  # nosec B506


@pytest.mark.parametrize("depth", _DEPTHS)
@pytest.mark.parametrize(
    "shape",
    [
        lambda n: "{{ " + "(" * n + "A" + ")" * n + " }}",
        lambda n: "{{ A" + " + A" * n + " }}",
        lambda n: "{{ A" + " | sha256" * (n // 10) + " }}",
    ],
    ids=["paren", "add", "filter"],
)
def test_deeply_nested_template_is_a_config_error(shape, depth: int) -> None:  # noqa: ANN001
    with contextlib.suppress(UnsupportedTemplateError):
        KowTemplate(shape(depth)[:4096], ["A", "B"])


@pytest.mark.parametrize(
    "literal", ["0x" + "f" * 3600, "1" + "0" * 4000, "1e" + "9" * 400, "'" + "x" * 4000 + "'"]
)
def test_oversized_template_literal_is_a_config_error(literal: str) -> None:
    with contextlib.suppress(UnsupportedTemplateError):
        KowTemplate("{{ " + literal + " }}", ["A", "B"])


@pytest.mark.parametrize("depth", [1, 10, 30, 50, 90])
@pytest.mark.parametrize("helper", ["b64encode", "urlencode", "sha256"])
def test_filter_chains_cannot_expand_output_unboundedly(helper: str, depth: int) -> None:
    """Each b64encode grows its input by 4/3; 50 of them once produced ~19.5M
    chars from a 9-byte value. Output must stay under the cap or fail cleanly."""
    try:
        tpl = KowTemplate("{{ A" + f" | {helper}" * depth + " }}", ["A", "B"])
    except UnsupportedTemplateError:
        return  # long chains hit the compiler nesting limit first: also bounded
    try:
        out = tpl.render({"A": "123456789", "B": "x"})
    except TemplateRenderError:
        assert helper != "sha256"  # fixed 64-char output never trips the cap
    else:
        assert len(out) <= MAX_RENDER_VALUE_LEN


def test_concatenation_output_is_capped() -> None:
    big = "x" * (MAX_RENDER_VALUE_LEN // 2 + 1)
    with pytest.raises(TemplateRenderError, match="output exceeds"):
        KowTemplate("{{ A + B }}", ["A", "B"]).render({"A": big, "B": big})


@given(template_expr, st.text(max_size=20), st.text(max_size=20))
@settings(max_examples=300)
def test_any_template_that_compiles_renders_safely(source: str, a: str, b: str) -> None:
    """Whatever the validator lets through must render to a str or fail with
    the one render-boundary exception the addon catches."""
    try:
        tpl = KowTemplate(source, ["A", "B"])
    except UnsupportedTemplateError:
        return
    with contextlib.suppress(TemplateRenderError):
        assert isinstance(tpl.render({"A": a, "B": b}), str)


# Every whitelisted filter/function applied to secret-bearing variables.
_RENDER_TEMPLATES = [
    "{{ A }}:{{ B }}",
    "{{ A | b64encode }}",
    "{{ A | b64decode }}",
    "{{ (A + ':' + B) | b64encode }}",
    "{{ A | sha256 }}",
    "{{ A | urlencode }}",
    "{{ hmac_sha256(A, B) }}",
    "{{ hmac_sha1(A, B) }}",
    "{{ totp(A) }}",
]
# Secret values: arbitrary text (failure paths) plus valid base64 / base32
# so b64decode and totp also reach their success paths.
_b64_valid = st.text(min_size=8, max_size=30).map(lambda t: base64.b64encode(t.encode()).decode())
_b32_valid = st.binary(min_size=10, max_size=20).map(lambda b: base64.b32encode(b).decode())
# Lone surrogates are added explicitly: st.text excludes them by default, and
# they are what make UnicodeEncodeError quote a secret character.
_secret_chars = st.characters() | st.integers(0xD800, 0xDFFF).map(chr)
secret_values = (
    st.text(alphabet=_secret_chars, min_size=8, max_size=40).filter(str.strip)
    | _b64_valid
    | _b32_valid
)


def _leak_forms(secret: str) -> set[str]:
    """Ways a secret can surface in an error string: verbatim, repr/escaped,
    or an individual non-ASCII/control character in escaped form (which
    discloses a character AND its position, e.g. UnicodeEncodeError)."""
    forms = {secret, repr(secret)[1:-1]}
    forms |= {repr(c)[1:-1] for c in secret if not c.isascii() or not c.isprintable()}
    return {f for f in forms if f}


@given(st.sampled_from(_RENDER_TEMPLATES), secret_values, secret_values)
@settings(max_examples=300)
def test_render_is_total_and_errors_never_echo_secrets(source: str, a: str, b: str) -> None:
    tpl = KowTemplate(source, ["A", "B"])
    try:
        out = tpl.render({"A": a, "B": b})
    except TemplateRenderError as e:
        msg = str(e)
        for form in _leak_forms(a) | _leak_forms(b):
            assert form not in msg, f"render error discloses secret material {form!r}: {msg}"
    else:
        assert isinstance(out, str)
        if "totp" in source:
            assert out.isdigit() and len(out) == 6
