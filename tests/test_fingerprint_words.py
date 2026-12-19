"""Lane 36: fingerprints as words and QR. Every form must decode to the full 32 bytes, and one
wrong or swapped word must be refused with nothing enrolled. See prereg/fingerprint-words.md."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from protocol_q import fpwords
from protocol_q.fpwords import FingerprintFormError
from protocol_q.identity import IdentityError, enroll, fingerprint, keygen, normalize_fingerprint

DIGESTS = st.binary(min_size=32, max_size=32)
EDGES = [bytes(32), b"\xff" * 32, bytes(31) + b"\x01", b"\x80" + bytes(31)]
SAMPLES = [hashlib.sha256(f"lane36 sample {n}".encode()).digest() for n in range(3)] + EDGES[:2]
EXAMPLES = int(os.environ.get("PROTOCOL_Q_WORDS_EXAMPLES", "2000"))


def _q(*args, cwd, env, ok=True):
    p = subprocess.run([sys.executable, "-m", "protocol_q", *args], cwd=cwd,
                       env=dict(env, PYTHONIOENCODING="utf-8"),
                       capture_output=True, encoding="utf-8", timeout=120)
    assert (p.returncode == 0) == ok, p.stderr
    return p


# ------------------------------------------------------------ the list and the field

def test_wordlist_is_published_bip39_english():
    words = fpwords.wordlist()
    raw = (Path(fpwords.__file__).with_name("bip39-english.txt")).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == fpwords.WORDLIST_SHA256   # no CRLF in the package
    assert len(words) == 2048 and words[0] == "abandon" and words[-1] == "zoo"
    assert len({w[:4] for w in words}) == 2048                           # BIP-39's own design rule


def test_modulus_is_primitive_and_weights_distinct():
    value, order = 2, 1
    while value != 1:
        value, order = fpwords._mul(value, 2), order + 1
    assert order == 2047
    weights = fpwords._weights()
    assert len(set(weights)) == fpwords.DATA_WORDS and 0 not in weights and 1 not in weights


# ------------------------------------------------------------ round trips

@pytest.mark.parametrize("digest", EDGES)
def test_edge_digests_round_trip_every_form(digest):
    words = fpwords.to_words(digest)
    assert len(words) == 25
    for text in (" ".join(words), fpwords.format_words(words), "-".join(words).upper(),
                 ",\n".join(words), fpwords.qr_payload(digest), fpwords.qr_payload(digest).lower(),
                 digest.hex(), digest.hex().upper(), " ".join(re.findall("....", digest.hex())),
                 ":".join(re.findall("..", digest.hex()))):
        assert fpwords.parse(text) == digest
        assert normalize_fingerprint(text) == digest.hex()


@settings(max_examples=EXAMPLES, deadline=None)
@given(DIGESTS)
def test_round_trip_property(digest):
    words = fpwords.to_words(digest)
    back = fpwords.from_words(fpwords.format_words(words))
    assert back == digest and len(back) == 32
    assert fpwords.from_qr_payload(fpwords.qr_payload(digest)) == digest
    assert len(normalize_fingerprint(" ".join(words))) == 64


@settings(max_examples=EXAMPLES, deadline=None)
@given(DIGESTS, DIGESTS)
def test_distinct_digests_never_render_the_same_words(a, b):
    if a != b:
        assert fpwords.to_words(a) != fpwords.to_words(b)


# ------------------------------------------------------------ refusals: wrong and swapped words

@pytest.mark.parametrize("digest", SAMPLES)
def test_every_single_wrong_word_is_refused(digest):
    words = fpwords.to_words(digest)
    vocabulary = fpwords.wordlist()
    passed = []
    for position in range(25):
        for replacement in vocabulary:
            if replacement == words[position]:
                continue
            trial = words[:position] + [replacement] + words[position + 1:]
            try:
                fpwords.from_words(" ".join(trial))
            except FingerprintFormError:
                continue
            passed.append((position, replacement))
    assert passed == []


@pytest.mark.parametrize("digest", SAMPLES)
def test_every_swap_of_two_different_words_is_refused(digest):
    words = fpwords.to_words(digest)
    checked, expected = 0, sum(words[i] != words[j] for i in range(25) for j in range(i + 1, 25))
    for i in range(25):
        for j in range(i + 1, 25):
            if words[i] == words[j]:
                continue
            trial = list(words)
            trial[i], trial[j] = trial[j], trial[i]
            with pytest.raises(FingerprintFormError, match="misheard or two were swapped"):
                fpwords.from_words(" ".join(trial))
            checked += 1
    assert checked == expected
    if digest not in EDGES:
        assert checked >= 290    # 300 pairs less any repeated words; the edge cases repeat a lot


@pytest.mark.parametrize("text, message", [
    (" ".join(["abandon"] * 24), "25 words; got 24"),
    (" ".join(["abandon"] * 26), "25 words; got 26"),
    (" ".join(["abandon"] * 24 + ["zzzz"]), r"word 25 \('zzzz'\)"),
    ("abandon " * 23 + "aban abandon", r"word 24 \('aban'\)"),     # no prefix completion
    ("9cfe 49c3", "64 hex digits"),
    ("PROTOCOL-Q:FP:SHA256:" + "AB" * 31, "exactly 64 hex digits"),
    ("PROTOCOL-Q:FP:SHA256:" + "AB" * 33, "exactly 64 hex digits"),
    ("", "64 hex digits, 25 words"),
])
def test_malformed_input_is_refused(text, message):
    with pytest.raises(FingerprintFormError, match=message):
        fpwords.parse(text)


def test_nonzero_padding_is_refused_even_with_a_valid_checksum():
    indices = [0] * 23 + [1]                       # the last data word sets a padding bit
    words = fpwords.wordlist()
    text = " ".join([words[i] for i in indices] + [words[fpwords._checksum(indices)]])
    with pytest.raises(FingerprintFormError, match="not a Protocol-Q fingerprint"):
        fpwords.from_words(text)


# ------------------------------------------------------------ enroll writes nothing on refusal

@pytest.fixture(scope="module")
def bob(tmp_path_factory):
    folder = tmp_path_factory.mktemp("bob")
    return keygen("bob", folder, backend="native")[1]


def _peers(home):
    folder = home / "peers"
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def test_wrong_or_swapped_words_enroll_nothing(bob, tmp_path, monkeypatch):
    monkeypatch.setenv("PROTOCOL_Q_HOME", str(tmp_path))
    words = fpwords.to_words(fingerprint(bob))
    vocabulary = fpwords.wordlist()
    attempts = 0
    for position in range(25):
        for replacement in (vocabulary[0], vocabulary[1], vocabulary[-1]):
            if replacement != words[position]:
                with pytest.raises(IdentityError, match="Nothing was enrolled"):
                    enroll(bob, " ".join(words[:position] + [replacement] + words[position + 1:]))
                attempts += 1
    for i in range(25):
        for j in range(i + 1, 25):
            if words[i] != words[j]:
                trial = list(words)
                trial[i], trial[j] = trial[j], trial[i]
                with pytest.raises(IdentityError, match="Nothing was enrolled"):
                    enroll(bob, " ".join(trial))
                attempts += 1
    assert attempts > 300 and _peers(tmp_path) == []


def test_words_for_someone_else_are_a_mismatch(bob, tmp_path, monkeypatch):
    monkeypatch.setenv("PROTOCOL_Q_HOME", str(tmp_path))
    other = fpwords.format_words(fpwords.to_words(hashlib.sha256(b"not bob").digest()))
    with pytest.raises(IdentityError, match="Fingerprint mismatch: nothing was enrolled"):
        enroll(bob, other)
    assert _peers(tmp_path) == []


@pytest.mark.parametrize("form", ["hex", "words", "qr"])
def test_every_form_enrolls_the_same_full_digest(bob, tmp_path, monkeypatch, form):
    monkeypatch.setenv("PROTOCOL_Q_HOME", str(tmp_path))
    digest = fingerprint(bob)
    text = {"hex": digest, "words": " ".join(fpwords.to_words(digest)),
            "qr": fpwords.qr_payload(digest)}[form]
    enroll(bob, text)
    stored = (tmp_path / "peers" / "bob.fingerprint").read_text(encoding="ascii")
    assert stored == digest + "\n" and len(bytes.fromhex(stored.strip())) == 32


# ------------------------------------------------------------ command line

def test_cli_fingerprint_words_qr_and_expect(tmp_path):
    env = {**os.environ, "PROTOCOL_Q_HOME": str(tmp_path / "home")}
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    _q("keygen", "--backend", "native", "--name", "alice", cwd=a, env=env)
    _q("keygen", "--backend", "native", "--name", "bob", cwd=b, env=env)
    (a / "bob.pem").write_bytes((b / "bob.pem").read_bytes())

    plain = json.loads(_q("fingerprint", "bob.pem", cwd=b, env=env).stdout)
    assert set(plain) == {"operation", "backend", "file", "fingerprint"}       # unchanged default
    worded = json.loads(_q("fingerprint", "bob.pem", "--words", cwd=b, env=env).stdout)
    assert worded["fingerprint"] == plain["fingerprint"]
    assert len(fpwords.SEPARATORS.split(worded["words"])) == 25

    qr = _q("fingerprint", "bob.pem", "--qr", cwd=b, env=env).stdout.splitlines()
    shown = json.loads(qr[-1])
    assert shown["qr_payload"] == fpwords.qr_payload(plain["fingerprint"].replace(" ", ""))
    assert len(qr) > 10 and all(line.startswith("\x1b[30;107m") for line in qr[:-1])

    swapped = worded["words"].split()
    swapped[0], swapped[2] = swapped[2], swapped[0]
    p = _q("enroll", "bob.pem", "--expect", " ".join(swapped), cwd=a, env=env, ok=False)
    assert "Nothing was enrolled" in p.stderr and not (tmp_path / "home" / "peers").exists()

    (a / "r.txt").write_bytes(b"report")
    _q("seal", "--backend", "native", "--to", "bob.pem", "--expect", worded["words"],
       "--key", "alice.key", "r.txt", "r.pq", cwd=a, env=env)
    stored = (tmp_path / "home" / "peers" / "bob.fingerprint").read_text().strip()
    assert stored == plain["fingerprint"].replace(" ", "").lower()
    _q("seal", "--backend", "native", "--to", "bob.pem", "--expect", shown["qr_payload"],
       "--key", "alice.key", "r.txt", "r2.pq", cwd=a, env=env)


def test_qr_image_decodes_to_the_payload():
    """Rebuild the printed terminal characters into pixels and scan them with ZXing."""
    zxingcpp = pytest.importorskip("zxingcpp", reason="NOT RUN without zxing-cpp: no QR decoder")
    import numpy as np
    digests = [hashlib.sha256(f"qr {n}".encode()).digest() for n in range(200)] + EDGES
    for digest in digests:
        rows = []
        for line in fpwords.terminal_qr(digest).splitlines():
            cells = re.sub(r"\x1b\[[0-9;]*m", "", line)
            rows.append([c in "\u2580\u2588" for c in cells])
            rows.append([c in "\u2584\u2588" for c in cells])
        image = np.kron(np.where(np.array(rows), 0, 255).astype("uint8"), np.ones((6, 6), "uint8"))
        found = zxingcpp.read_barcodes(image)
        assert [r.text for r in found] == [fpwords.qr_payload(digest)]
        assert fpwords.parse(found[0].text) == digest


def test_readaloud_trial_tool_scores_a_scripted_session(tmp_path):
    """The metric tool, driven with scripted answers: all right except one per form."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    import readaloud_trial as trial_tool
    trials = trial_tool.plan("scripted", 3)
    assert [t["form"] for t in trials][:2] in (["hex", "words"], ["words", "hex"])
    answers = []
    for t in trials:
        text = trial_tool.shown(t)
        if t["trial"] in (1, 2):                       # one misheard unit in each form
            parts = text.split(" ")
            parts[0] = "abandon" if t["form"] == "words" else "0000" if parts[0] != "0000" else "1111"
            text = " ".join(parts)
        answers += ["", text]
    out = tmp_path / "trial.json"
    p = subprocess.run([sys.executable, str(Path(trial_tool.__file__)), "score", "--seed", "scripted",
                        "--per-form", "3", "--out", str(out)], input="\n".join(answers) + "\n",
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    summary = json.loads(out.read_text())["summary"]
    assert summary["hex"]["wrong_trials"] == 1 and summary["words"]["wrong_trials"] == 1
    assert summary["words"]["wrong_caught_by_checksum"] == 1
    assert summary["hex"]["units_wrong_total"] == 1 and summary["words"]["units_wrong_total"] == 1
