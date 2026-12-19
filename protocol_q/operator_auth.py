"""Local RFC 6238 operator verification with durable, single-use time steps."""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Callable, TypeVar

from . import keys, token_custody

_DOMAIN = b"Protocol-Q/operator-totp/v1\0"
_LENGTHS = {"sha1": 20, "sha256": 32, "sha512": 64}
_PURPOSE = b"O"
_PERIOD = 30
_FAILURE_LIMIT = 5
_T = TypeVar("_T")


class OperatorRefused(ValueError):
    """Invalid enrollment, unavailable factor or rejected authentication."""


class ReplayStateRefused(OperatorRefused):
    """The replay authority could not safely record a decision."""


def _check(ok):
    if not ok:
        raise OperatorRefused("Operator authentication refused")


def _state(ok):
    if not ok:
        raise ReplayStateRefused("Operator replay state unavailable")


def generate_seed(algorithm: str = "sha256") -> bytes:
    """Provision a fresh, dedicated random seed over a trusted enrollment path."""
    _check(type(algorithm) is str and algorithm in _LENGTHS)
    return os.urandom(_LENGTHS[algorithm])


def _seed_ok(seed):
    return type(seed) is bytes and len(seed) in _LENGTHS.values()


def store_password_seed(seed: bytes, output: Path, password: bytes) -> str:
    """Use a distinct record purpose from identity and PSK storage."""
    _check(_seed_ok(seed))
    return keys._store(seed, _PURPOSE, output, password)


class PasswordSeed(keys._PasswordRecord):
    def __call__(self) -> bytes:
        seed = self._read(_PURPOSE)
        _check(_seed_ok(seed))
        return seed


def store_token_seed(seed: bytes, output: Path, token: token_custody.TokenKey) -> str:
    _check(_seed_ok(seed))
    return token_custody._store(seed, _PURPOSE, output, token)


class TokenSeed(token_custody._Record):
    def __call__(self) -> bytes:
        seed = self._read(_PURPOSE)
        _check(_seed_ok(seed))
        return seed

    def rewrap(self, output: Path, target: token_custody.TokenKey) -> str:
        self._check_target(target)
        return store_token_seed(self(), output, target)


def _step():
    # Always resample under the writer lock. Do not accept caller timestamps.
    seconds = time.time_ns() // 1_000_000_000
    _state(0 <= seconds // _PERIOD < 2**63)
    return seconds // _PERIOD


def _code(seed, step, algorithm, digits):
    mac = hmac.digest(seed, step.to_bytes(8, "big"), algorithm)
    offset = mac[-1] & 15
    integer = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    return str(integer % (10**digits)).zfill(digits)


def _name_ok(name):
    return type(name) is str and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name)


@dataclass(frozen=True)
class Operator:
    """Trusted verifier configuration. Never build it from the login request."""
    name: str
    get_seed: Callable[[], bytes] = field(repr=False)
    algorithm: str = "sha256"
    digits: int = 8
    allow_previous: bool = False

    def __post_init__(self):
        _check(_name_ok(self.name) and callable(self.get_seed)
               and type(self.algorithm) is str and self.algorithm in _LENGTHS
               and type(self.digits) is int and self.digits in (6, 8)
               and type(self.allow_previous) is bool)

    def _seed(self):
        try:
            seed = self.get_seed()
        except Exception:
            raise OperatorRefused("Operator authentication refused") from None
        _check(type(seed) is bytes and len(seed) == _LENGTHS[self.algorithm])
        return seed

    def _match(self, seed, code, now):
        if type(code) is not str or len(code) != self.digits or not code.isascii() or not code.isdecimal():
            return None
        current = hmac.compare_digest(_code(seed, now, self.algorithm, self.digits), code)
        previous = now > 0 and hmac.compare_digest(_code(seed, now - 1, self.algorithm, self.digits), code)
        # Refuse an ambiguous adjacent collision even in current-only mode.
        if current and not previous:
            return now
        if previous and not current and self.allow_previous:
            return now - 1
        return None

    def _mac(self, seed, store_id, last, seen, failures):
        fields = (store_id, self.name, self.algorithm, self.digits, int(self.allow_previous),
                  last, seen, failures)
        return hmac.digest(seed, _DOMAIN + b"state\0" + "|".join(map(str, fields)).encode("ascii"), "sha256")


_SCHEMA = """
CREATE TABLE authority (id TEXT PRIMARY KEY NOT NULL);
CREATE TABLE operators (
    name TEXT PRIMARY KEY NOT NULL,
    tag BLOB UNIQUE NOT NULL,
    last INTEGER NOT NULL,
    seen INTEGER NOT NULL,
    failures INTEGER NOT NULL,
    mac BLOB NOT NULL
);
CREATE TABLE retired (tag BLOB PRIMARY KEY NOT NULL);
"""


def _connect(path):
    # mode=rw prevents accidental reinitialization after state loss.
    return sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5)


@dataclass(frozen=True)
class ReplayStore:
    """One local authority shared by every protected action for these operators."""
    path: Path
    store_id: str

    def __post_init__(self):
        _state(isinstance(self.path, Path) and self.path.is_absolute() and type(self.store_id) is str
               and re.fullmatch("[0-9a-f]{64}", self.store_id))

    @classmethod
    def create(cls, path: Path) -> ReplayStore:
        """Explicit one-time setup. Persist the returned store_id in trusted policy."""
        _state(isinstance(path, Path) and path.is_absolute())
        store = cls(path, os.urandom(32).hex())
        try:
            with tempfile.TemporaryDirectory(dir=path.parent) as folder:
                staged = Path(folder) / "authority.db"
                staged.touch(mode=0o600, exist_ok=False)
                with closing(_connect(staged)) as db:
                    db.executescript(_SCHEMA)
                    db.execute("INSERT INTO authority VALUES (?)", (store.store_id,))
                os.link(staged, path)
        except (sqlite3.Error, OSError, ValueError):
            raise ReplayStateRefused("Cannot create operator replay state") from None
        return store

    @contextmanager
    def _transaction(self, *, write=True):
        try:
            _state(not self.path.is_symlink() and self.path.is_file())
            with closing(_connect(self.path)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                _state(db.execute("SELECT id FROM authority LIMIT 2").fetchall() == [(self.store_id,)])
                yield db
                db.commit()
        except OperatorRefused:
            raise
        except (sqlite3.Error, OSError, ValueError, OverflowError, TypeError):
            raise ReplayStateRefused("Operator replay state unavailable") from None

    def enroll(self, operator: Operator, code: str) -> None:
        """Trusted administration only. Consume the first correct code as proof of setup."""
        _check(isinstance(operator, Operator))
        seed = operator._seed()
        tag = hashlib.sha256(_DOMAIN + b"seed\0" + seed).digest()
        with self._transaction() as db:
            _check(db.execute("SELECT 1 FROM retired WHERE tag=?", (tag,)).fetchone() is None)
            _check(db.execute("SELECT 1 FROM operators WHERE name=? OR tag=?",
                              (operator.name, tag)).fetchone() is None)
            now = _step()
            last = operator._match(seed, code, now)
            _check(last is not None)
            mac = operator._mac(seed, self.store_id, last, now, 0)
            db.execute("INSERT INTO operators VALUES (?,?,?,?,?,?)", (operator.name, tag, last, now, 0, mac))

    def revoke(self, name: str) -> None:
        """Trusted administration only. Retire the seed even if the factor was lost."""
        _check(_name_ok(name))
        with self._transaction() as db:
            inserted = db.execute("INSERT INTO retired SELECT tag FROM operators WHERE name=?", (name,))
            _check(inserted.rowcount == 1)
            _state(db.execute("DELETE FROM operators WHERE name=?", (name,)).rowcount == 1)

    def _consume(self, operator, code):
        _check(isinstance(operator, Operator))
        # Reject unknown or throttled accounts without a token login or password
        # derivation. This read can only deny. Never hold a DB lock during a prompt.
        with self._transaction(write=False) as db:
            row = db.execute("SELECT seen,failures FROM operators WHERE name=?",
                             (operator.name,)).fetchone()
            _check(row is not None)
            seen, failures = row
            _state(type(seen) is int and type(failures) is int)
            now = _step()
            _check(now > seen or (now == seen and failures < _FAILURE_LIMIT))
        seed = operator._seed()
        # Recheck the authenticated state and clock under the writer lock.
        with self._transaction() as db:
            row = db.execute("SELECT tag,last,seen,failures,mac FROM operators WHERE name=?",
                             (operator.name,)).fetchone()
            _check(row is not None)
            tag, last, seen, failures, mac = row
            _state(all(type(x) is int for x in (last, seen, failures))
                   and 0 <= last <= seen and 0 <= failures <= _FAILURE_LIMIT
                   and type(tag) is bytes and type(mac) is bytes)
            _check(hmac.compare_digest(tag, hashlib.sha256(_DOMAIN + b"seed\0" + seed).digest()))
            _check(hmac.compare_digest(mac, operator._mac(seed, self.store_id, last, seen, failures)))
            now = _step()
            _check(now >= seen)
            if now > seen:
                failures = 0
            _check(failures < _FAILURE_LIMIT)
            match = operator._match(seed, code, now)
            accepted = match is not None and match > last
            if accepted:
                last = match
            else:
                failures += 1
            new_mac = operator._mac(seed, self.store_id, last, now, failures)
            updated = db.execute("UPDATE operators SET last=?,seen=?,failures=?,mac=? WHERE name=?",
                                 (last, now, failures, new_mac, operator.name))
            _state(updated.rowcount == 1)
        # Refuse only after persisting failed attempts, and return only after commit.
        _check(accepted)

    def run(self, operator: Operator, code: str, operation: Callable[[], _T]) -> _T:
        """Consume before invoking the application operation. A downstream error still spends the code."""
        _check(callable(operation))
        self._consume(operator, code)
        return operation()
