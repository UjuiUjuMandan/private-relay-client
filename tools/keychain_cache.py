"""Non-executing decoder for the observed macOS NSPToken Keychain archive."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import plistlib

UTC = timezone.utc
COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=UTC)
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_OBJECTS = 100_000


class CacheFormatError(ValueError):
    pass


class Archive:
    """Resolve a small allowlist of NSKeyedArchiver types without ObjC unarchiving.

    No pickle, eval, NSKeyedUnarchiver, or instantiation of archive-named classes.
    Unknown types, cycles, and excessive nesting fail closed.
    """

    def __init__(self, raw):
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise CacheFormatError("Archive exceeds the 16 MiB limit.")
        try:
            self.archive = plistlib.loads(raw)
        except Exception:
            raise CacheFormatError("Cache is not a valid property list.") from None
        if not isinstance(self.archive, dict) or self.archive.get("$archiver") != "NSKeyedArchiver":
            raise CacheFormatError("Expected an NSKeyedArchiver property list.")
        self.objects = self.archive.get("$objects")
        if not isinstance(self.objects, list) or not 1 <= len(self.objects) <= MAX_OBJECTS:
            raise CacheFormatError("Archive has an invalid object table.")
        self.active = set()
        self.resolved = {}
        self.visits = 0

    def root(self):
        top = self.archive.get("$top")
        if not isinstance(top, dict) or "root" not in top:
            raise CacheFormatError("Archive has no root.")
        return self.resolve(top["root"])

    def resolve(self, value, depth=0):
        self.visits += 1
        if depth > 64 or self.visits > MAX_OBJECTS * 10:
            raise CacheFormatError("Archive is too deeply nested or complex.")
        if isinstance(value, plistlib.UID):
            index = value.data
            if index >= len(self.objects):
                raise CacheFormatError("Archive reference is out of bounds.")
            if index == 0:
                return None
            if index in self.active:
                raise CacheFormatError("Archive contains a reference cycle.")
            if index in self.resolved:
                return self.resolved[index]
            self.active.add(index)
            try:
                result = self.resolve(self.objects[index], depth + 1)
                self.resolved[index] = result
                return result
            finally:
                self.active.remove(index)
        if isinstance(value, list):
            return [self.resolve(x, depth + 1) for x in value]
        if not isinstance(value, dict):
            if isinstance(value, (str, bytes, int, float, bool, datetime, type(None))):
                return value
            raise CacheFormatError("Unexpected archive value type.")
        class_ref = value.get("$class")
        if not isinstance(class_ref, plistlib.UID) or class_ref.data >= len(self.objects):
            raise CacheFormatError("Object has no valid class reference.")
        class_info = self.objects[class_ref.data]
        name = class_info.get("$classname") if isinstance(class_info, dict) else None
        if name in ("NSData", "NSMutableData"):
            result = value.get("NS.data")
            if not isinstance(result, bytes):
                raise CacheFormatError("NSData has no byte payload.")
            return result
        if name in ("NSArray", "NSMutableArray"):
            members = value.get("NS.objects")
            if not isinstance(members, list):
                raise CacheFormatError("NSArray has no member list.")
            return self.resolve(members, depth + 1)
        if name == "NSDate":
            seconds = value.get("NS.time")
            if type(seconds) not in (int, float):
                raise CacheFormatError("NSDate has no numeric timestamp.")
            try:
                return COCOA_EPOCH + timedelta(seconds=seconds)
            except (ValueError, OverflowError):
                raise CacheFormatError("NSDate timestamp is out of range.") from None
        if name == "NSPToken":
            return {k: self.resolve(v, depth + 1) for k, v in value.items() if k != "$class"}
        raise CacheFormatError("Unsupported archived class; no objects were instantiated.")


@dataclass(repr=False)
class TokenCache:
    account: str
    expires_at: datetime
    tokens: list = field(repr=False)
    salts: list = field(default_factory=list, repr=False)
    paired_account: str | None = None

    @classmethod
    def from_root(cls, root, account):
        if not isinstance(root, dict):
            raise CacheFormatError("Expected an NSPToken root object.")
        tokens, expiry = root.get("tokenArray"), root.get("tokenExpirationDate")
        if not isinstance(tokens, list) or not all(isinstance(t, bytes) and t for t in tokens):
            raise CacheFormatError("NSPToken has no valid tokenArray of byte strings.")
        if not isinstance(expiry, datetime):
            raise CacheFormatError("NSPToken has no tokenExpirationDate; refusing to guess validity.")
        salts = root.get("saltsArray") or []
        if not isinstance(salts, list) or not all(isinstance(s, bytes) for s in salts):
            raise CacheFormatError("NSPToken has an unsupported saltsArray.")
        if salts and len(salts) != len(tokens):
            raise CacheFormatError("Salt and token counts differ; refusing to lose token associations.")
        paired = root.get("pairedTokenAccount")
        if paired is not None and not isinstance(paired, str):
            raise CacheFormatError("NSPToken has an unsupported pairedTokenAccount.")
        return cls(account, expiry.replace(tzinfo=UTC) if expiry.tzinfo is None else expiry,
                   tokens, salts, paired)

    def __repr__(self):
        return f"TokenCache(account={self.account!r}, count={len(self.tokens)}, tokens=<redacted>)"


@dataclass(repr=False)
class TokenStore:
    """One Keychain provider item contains an array of expiring NSPToken batches."""

    account: str
    batches: list = field(repr=False)

    @classmethod
    def decode(cls, raw, account):
        root = Archive(raw).root()
        if isinstance(root, dict):
            root = [root]  # Also accept a standalone batch for offline analysis.
        if not isinstance(root, list):
            raise CacheFormatError("Expected an array of NSPToken batches.")
        return cls(account, [TokenCache.from_root(batch, account) for batch in root])

    def __repr__(self):
        return f"TokenStore(account={self.account!r}, batches={len(self.batches)}, tokens=<redacted>)"
