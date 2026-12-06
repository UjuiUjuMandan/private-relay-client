#!/usr/bin/env python3
"""Export cached Private Relay tokens to a relayd bundle using macOS Keychain."""

import argparse
import base64
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import sys
import tempfile

from keychain import KeychainError, RelayKeychain, SERVICE
from keychain_cache import COCOA_EPOCH, UTC, CacheFormatError, TokenStore


# Match the blob sizes accepted by tools/refresh_bundle.py. Only examine
# tokenArray entries, since the archive can also contain salts and metadata.
TOKEN_SIZES = {162, 321, 354}


def bundle_store(store, cutoff):
    seen = set()
    tokens = []
    for batch in sorted(store.batches, key=lambda batch: batch.expires_at, reverse=True):
        if batch.expires_at <= cutoff:
            break
        blobs = []
        for token in batch.tokens:
            if len(token) in TOKEN_SIZES and token not in seen:
                seen.add(token)
                blobs.append(base64.urlsafe_b64encode(token).decode("ascii").rstrip("="))
        if blobs:
            tokens.append({
                "blobs": blobs,
                "exp_apple_epoch": int((batch.expires_at - COCOA_EPOCH).total_seconds()),
            })
    if not tokens:
        raise CacheFormatError(
            "No supported tokens have sufficient cache lifetime. "
            "Enable iCloud Private Relay and browse in Safari, then retry."
        )
    return {"svce": SERVICE, "acct": store.account, "label": store.account, "tokens": tokens}


def acquire_bundle(keychain, accounts, min_ttl, now=None):
    # Read each explicitly requested account once. Complete every read before
    # building the bundle, so a failed account never publishes a partial update.
    stores = []
    for account in dict.fromkeys(accounts):
        try:
            stores.append(TokenStore.decode(keychain.read(account), account))
        except (KeychainError, CacheFormatError) as exc:
            raise CacheFormatError(f"{account!r}: {exc}") from None

    now = now or datetime.now(UTC)
    cutoff = now + timedelta(seconds=min_ttl)
    entries = []
    for store in stores:
        try:
            entries.append(bundle_store(store, cutoff))
        except CacheFormatError as exc:
            raise CacheFormatError(f"{store.account!r}: {exc}") from None
    return {"version": 1, "exported": now.isoformat(), "stores": entries}


def update_bundle(keychain, accounts, min_ttl, path):
    """Refresh requested stores independently and keep other stores in the bundle."""
    now = datetime.now(UTC)
    updated = {}
    errors = []
    for account in dict.fromkeys(accounts):
        try:
            document = acquire_bundle(keychain, [account], min_ttl, now=now)
            updated[account.casefold()] = document["stores"][0]
        except CacheFormatError as exc:
            errors.append(str(exc))
    if not updated:
        raise CacheFormatError("\n".join(errors) or "No cache accounts requested.")
    for error in errors:
        print(f"Keychain update kept any existing store for {error}", file=sys.stderr)

    # Bounded read of the owner's previous bundle. Treat a malformed file as
    # an error so a partial update cannot discard its other stores silently.
    try:
        with path.open("rb") as handle:
            raw = handle.read(16 * 1024 * 1024 + 1)
    except FileNotFoundError:
        old_stores = []
    else:
        if len(raw) > 16 * 1024 * 1024:
            raise CacheFormatError("Existing relay bundle exceeds the merge size limit.")
        try:
            old_stores = json.loads(raw)["stores"]
            if not isinstance(old_stores, list) or not all(
                isinstance(store["acct"], str) and isinstance(store["tokens"], list)
                and all(isinstance(batch["blobs"], list) for batch in store["tokens"])
                for store in old_stores
            ):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            raise CacheFormatError("Existing relay bundle is invalid and could not be merged.") from None

    kept = [store for store in old_stores if store["acct"].casefold() not in updated]
    return {"version": 1, "exported": now.isoformat(), "stores": [*kept, *updated.values()]}


def write_bundle(path, bundle):
    """Publish a mode-0600 bundle atomically in the destination directory."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=".keychain-", delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            os.fchmod(handle.fileno(), 0o600)
            json.dump(bundle, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list-accounts", action="store_true", help="list cache account names")
    mode.add_argument("--account", action="append", help="exact cache account, repeatable (default: CloudFlare)")
    parser.add_argument("--allow-ui", action="store_true", help="allow macOS Keychain authorization prompts")
    parser.add_argument("--out", type=Path, default=Path("tokens/keychain-bundle.json"),
                        help="bundle path to create or replace (default: %(default)s)")
    parser.add_argument("--min-ttl", type=int, default=60, help="minimum remaining cache lifetime in seconds (default: %(default)s)")
    parser.add_argument("--merge", action="store_true", help="update successful account reads and preserve other stores")
    args = parser.parse_args(argv)
    if args.min_ttl < 0:
        parser.error("--min-ttl must be nonnegative")
    if args.out == Path("-"):
        parser.error("--out must be a file path")
    if sys.platform != "darwin":
        parser.exit(1, "Keychain acquisition requires macOS.\n")

    try:
        keychain = RelayKeychain(allow_ui=args.allow_ui)
        if args.list_accounts:
            for account in keychain.accounts():
                print(account)
            return 0
        accounts = args.account or ["CloudFlare"]
        if args.merge:
            bundle = update_bundle(keychain, accounts, args.min_ttl, args.out)
        else:
            bundle = acquire_bundle(keychain, accounts, args.min_ttl)
        write_bundle(args.out, bundle)
    except (KeychainError, CacheFormatError) as exc:
        parser.exit(1, f"{exc}\n")
    except (OSError, RuntimeError, ValueError, OverflowError) as exc:
        parser.exit(1, f"Keychain export failed ({type(exc).__name__}). Check Keychain access and the output path.\n")

    count = sum(len(batch["blobs"]) for store in bundle["stores"] for batch in store["tokens"])
    print(f"Wrote {count} cached tokens from {len(bundle['stores'])} account(s) to {args.out} (mode 0600).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
