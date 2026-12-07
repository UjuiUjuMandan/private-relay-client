"""Exercise the cache-to-bundle path with synthetic Keychain results."""

import base64
from datetime import datetime, timedelta
import json
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest.mock import Mock, patch

import keychain_export
from keychain import KeychainError
from keychain_cache import COCOA_EPOCH, UTC, CacheFormatError


NOW = datetime(2030, 1, 1, tzinfo=UTC)
TOKEN = b"\x01" + b"\xff" * 320


def archive(batches):
    objects = ["$null"]

    def add(value):
        objects.append(value)
        return plistlib.UID(len(objects) - 1)

    def instance(name, **fields):
        return add({"$class": add({"$classname": name}), **fields})

    entries = []
    for remaining, blobs in batches:
        expiration = (NOW + timedelta(seconds=remaining) - COCOA_EPOCH).total_seconds()
        entries.append(instance(
            "NSPToken",
            tokenArray=instance("NSMutableArray", **{
                "NS.objects": [instance("NSMutableData", **{"NS.data": blob}) for blob in blobs],
            }),
            tokenExpirationDate=instance("NSDate", **{"NS.time": expiration}),
            saltsArray=plistlib.UID(0),
            pairedTokenAccount=plistlib.UID(0),
        ))
    root = instance("NSMutableArray", **{"NS.objects": entries})
    return plistlib.dumps({"$archiver": "NSKeyedArchiver", "$top": {"root": root}, "$objects": objects},
                          fmt=plistlib.FMT_BINARY)


class KeychainExportTests(unittest.TestCase):
    def test_partial_update_preserves_store_that_could_not_be_read(self):
        keychain = Mock()
        keychain.read.side_effect = [archive([(3600, [TOKEN])]), KeychainError(-25300)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.json"
            apple = {"acct": "Apple", "tokens": [{"blobs": ["original-apple"], "exp_apple_epoch": 1}]}
            cloudflare = {"acct": "CloudFlare", "tokens": [{"blobs": ["old-cf"]}]}
            keychain_export.write_bundle(path, {"version": 1, "stores": [apple, cloudflare]})
            with patch("sys.stderr"):
                result = keychain_export.update_bundle(keychain, ["CloudFlare", "Apple"], 60, path)
            self.assertEqual(result["stores"][0], apple)
            self.assertEqual(result["stores"][1]["acct"], "CloudFlare")
            self.assertNotEqual(result["stores"][1], cloudflare)
            self.assertEqual(json.loads(path.read_text())["stores"], [apple, cloudflare])

    def test_bundle_uses_fresh_supported_blobs_and_preserves_account_and_expiry(self):
        keychain = Mock()
        keychain.read.return_value = archive([
            (60, [b"\x01" * 321]), (120, [TOKEN]), (3600, [TOKEN, TOKEN, b"short"]),
        ])
        bundle = keychain_export.acquire_bundle(keychain, ["CloudFlare", "CloudFlare"], 60, now=NOW)
        keychain.read.assert_called_once_with("CloudFlare")
        self.assertEqual(bundle["version"], 1)
        self.assertEqual(len(bundle["stores"]), 1)
        store = bundle["stores"][0]
        self.assertEqual(store["acct"], "CloudFlare")
        self.assertEqual(store["tokens"], [{
            "blobs": [base64.urlsafe_b64encode(TOKEN).decode("ascii")],
            "exp_apple_epoch": int((NOW - COCOA_EPOCH).total_seconds()) + 3600,
        }])

    def test_empty_usable_store_fails_with_account_context(self):
        keychain = Mock()
        keychain.read.return_value = archive([(60, [TOKEN])])
        with self.assertRaisesRegex(CacheFormatError, "CloudFlare.*cache lifetime"):
            keychain_export.acquire_bundle(keychain, ["CloudFlare"], 60, now=NOW)

    def test_failed_account_leaves_existing_bundle_in_place(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.json"
            keychain_export.write_bundle(path, {"version": 1})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with patch.object(keychain_export.sys, "platform", "darwin"), \
                 patch.object(keychain_export, "RelayKeychain") as factory, \
                 patch("sys.stderr"):
                factory.return_value.read.side_effect = [archive([(3600, [TOKEN])]), KeychainError(-25300)]
                with self.assertRaises(SystemExit) as error:
                    keychain_export.main(["--out", str(path), "--account", "CloudFlare", "--account", "Apple"])
                self.assertEqual(error.exception.code, 1)
            self.assertEqual(json.loads(path.read_text()), {"version": 1})
            keychain_export.write_bundle(path, {"version": 2})
            self.assertEqual(json.loads(path.read_text()), {"version": 2})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(path.parent.iterdir()), [path])
