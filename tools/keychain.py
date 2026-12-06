"""Read only the current user's Private Relay token cache via Security.framework.

No shell commands, login passwords, Keychain modifications, or token logging.
The framework boundary returns property-list values, never executable archives.
"""

import ctypes as C
import plistlib
import sys

SERVICE = "com.apple.NetworkServiceProxy.ProxyToken"


class KeychainError(Exception):
    def __init__(self, status):
        self.status = status
        descriptions = {
            -25300: "No matching Private Relay cache item is visible to this process.",
            -25308: "Keychain interaction is required; run with --allow-ui in a local terminal.",
            -25293: "Keychain access was denied or needs authorization; try --allow-ui in a local terminal.",
            -128: "Keychain access was cancelled.",
            -34018: "The item requires a Keychain access-group entitlement this process lacks.",
            -50: "Invalid query or Keychain access blocked by a process sandbox; try a normal local terminal.",
        }
        super().__init__(f"Security.framework status {status}: " + descriptions.get(
            status, "Keychain query failed. No credentials were printed."))


class RelayKeychain:
    """Only queries generic-password items for SERVICE, never other services."""

    def __init__(self, allow_ui=False):
        if sys.platform != "darwin":
            raise RuntimeError("Live Keychain acquisition requires macOS.")
        self.allow_ui = allow_ui
        self.cf = C.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        self.sec = C.CDLL("/System/Library/Frameworks/Security.framework/Security")
        self._bind(self.cf, "CFStringCreateWithCString", [C.c_void_p, C.c_char_p, C.c_uint32], C.c_void_p)
        self._bind(self.cf, "CFDictionaryCreate", [C.c_void_p, C.POINTER(C.c_void_p),
                   C.POINTER(C.c_void_p), C.c_long, C.c_void_p, C.c_void_p], C.c_void_p)
        self._bind(self.cf, "CFPropertyListCreateData", [C.c_void_p, C.c_void_p,
                   C.c_long, C.c_ulong, C.POINTER(C.c_void_p)], C.c_void_p)
        self._bind(self.cf, "CFDataGetLength", [C.c_void_p], C.c_long)
        self._bind(self.cf, "CFDataGetBytePtr", [C.c_void_p], C.c_void_p)
        self._bind(self.cf, "CFRelease", [C.c_void_p], None)
        self._bind(self.sec, "SecItemCopyMatching", [C.c_void_p, C.POINTER(C.c_void_p)], C.c_int32)
        # kSecUseAuthenticationUI primarily controls the data-protection keychain.
        # Also disable interaction for the legacy login keychain in this process.
        self._bind(self.sec, "SecKeychainSetUserInteractionAllowed", [C.c_ubyte], C.c_int32)
        self._bind(self.sec, "SecKeychainGetUserInteractionAllowed", [C.POINTER(C.c_ubyte)], C.c_int32)

    @staticmethod
    def _bind(lib, name, args, result):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result

    def _constant(self, name):
        lib = self.cf if name.startswith("kCF") else self.sec
        return C.c_void_p.in_dll(lib, name).value

    def _query(self, account=None, data=False):
        owned = []

        def string(value):
            ref = self.cf.CFStringCreateWithCString(None, value.encode("utf-8"), 0x08000100)
            if not ref:
                raise RuntimeError("Could not allocate Keychain query string.")
            owned.append(ref)
            return ref

        pairs = {
            "kSecClass": self._constant("kSecClassGenericPassword"),
            "kSecAttrService": string(SERVICE),
            "kSecMatchLimit": self._constant("kSecMatchLimitOne" if data else "kSecMatchLimitAll"),
            "kSecReturnData" if data else "kSecReturnAttributes": self._constant("kCFBooleanTrue"),
        }
        if account is not None:
            pairs["kSecAttrAccount"] = string(account)
        if not self.allow_ui:
            pairs["kSecUseAuthenticationUI"] = self._constant("kSecUseAuthenticationUIFail")
        query = result = encoded = error = None
        previous_interaction = C.c_ubyte()
        restore_interaction = False
        try:
            if not self.allow_ui:
                status = self.sec.SecKeychainGetUserInteractionAllowed(C.byref(previous_interaction))
                if status:
                    raise KeychainError(status)
                status = self.sec.SecKeychainSetUserInteractionAllowed(False)
                if status:
                    raise KeychainError(status)
                restore_interaction = True
            keys = (C.c_void_p * len(pairs))(*(self._constant(k) for k in pairs))
            values = (C.c_void_p * len(pairs))(*pairs.values())
            query = self.cf.CFDictionaryCreate(None, keys, values, len(pairs), None, None)
            if not query:
                raise RuntimeError("Could not allocate Keychain query.")
            result = C.c_void_p()
            status = self.sec.SecItemCopyMatching(query, C.byref(result))
            if status:
                raise KeychainError(status)
            if not result:
                raise RuntimeError("Keychain query succeeded without a result.")
            error = C.c_void_p()
            encoded = self.cf.CFPropertyListCreateData(None, result, 100, 0, C.byref(error))
            if not encoded:
                raise RuntimeError("Keychain returned a non-property-list result.")
            size = self.cf.CFDataGetLength(encoded)
            if size > 16 * 1024 * 1024:
                raise RuntimeError("Keychain result exceeds the 16 MiB limit.")
            return plistlib.loads(C.string_at(self.cf.CFDataGetBytePtr(encoded), size))
        finally:
            for ref in (error, encoded, result, query, *owned):
                if ref:
                    self.cf.CFRelease(ref)
            if restore_interaction:
                self.sec.SecKeychainSetUserInteractionAllowed(previous_interaction)

    def accounts(self):
        try:
            items = self._query()
        except KeychainError as exc:
            if exc.status == -25300:
                return []
            raise
        if not isinstance(items, list):
            raise RuntimeError("Expected a list of Keychain item attributes.")
        return sorted({item["acct"] for item in items
                       if isinstance(item, dict) and isinstance(item.get("acct"), str)})

    def read(self, account):
        if not account or "\0" in account or len(account) > 1024:
            raise ValueError("An explicit, nonempty provider account is required.")
        value = self._query(account=account, data=True)
        if not isinstance(value, bytes):
            raise RuntimeError("Expected a binary Keychain cache item.")
        return value
