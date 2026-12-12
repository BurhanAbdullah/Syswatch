"""Exception types for syswatch.security. Messages never contain key material."""


class SecurityError(Exception):
    """Base class for all syswatch.security failures."""


class CryptoUnavailable(SecurityError):
    """The cryptographic provider (or a required algorithm) is not available."""


class FormatError(SecurityError):
    """Malformed, truncated or unsupported ciphertext / key / signature format."""


class DecryptionError(SecurityError):
    """Authentication failed. The data was tampered with or the wrong key was used."""


class KeyStoreError(SecurityError):
    """The key ring or key backend is missing, corrupt, or unsafe."""


class KeyNotFound(KeyStoreError):
    """No key with the requested identifier exists."""


class KeyRevoked(KeyStoreError):
    """The key has been revoked and must not be used."""


class SignatureError(SecurityError):
    """A signature did not verify."""
