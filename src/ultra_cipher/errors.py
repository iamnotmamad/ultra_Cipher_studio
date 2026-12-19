"""Typed errors raised across the package (never leak secrets in messages)."""


class UltraCipherError(Exception):
    """Base class for expected, user-facing failures."""


class InvalidKeyError(UltraCipherError):
    """The supplied key/password is missing or malformed."""


class DecryptionError(UltraCipherError):
    """Ciphertext could not be authenticated/decrypted (wrong key or corrupt)."""


class LegacyFormatError(DecryptionError):
    """A legacy (pre-2.0) payload could not be decoded."""


class ProjectError(UltraCipherError):
    """A .ucp project file could not be read, written, or unlocked."""
