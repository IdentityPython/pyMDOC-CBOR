# Aligns with https://github.com/eu-digital-identity-wallet/pyMDOC-CBOR
class InvalidMdoc(Exception):
    """
    """


class UnsupportedMsoDataFormat(Exception):
    pass


class MsoPrivateKeyRequired(Exception):
    pass


class MsoX509ChainNotFound(Exception):
    pass


class TrustedRootRequired(ValueError):
    """Raised when issuer trust-anchor validation is required but no roots were supplied."""


class MsoValidityError(ValueError):
    """Raised when MSO validityInfo fails the time window or DS certificate checks."""


class DocTypeMismatchError(ValueError):
    """Raised when the unsigned envelope docType does not match the signed MSO docType."""
