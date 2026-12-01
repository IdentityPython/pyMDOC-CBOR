# Aligns with https://github.com/eu-digital-identity-wallet/pyMDOC-CBOR
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Sequence, Union

import cbor2
import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.x509 import Certificate
from pycose.keys import EC2Key
from pycose.messages import Sign1Message

from pymdoccbor import settings
from pymdoccbor.exceptions import (MsoValidityError, MsoX509ChainNotFound,
                                   TrustedRootRequired,
                                   UnsupportedMsoDataFormat)
from pymdoccbor.tools import bytes2CoseSign1, cborlist2CoseSign1
from pymdoccbor.x509 import X509ChainSource, load_x509_certificates_from_source

logger = logging.getLogger("pymdoccbor")

DEFAULT_CLOCK_SKEW_SECONDS = 60


def _as_utc(value) -> datetime:
    """Normalize a datetime or CBOR date/time value to timezone-aware UTC."""
    if isinstance(value, cbor2.CBORTag):
        value = value.value
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime):
        raise MsoValidityError(f"Unsupported validityInfo timestamp type: {type(value)}")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def normalize_trusted_root_certs(
    trusted_root_certs: Sequence[X509ChainSource] | None,
) -> list[Certificate]:
    """
    Expand Certificate / PEM/DER bytes / path sources into Certificate objects.
    """
    if not trusted_root_certs:
        return []

    roots: list[Certificate] = []
    for source in trusted_root_certs:
        roots.extend(load_x509_certificates_from_source(source))
    return roots


class MsoVerifier:
    """
    Parameters
        data: CBOR TAG 24

    Example:
        MsoParser(mdoc['documents'][0]['issuerSigned']['issuerAuth'])

    Note
        The signature is contained in an untagged COSE_Sign1
        structure as defined in RFC 8152.
    """

    def __init__(
        self, data: Union[cbor2.CBORTag, bytes, list, tuple, Sequence]
    ) -> None:
        """
        Initialize the MsoParser object

        :param data: Union[cbor2.CBORTag, bytes, list, tuple]: the data to parse
        """

        self._data = data

        if isinstance(self._data, bytes):
            self.object: Sign1Message = bytes2CoseSign1(
                cbor2.dumps(cbor2.CBORTag(18, value=self._data)))
        elif isinstance(self._data, (list, tuple)):
            # cbor2 >= 6 decodes arrays as tuple
            self.object: Sign1Message = cborlist2CoseSign1(self._data)
        elif isinstance(self._data, cbor2.CBORTag) and self._data.tag == 18:
            # COSE_Sign1 is CBOR tag 18; value can be list/tuple (decoded) or bytes
            val = self._data.value
            if isinstance(val, (list, tuple)):
                self.object = cborlist2CoseSign1(val)
            else:
                self.object = bytes2CoseSign1(cbor2.dumps(self._data))
        else:
            raise UnsupportedMsoDataFormat(
                f"MsoParser only supports raw bytes, list, tuple, or "
                f"CBORTag(18); got {type(data)}"
            )

        self.object.key = None
        self.public_key: cryptography.hazmat.backends.openssl.ec._EllipticCurvePublicKey = None
        self.x509_certificates: list = []
        self.verified_root = None  # Will store the trusted root that verified the chain

    @property
    def payload_as_cbor(self) -> dict:
        """
        It returns the payload as a CBOR TAG

        :return: dict: the payload as a CBOR TAG 24
        """
        return cbor2.loads(self.object.payload)

    @property
    def payload_as_raw(self):
        return self.object.payload

    @property
    def payload_as_dict(self):
        return cbor2.loads(
            cbor2.loads(self.object.payload).value
        )

    @property
    def raw_public_keys(self) -> list[Union[bytes, dict]]:
        """
            Extracts public keys from x509 certificates found in the MSO.
            This method searches for x509 certificates in both the protected header (phdr)
            and unprotected header (uhdr) of the COSE_Sign1 object. It handles certificate
            data in various formats, including:
            - `bytes`: Returns a list containing the raw bytes of the certificate.
            - `list`: Returns the list of certificates as-is.
            - `dict`: Wraps the dictionary in a list and returns it.
            If no valid x509 certificates are found, an `MsoX509ChainNotFound` exception
            is raised. Unexpected types are logged as warnings.
            :return: list[Any]: A list of certificates in their respective formats.
            :raises MsoX509ChainNotFound: If no x509 certificates are found.
        """
        merged = self.object.phdr.copy()
        merged.update(self.object.uhdr)
        _mixed_heads = merged.items()
        for h, v in _mixed_heads:
            if h.identifier == 33:
                if isinstance(v, bytes):
                    return [v]
                elif isinstance(v, list):
                    return v
                elif isinstance(v, dict):
                    return [v]
                else:
                    logger.warning(
                        f"Unexpected type for public key: {type(v)}. "
                        "Expected bytes, list or dict."
                    )
                    continue

        raise MsoX509ChainNotFound(
            "I can't find any valid X509certs, identified by label number 33, "
            "in this MSO."
        )

    def attest_public_key(
        self,
        trusted_root_certs: Sequence[X509ChainSource] | None = None,
        allow_untrusted_issuer: bool = False,
    ):
        """
        Verify the X.509 certificate chain.

        Args:
            trusted_root_certs: Trusted root certificates (Certificate, PEM/DER
                bytes, or file paths). Required unless allow_untrusted_issuer.
            allow_untrusted_issuer: If True, skip chain validation when no roots
                are supplied. Default False (fail closed).

        Returns:
            The trusted root certificate that signed the DS cert, or None if
            validation was explicitly skipped.
        """
        roots = normalize_trusted_root_certs(trusted_root_certs)

        if not roots:
            if allow_untrusted_issuer:
                logger.warning(
                    "Certificate chain validation skipped. "
                    "Pass trusted_root_certs to enable X.509 chain validation."
                )
                return None
            raise TrustedRootRequired(
                "trusted_root_certs is required for issuer authentication. "
                "Pass IACA/root certificates, or set allow_untrusted_issuer=True "
                "only if the caller performs trust evaluation elsewhere."
            )

        # Load DS certificate (first in chain)
        ds_cert = self.x509_certificates[0] if self.x509_certificates else None
        if not ds_cert:
            raise ValueError("No DS certificate found in MSO")

        # Verify DS cert is signed by one of the trusted roots
        verified_root = None
        for root_cert in roots:
            try:
                # Verify signature
                root_cert.public_key().verify(
                    ds_cert.signature,
                    ds_cert.tbs_certificate_bytes,
                    ds_cert.signature_algorithm_parameters
                )
                verified_root = root_cert
                logger.info(f"Certificate chain verified with root: {root_cert.subject}")
                break
            except InvalidSignature:
                continue
            except Exception as exc:
                logger.warning(f"Error verifying with root cert: {exc}")
                continue

        if not verified_root:
            raise ValueError("DS certificate not signed by any trusted root")

        # Verify certificate validity dates
        now = datetime.now(timezone.utc)

        if ds_cert.not_valid_before_utc > now:
            raise ValueError(f"DS certificate not yet valid (valid from {ds_cert.not_valid_before_utc})")

        if ds_cert.not_valid_after_utc < now:
            raise ValueError(
                f"DS certificate expired (valid until {ds_cert.not_valid_after_utc})"
            )

        logger.info("Certificate chain and validity verified successfully")
        return verified_root

    def load_public_key(
        self,
        trusted_root_certs: Sequence[X509ChainSource] | None = None,
        allow_untrusted_issuer: bool = False,
    ) -> None:
        """
        Load the public key from the x509 certificate

        Args:
            trusted_root_certs: Trusted root certificates for chain validation
            allow_untrusted_issuer: Skip chain validation when no roots supplied
        :return: None
        """
        for i in self.raw_public_keys:
            self.x509_certificates.append(
                cryptography.x509.load_der_x509_certificate(i)
            )

        self.verified_root = self.attest_public_key(
            trusted_root_certs,
            allow_untrusted_issuer=allow_untrusted_issuer,
        )

        self.public_key = self.x509_certificates[0].public_key()

        key = EC2Key(
            crv=settings.COSEKEY_HAZMAT_CRV_MAP[self.public_key.curve.name],
            x=self.public_key.public_numbers().x.to_bytes(
                settings.CRV_LEN_MAP[self.public_key.curve.name], 'big'
            ),
            y=self.public_key.public_numbers().y.to_bytes(
                settings.CRV_LEN_MAP[self.public_key.curve.name], 'big'
            )
        )
        self.object.key = key

    def verify_signature(
        self,
        trusted_root_certs: Sequence[X509ChainSource] | None = None,
        allow_untrusted_issuer: bool = False,
    ) -> bool:
        """"
        Verify the signature of the MSO

        Args:
            trusted_root_certs: Trusted root certificates for chain validation
            allow_untrusted_issuer: Skip chain validation when no roots supplied
        :return: bool: True if the signature is valid, False otherwise
        """
        if not self.object.key:
            self.load_public_key(
                trusted_root_certs,
                allow_untrusted_issuer=allow_untrusted_issuer,
            )

        return self.object.verify_signature()

    def verify_validity_info(
        self,
        now: datetime | None = None,
        clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
        ds_cert: Certificate | None = None,
    ) -> bool:
        """
        Enforce MSO validityInfo against the current time (ISO 18013-5 §9.3 step 5).

        Args:
            now: Evaluation time (UTC). Defaults to datetime.now(timezone.utc).
            clock_skew_seconds: Allowed skew around validFrom / validUntil.
            ds_cert: Optional DS certificate. When provided (or already loaded on
                self.x509_certificates), also checks that validityInfo.signed lies
                within the DS certificate validity period.

        Returns:
            True if validityInfo is acceptable.

        Raises:
            MsoValidityError: If validityInfo is missing or outside the window.
        """
        mso_data = self.payload_as_dict
        validity_info = mso_data.get("validityInfo")
        if not isinstance(validity_info, dict):
            raise MsoValidityError("MSO payload is missing validityInfo")

        try:
            valid_from = _as_utc(validity_info["validFrom"])
            valid_until = _as_utc(validity_info["validUntil"])
            signed = _as_utc(validity_info["signed"])
        except KeyError as exc:
            raise MsoValidityError(
                f"MSO validityInfo is missing required field: {exc.args[0]}"
            ) from exc

        if now is None:
            now = datetime.now(timezone.utc)
        else:
            now = _as_utc(now)

        skew = timedelta(seconds=max(0, clock_skew_seconds))

        if now < (valid_from - skew):
            raise MsoValidityError(
                f"MSO not yet valid (validFrom {valid_from}, now {now})"
            )
        if now > (valid_until + skew):
            raise MsoValidityError(
                f"MSO expired (validUntil {valid_until}, now {now})"
            )

        cert = ds_cert or (self.x509_certificates[0] if self.x509_certificates else None)
        if cert is not None:
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
            if signed < (not_before - skew) or signed > (not_after + skew):
                raise MsoValidityError(
                    f"MSO signed time {signed} is outside DS certificate validity "
                    f"[{not_before}, {not_after}]"
                )

        return True

    def verify_element_hashes(self, namespaces: dict) -> dict:
        """
        Verify that disclosed elements match their hashes in the MSO.

        Args:
            namespaces: The nameSpaces dict from IssuerSigned containing IssuerSignedItems

        Returns:
            dict: Results with 'valid' (bool), 'total' (int), 'verified' (int), 'failed' (list)
        """
        mso_data = self.payload_as_dict
        value_digests = mso_data.get('valueDigests', {})

        results = {
            'valid': True,
            'total': 0,
            'verified': 0,
            'failed': []
        }

        for namespace, items in namespaces.items():
            namespace_digests = value_digests.get(namespace)
            if namespace_digests is None:
                # ISO 18013-5 §9.3.1 step 3: every disclosed IssuerSignedItem must
                # match a digest in the MSO. A namespace absent from valueDigests
                # cannot satisfy that requirement.
                logger.error(f"Namespace {namespace} not found in MSO valueDigests")
                results['valid'] = False
                for item_bytes in items:
                    results['total'] += 1
                    failed = {
                        'namespace': namespace,
                        'reason': 'namespace not in MSO',
                    }
                    try:
                        item_bytes_raw = (
                            cbor2.dumps(item_bytes)
                            if isinstance(item_bytes, cbor2.CBORTag)
                            else item_bytes
                        )
                        item_data = cbor2.loads(item_bytes_raw)
                        if isinstance(item_data, cbor2.CBORTag) and item_data.tag == 24:
                            item_content = cbor2.loads(item_data.value)
                        else:
                            item_content = item_data
                        failed['digestID'] = item_content.get('digestID')
                        failed['elementIdentifier'] = item_content.get(
                            'elementIdentifier'
                        )
                    except Exception as e:
                        logger.debug(
                            f"Could not enrich failed item metadata for "
                            f"namespace {namespace}: {e}"
                        )
                    results['failed'].append(failed)
                continue

            for item_bytes in items:
                results['total'] += 1

                # item_bytes might be a CBORTag object, need to encode it
                if isinstance(item_bytes, cbor2.CBORTag):
                    item_bytes_raw = cbor2.dumps(item_bytes)
                else:
                    item_bytes_raw = item_bytes

                # Decode to get digestID
                try:
                    item_data = cbor2.loads(item_bytes_raw)
                    if isinstance(item_data, cbor2.CBORTag) and item_data.tag == 24:
                        item_content = cbor2.loads(item_data.value)
                    else:
                        item_content = item_data

                    digest_id = item_content.get('digestID')
                    element_id = item_content.get('elementIdentifier')

                    # Compute hash of the full tagged bytes
                    computed_hash = hashlib.sha256(item_bytes_raw).digest()

                    # Get expected hash from MSO
                    expected_hash = namespace_digests.get(digest_id)

                    if expected_hash is None:
                        logger.error(f"digestID {digest_id} not found in MSO for {namespace}/{element_id}")
                        results['failed'].append({
                            'namespace': namespace,
                            'digestID': digest_id,
                            'elementIdentifier': element_id,
                            'reason': 'digestID not in MSO'
                        })
                        results['valid'] = False
                        continue

                    if computed_hash != expected_hash:
                        logger.error(f"Hash mismatch for {namespace}/{element_id} (digestID={digest_id})")
                        results['failed'].append({
                            'namespace': namespace,
                            'digestID': digest_id,
                            'elementIdentifier': element_id,
                            'reason': 'hash mismatch',
                            'expected': expected_hash.hex(),
                            'computed': computed_hash.hex()
                        })
                        results['valid'] = False
                    else:
                        results['verified'] += 1
                        logger.debug(f"Hash verified for {namespace}/{element_id}")

                except Exception as e:
                    logger.error(f"Error verifying element hash: {e}")
                    results['failed'].append({
                        'namespace': namespace,
                        'reason': f'exception: {e}'
                    })
                    results['valid'] = False

        return results
