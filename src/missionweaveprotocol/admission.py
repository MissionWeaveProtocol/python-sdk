"""First-admission and historical-trust validation above six-stage verification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from jsonschema import ValidationError

from .signed_documents import (
    KeyRegistrySnapshot,
    KeyResolutionRequest,
    KeyResolver,
    PrincipalEvidence,
    ProtectedInstant,
    SignedDocumentCodec,
    SignedDocumentKind,
    VerifiedSignedDocument,
    WireVerificationError,
    _jcs_bytes,
    _parse_rfc3339,
    _SchemaSet,
    _strict_json,
)
from .wire import ErrorCode

_STABLE_REASONS = frozenset(
    {
        "record-missing",
        "record-binding-mismatch",
        "trusted-time-outside-key-interval",
        "malformed-trusted-time",
        "record-conflict",
        "record-schema-invalid",
        "log-authentication-failed",
        "append-integrity-not-established",
        "log-unavailable",
        "log-indeterminate",
        "commit-failed",
        "event-self-anchoring",
    }
)


class AdmissionStage(StrEnum):
    """Protected semantic stage for Admission failures."""

    ADMISSION = "admission"


@dataclass(frozen=True, slots=True)
class ProtectedAdmissionError:
    """Protected Admission failure detail."""

    stage: AdmissionStage
    reason: str


class AdmissionError(ValueError):
    """Admission rejection with one non-oracular wire error."""

    def __init__(self, reason: str) -> None:
        if reason not in _STABLE_REASONS:
            raise ValueError(f"unsupported Admission reason: {reason}")
        self.wire_error = WireVerificationError(ErrorCode.AUTH_INVALID_SIGNATURE)
        self.protected_error = ProtectedAdmissionError(
            AdmissionStage.ADMISSION,
            reason,
        )
        super().__init__(f"{self.wire_error.code.value}: signed document admission rejected")


class AdmissionLogError(RuntimeError):
    """Typed deployment-adapter failure carrying one stable protected reason."""

    def __init__(self, reason: str) -> None:
        if reason not in _STABLE_REASONS:
            raise ValueError(f"unsupported Admission Log reason: {reason}")
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class AdmissionContextValue:
    """Trusted deployment context issued only after authoritative absence."""

    admission_record_id: str
    trusted_accepted_at: str
    accepted_by: PrincipalEvidence


@runtime_checkable
class TrustedAdmissionContext(Protocol):
    """Adapter issuing trusted acceptance context after authoritative absence."""

    def issue(
        self,
        organization_id: str,
        signing_hash: str,
    ) -> AdmissionContextValue:
        """Return the trusted record identifier, instant, and accepting service."""


@runtime_checkable
class AdmissionCurrentKeyResolver(Protocol):
    """Adapter asserting complete Registry evidence is current for first admission."""

    def resolve_current(
        self,
        request: KeyResolutionRequest,
    ) -> KeyRegistrySnapshot:
        """Return current, complete Organization-wide Registry evidence."""


@dataclass(frozen=True, slots=True)
class _CurrentResolverAdapter:
    resolver: AdmissionCurrentKeyResolver

    def resolve(self, request: KeyResolutionRequest) -> KeyRegistrySnapshot:
        return self.resolver.resolve_current(request)


@dataclass(frozen=True, slots=True)
class AuthenticatedAdmissionRecord:
    """Record bytes returned with an authenticated service identity."""

    record_bytes: bytes
    authenticated_service: PrincipalEvidence

    def __post_init__(self) -> None:
        if not isinstance(self.record_bytes, bytes):
            raise TypeError("record_bytes must be bytes")
        if not isinstance(self.authenticated_service, PrincipalEvidence):
            raise TypeError("authenticated_service must be PrincipalEvidence")
        object.__setattr__(self, "record_bytes", bytes(self.record_bytes))


class AdmissionLookupStatus(StrEnum):
    """Authoritative outcomes returned by Admission Log lookup."""

    FOUND = "found"
    AUTHORITATIVE_ABSENCE = "authoritative-absence"


@dataclass(frozen=True, slots=True)
class AdmissionLookup:
    """Authenticated record or authoritative absence."""

    status: AdmissionLookupStatus
    record: AuthenticatedAdmissionRecord | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, AdmissionLookupStatus):
            raise TypeError("status must be an AdmissionLookupStatus")
        if self.status is AdmissionLookupStatus.FOUND and self.record is None:
            raise ValueError("found Admission lookup requires a record")
        if self.status is AdmissionLookupStatus.AUTHORITATIVE_ABSENCE and self.record is not None:
            raise ValueError("authoritative absence must not contain a record")


@runtime_checkable
class AdmissionLog(Protocol):
    """Authenticated append-only Admission Log adapter."""

    def lookup(self, organization_id: str, signing_hash: str) -> AdmissionLookup:
        """Return a found record or authoritative absence."""

    def append_or_return_existing(
        self,
        organization_id: str,
        signing_hash: str,
        candidate_bytes: bytes,
    ) -> AuthenticatedAdmissionRecord:
        """Atomically commit or return the concurrent authoritative winner."""


@dataclass(frozen=True, slots=True)
class FirstAdmissionRecord:
    """Strictly validated immutable First-Admission Record evidence."""

    protocol_version: str
    admission_record_id: str
    organization_id: str
    document_kind: SignedDocumentKind
    signing_hash: str
    key_id: str
    principal: PrincipalEvidence
    trusted_accepted_at: str
    trusted_accepted_instant: ProtectedInstant
    accepted_by: PrincipalEvidence
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class PreparedFirstAdmission:
    """Validated candidate metadata that has not yet been admitted."""

    verified: VerifiedSignedDocument
    record: FirstAdmissionRecord


@dataclass(frozen=True, slots=True)
class AdmittedSignedDocument:
    """Six-stage evidence anchored by a validated authoritative Admission record."""

    verified: VerifiedSignedDocument
    record: FirstAdmissionRecord


class AdmissionService:
    """Orchestrate first admission and historical replay in normative order."""

    def __init__(self) -> None:
        self._codec = SignedDocumentCodec()
        self._schemas = _SchemaSet()

    def prepare_first_admission(
        self,
        verified: VerifiedSignedDocument,
        trusted_context: TrustedAdmissionContext,
    ) -> PreparedFirstAdmission:
        """Prepare validated candidate bytes without appending or implying admission."""

        if not isinstance(verified, VerifiedSignedDocument):
            raise TypeError("verified must be a VerifiedSignedDocument")
        try:
            context = trusted_context.issue(
                verified.resolved_key.organization_id,
                verified.signing_hash,
            )
        except AdmissionLogError as error:
            raise AdmissionError(error.reason) from error
        if not isinstance(context, AdmissionContextValue):
            raise AdmissionError("record-schema-invalid")
        try:
            accepted_instant = _parse_rfc3339(context.trusted_accepted_at)
        except (TypeError, ValueError) as error:
            raise AdmissionError("malformed-trusted-time") from error
        candidate = {
            "protocolVersion": "0.1",
            "admissionRecordId": context.admission_record_id,
            "organizationId": verified.resolved_key.organization_id,
            "documentKind": verified.kind.value,
            "signingHash": verified.signing_hash,
            "keyId": verified.resolved_key.key_id,
            "principal": {
                "type": verified.resolved_key.principal.type,
                "id": verified.resolved_key.principal.id,
            },
            "trustedAcceptedAt": context.trusted_accepted_at,
            "acceptedBy": {
                "type": context.accepted_by.type,
                "id": context.accepted_by.id,
            },
        }
        try:
            candidate_bytes = _jcs_bytes(candidate)
        except (TypeError, ValueError, UnicodeError, OverflowError) as error:
            raise AdmissionError("record-schema-invalid") from error
        record = self._parse_record(candidate_bytes)
        if record.trusted_accepted_instant != accepted_instant:
            raise AdmissionError("malformed-trusted-time")
        self._validate_bindings(record, verified, context.accepted_by)
        return PreparedFirstAdmission(verified=verified, record=record)

    def admit_first(
        self,
        kind: SignedDocumentKind,
        document_bytes: bytes,
        current_key_resolver: AdmissionCurrentKeyResolver,
        admission_log: AdmissionLog,
        trusted_context: TrustedAdmissionContext,
    ) -> AdmittedSignedDocument:
        """Verify with current Registry evidence, then look up or atomically append."""

        verified = self._codec.verify(
            kind,
            document_bytes,
            _CurrentResolverAdapter(current_key_resolver),
        )
        lookup = self._lookup(admission_log, verified)
        if lookup.status is AdmissionLookupStatus.FOUND:
            assert lookup.record is not None
            record = self._validate_authenticated_record(lookup.record, verified)
            return AdmittedSignedDocument(verified=verified, record=record)

        prepared = self.prepare_first_admission(verified, trusted_context)
        try:
            committed = admission_log.append_or_return_existing(
                verified.resolved_key.organization_id,
                verified.signing_hash,
                prepared.record.raw_bytes,
            )
        except AdmissionLogError as error:
            raise AdmissionError(error.reason) from error
        if not isinstance(committed, AuthenticatedAdmissionRecord):
            raise AdmissionError("commit-failed")
        record = self._validate_authenticated_record(committed, verified)
        return AdmittedSignedDocument(verified=verified, record=record)

    def verify_historical_admission(
        self,
        kind: SignedDocumentKind,
        document_bytes: bytes,
        historical_key_resolver: KeyResolver,
        admission_log: AdmissionLog,
    ) -> AdmittedSignedDocument:
        """Rerun six stages with retained Registry history and require a record."""

        verified = self._codec.verify(kind, document_bytes, historical_key_resolver)
        lookup = self._lookup(admission_log, verified)
        if lookup.status is AdmissionLookupStatus.AUTHORITATIVE_ABSENCE:
            raise AdmissionError("record-missing")
        assert lookup.record is not None
        record = self._validate_authenticated_record(lookup.record, verified)
        return AdmittedSignedDocument(verified=verified, record=record)

    @staticmethod
    def _lookup(admission_log: AdmissionLog, verified: VerifiedSignedDocument) -> AdmissionLookup:
        try:
            lookup = admission_log.lookup(
                verified.resolved_key.organization_id,
                verified.signing_hash,
            )
        except AdmissionLogError as error:
            raise AdmissionError(error.reason) from error
        if not isinstance(lookup, AdmissionLookup):
            raise AdmissionError("log-indeterminate")
        return lookup

    def _validate_authenticated_record(
        self,
        authenticated: AuthenticatedAdmissionRecord,
        verified: VerifiedSignedDocument,
    ) -> FirstAdmissionRecord:
        if self._is_event_self_anchoring(authenticated.record_bytes, verified):
            raise AdmissionError("event-self-anchoring")
        record = self._parse_record(authenticated.record_bytes)
        self._validate_bindings(record, verified, authenticated.authenticated_service)
        return record

    def _parse_record(self, raw: bytes) -> FirstAdmissionRecord:
        try:
            value = _strict_json(raw, label="First-Admission Record")
            self._schemas.validate("first-admission-record.schema.json", value)
        except (ValueError, ValidationError) as error:
            raise AdmissionError("record-schema-invalid") from error
        if not isinstance(value, Mapping):
            raise AdmissionError("record-schema-invalid")
        try:
            trusted_text = value["trustedAcceptedAt"]
            assert isinstance(trusted_text, str)
            trusted_instant = _parse_rfc3339(trusted_text)
            principal_value = value["principal"]
            accepted_by_value = value["acceptedBy"]
            assert isinstance(principal_value, Mapping)
            assert isinstance(accepted_by_value, Mapping)
            principal = PrincipalEvidence(
                type=str(principal_value["type"]),
                id=str(principal_value["id"]),
            )
            accepted_by = PrincipalEvidence(
                type=str(accepted_by_value["type"]),
                id=str(accepted_by_value["id"]),
            )
            document_kind = SignedDocumentKind(str(value["documentKind"]))
            return FirstAdmissionRecord(
                protocol_version=str(value["protocolVersion"]),
                admission_record_id=str(value["admissionRecordId"]),
                organization_id=str(value["organizationId"]),
                document_kind=document_kind,
                signing_hash=str(value["signingHash"]),
                key_id=str(value["keyId"]),
                principal=principal,
                trusted_accepted_at=trusted_text,
                trusted_accepted_instant=trusted_instant,
                accepted_by=accepted_by,
                raw_bytes=bytes(raw),
            )
        except (AssertionError, KeyError, TypeError, ValueError) as error:
            raise AdmissionError("record-schema-invalid") from error

    @staticmethod
    def _validate_bindings(
        record: FirstAdmissionRecord,
        verified: VerifiedSignedDocument,
        authenticated_service: PrincipalEvidence,
    ) -> None:
        expected = (
            verified.resolved_key.organization_id,
            verified.kind,
            verified.signing_hash,
            verified.resolved_key.key_id,
            verified.resolved_key.principal,
        )
        actual = (
            record.organization_id,
            record.document_kind,
            record.signing_hash,
            record.key_id,
            record.principal,
        )
        if actual != expected:
            raise AdmissionError("record-binding-mismatch")
        if record.accepted_by != authenticated_service:
            raise AdmissionError("log-authentication-failed")
        validity = verified.resolved_key.validity
        accepted = record.trusted_accepted_instant
        if accepted < validity.valid_from:
            raise AdmissionError("trusted-time-outside-key-interval")
        if validity.valid_until is not None and accepted >= validity.valid_until:
            raise AdmissionError("trusted-time-outside-key-interval")
        if validity.revoked_at is not None and accepted >= validity.revoked_at:
            raise AdmissionError("trusted-time-outside-key-interval")

    @staticmethod
    def _is_event_self_anchoring(raw: bytes, verified: VerifiedSignedDocument) -> bool:
        if verified.kind is not SignedDocumentKind.EVENT:
            return False
        if raw == verified.received_bytes:
            return True
        try:
            return _strict_json(raw, label="First-Admission Record") == verified.document
        except ValueError:
            return False
