from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from missionweaveprotocol import (
    AdmissionContextValue,
    AdmissionCurrentKeyResolver,
    AdmissionError,
    AdmissionLogError,
    AdmissionLookup,
    AdmissionLookupStatus,
    AdmissionService,
    AdmissionStage,
    AgentRegistryKeyResolver,
    AuthenticatedAdmissionRecord,
    KeyRegistrySnapshot,
    KeyResolutionRequest,
    KeyResolver,
    PrincipalEvidence,
    SignedDocumentCodec,
    SignedDocumentKind,
    SignedDocumentVerificationError,
    TrustedAdmissionContext,
    VerifiedSignedDocument,
)
from missionweaveprotocol.wire import ErrorCode

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class CurrentRegistryFixture:
    resolver: KeyResolver

    def resolve_current(self, request: KeyResolutionRequest) -> KeyRegistrySnapshot:
        return self.resolver.resolve(request)


@dataclass(frozen=True, slots=True)
class FixedTrustedAdmissionContext:
    admission_record_id: str
    trusted_accepted_at: str
    accepted_by: PrincipalEvidence

    def issue(self, organization_id: str, signing_hash: str) -> AdmissionContextValue:
        del organization_id, signing_hash
        return AdmissionContextValue(
            admission_record_id=self.admission_record_id,
            trusted_accepted_at=self.trusted_accepted_at,
            accepted_by=self.accepted_by,
        )


class RecordingAdmissionLog:
    def __init__(
        self,
        *,
        lookup: AdmissionLookup | AdmissionLogError,
        append: AuthenticatedAdmissionRecord | AdmissionLogError | None = None,
    ) -> None:
        self._lookup = lookup
        self._append = append
        self.calls: list[str] = []

    def lookup(self, organization_id: str, signing_hash: str) -> AdmissionLookup:
        del organization_id, signing_hash
        self.calls.append("lookup")
        if isinstance(self._lookup, AdmissionLogError):
            raise self._lookup
        return self._lookup

    def append_or_return_existing(
        self,
        organization_id: str,
        signing_hash: str,
        candidate_bytes: bytes,
    ) -> AuthenticatedAdmissionRecord:
        del organization_id, signing_hash, candidate_bytes
        self.calls.append("append_or_return_existing")
        if isinstance(self._append, AdmissionLogError):
            raise self._append
        if self._append is None:
            raise AssertionError("append was not configured")
        return self._append


@pytest.fixture
def golden_command() -> bytes:
    return (ROOT / "cryptography/vectors/signed-documents/valid/command.json").read_bytes()


@pytest.fixture
def complete_registry() -> KeyResolver:
    return AgentRegistryKeyResolver((ROOT / "cryptography/keys/registry-valid.json").read_bytes())


@pytest.fixture
def current_registry(complete_registry: KeyResolver) -> AdmissionCurrentKeyResolver:
    return CurrentRegistryFixture(complete_registry)


@pytest.fixture
def historical_registry() -> KeyResolver:
    return AgentRegistryKeyResolver((ROOT / "cryptography/keys/registry-valid.json").read_bytes())


@pytest.fixture
def trusted_context() -> TrustedAdmissionContext:
    return FixedTrustedAdmissionContext(
        admission_record_id="urn:missionweaveprotocol:admission-record:crypto-vector-command",
        trusted_accepted_at="2026-07-15T00:05:00Z",
        accepted_by=_admission_service(),
    )


@pytest.fixture
def verified_command(
    golden_command: bytes,
    complete_registry: KeyResolver,
) -> VerifiedSignedDocument:
    return SignedDocumentCodec().verify(
        SignedDocumentKind.COMMAND,
        golden_command,
        complete_registry,
    )


def _admission_service() -> PrincipalEvidence:
    return PrincipalEvidence(
        type="service",
        id="urn:missionweaveprotocol:service:admission",
    )


def _authenticated_record(path: str) -> AuthenticatedAdmissionRecord:
    return AuthenticatedAdmissionRecord(
        record_bytes=(ROOT / path).read_bytes(),
        authenticated_service=_admission_service(),
    )


def _found(path: str) -> AdmissionLookup:
    return AdmissionLookup(
        status=AdmissionLookupStatus.FOUND,
        record=_authenticated_record(path),
    )


def test_admit_first_returns_only_after_committed_record_validation(
    golden_command: bytes,
    current_registry: AdmissionCurrentKeyResolver,
    trusted_context: TrustedAdmissionContext,
) -> None:
    log = RecordingAdmissionLog(
        lookup=AdmissionLookup(AdmissionLookupStatus.AUTHORITATIVE_ABSENCE),
        append=_authenticated_record("admission/records/valid/command.json"),
    )

    admitted = AdmissionService().admit_first(
        SignedDocumentKind.COMMAND,
        golden_command,
        current_registry,
        log,
        trusted_context,
    )

    assert admitted.record.signing_hash == admitted.verified.signing_hash
    assert log.calls == ["lookup", "append_or_return_existing"]


def test_trusted_time_equal_to_valid_until_is_rejected(
    verified_command: VerifiedSignedDocument,
) -> None:
    context = FixedTrustedAdmissionContext(
        admission_record_id="urn:missionweaveprotocol:admission-record:boundary",
        trusted_accepted_at="2026-07-16T00:00:00Z",
        accepted_by=_admission_service(),
    )

    with pytest.raises(AdmissionError) as captured:
        AdmissionService().prepare_first_admission(verified_command, context)

    assert captured.value.wire_error.code is ErrorCode.AUTH_INVALID_SIGNATURE
    assert captured.value.protected_error.stage is AdmissionStage.ADMISSION
    assert captured.value.protected_error.reason == "trusted-time-outside-key-interval"


def test_historical_replay_reruns_crypto_before_lookup(
    historical_registry: KeyResolver,
) -> None:
    log = RecordingAdmissionLog(
        lookup=_found("admission/records/valid/command.json"),
    )

    with pytest.raises(SignedDocumentVerificationError):
        AdmissionService().verify_historical_admission(
            SignedDocumentKind.COMMAND,
            (
                ROOT / "cryptography/vectors/signed-documents/invalid/command-payload-tamper.json"
            ).read_bytes(),
            historical_registry,
            log,
        )

    assert log.calls == []


def test_existing_record_binding_mismatch_is_admission_failure(
    golden_command: bytes,
    historical_registry: KeyResolver,
) -> None:
    log = RecordingAdmissionLog(
        lookup=_found("admission/records/invalid/key-id-mismatch.json"),
    )

    with pytest.raises(AdmissionError) as captured:
        AdmissionService().verify_historical_admission(
            SignedDocumentKind.COMMAND,
            golden_command,
            historical_registry,
            log,
        )

    assert captured.value.protected_error.reason == "record-binding-mismatch"


def test_historical_replay_accepts_later_revocation_history(golden_command: bytes) -> None:
    registry = AgentRegistryKeyResolver(
        (ROOT / "admission/registries/registry-later-revocation.json").read_bytes()
    )
    log = RecordingAdmissionLog(
        lookup=_found("admission/records/valid/command.json"),
    )

    admitted = AdmissionService().verify_historical_admission(
        SignedDocumentKind.COMMAND,
        golden_command,
        registry,
        log,
    )

    assert admitted.record.trusted_accepted_at == "2026-07-15T00:05:00Z"
    assert log.calls == ["lookup"]


def test_admit_first_fails_when_log_is_unavailable(
    golden_command: bytes,
    current_registry: AdmissionCurrentKeyResolver,
    trusted_context: TrustedAdmissionContext,
) -> None:
    log = RecordingAdmissionLog(
        lookup=AdmissionLogError("log-unavailable"),
    )

    with pytest.raises(AdmissionError) as captured:
        AdmissionService().admit_first(
            SignedDocumentKind.COMMAND,
            golden_command,
            current_registry,
            log,
            trusted_context,
        )

    assert captured.value.protected_error.reason == "log-unavailable"
