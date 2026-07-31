from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

from missionweaveprotocol import (
    AdmissionContextValue,
    AdmissionError,
    AdmissionLogError,
    AdmissionLookup,
    AdmissionLookupStatus,
    AdmissionService,
    AgentRegistryKeyResolver,
    AuthenticatedAdmissionRecord,
    KeyRegistrySnapshot,
    KeyResolutionRequest,
    PrincipalEvidence,
    SignedDocumentKind,
)

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class ManifestCurrentRegistry:
    resolver: AgentRegistryKeyResolver

    def resolve_current(self, request: KeyResolutionRequest) -> KeyRegistrySnapshot:
        return self.resolver.resolve(request)


@dataclass(frozen=True, slots=True)
class ManifestTrustedContext:
    value: AdmissionContextValue

    def issue(self, organization_id: str, signing_hash: str) -> AdmissionContextValue:
        del organization_id, signing_hash
        return self.value


class ForbiddenTrustedContext:
    def issue(self, organization_id: str, signing_hash: str) -> AdmissionContextValue:
        del organization_id, signing_hash
        raise AssertionError("trusted context must not be issued for a found record")


class ManifestAdmissionLog:
    def __init__(self, lookup: Mapping[str, object], append: Mapping[str, object] | None) -> None:
        self._lookup = lookup
        self._append = append

    def lookup(self, organization_id: str, signing_hash: str) -> AdmissionLookup:
        del organization_id, signing_hash
        status = str(self._lookup["status"])
        if status == "found":
            return AdmissionLookup(
                AdmissionLookupStatus.FOUND,
                self._authenticated_record(self._lookup),
            )
        if status == "authoritative-absence":
            return AdmissionLookup(AdmissionLookupStatus.AUTHORITATIVE_ABSENCE)
        raise AdmissionLogError(_lookup_reason(status))

    def append_or_return_existing(
        self,
        organization_id: str,
        signing_hash: str,
        candidate_bytes: bytes,
    ) -> AuthenticatedAdmissionRecord:
        del organization_id, signing_hash, candidate_bytes
        if self._append is None:
            raise AssertionError("append was not declared")
        status = str(self._append["status"])
        if status in {"committed", "existing"}:
            return self._authenticated_record(self._append)
        raise AdmissionLogError(_append_reason(status))

    @staticmethod
    def _authenticated_record(outcome: Mapping[str, object]) -> AuthenticatedAdmissionRecord:
        service = outcome["authenticatedService"]
        assert isinstance(service, Mapping)
        return AuthenticatedAdmissionRecord(
            record_bytes=(ROOT / str(outcome["record"])).read_bytes(),
            authenticated_service=PrincipalEvidence(
                type=str(service["type"]),
                id=str(service["id"]),
            ),
        )


def _lookup_reason(status: str) -> str:
    return {
        "unauthenticated": "log-authentication-failed",
        "integrity-failed": "log-authentication-failed",
        "unavailable": "log-unavailable",
        "indeterminate": "log-indeterminate",
    }[status]


def _append_reason(status: str) -> str:
    return {
        "conflict": "record-conflict",
        "unauthenticated": "log-authentication-failed",
        "integrity-failed": "append-integrity-not-established",
        "unavailable": "log-unavailable",
        "indeterminate": "log-indeterminate",
    }[status]


def _trusted_context(value: object) -> ManifestTrustedContext | ForbiddenTrustedContext:
    if value is None:
        return ForbiddenTrustedContext()
    assert isinstance(value, Mapping)
    accepted_by = value["acceptedBy"]
    assert isinstance(accepted_by, Mapping)
    return ManifestTrustedContext(
        AdmissionContextValue(
            admission_record_id=str(value["admissionRecordId"]),
            trusted_accepted_at=str(value["trustedAcceptedAt"]),
            accepted_by=PrincipalEvidence(
                type=str(accepted_by["type"]),
                id=str(accepted_by["id"]),
            ),
        )
    )


def _execute_evaluation(
    service: AdmissionService,
    evaluation: Mapping[str, object],
    kind: SignedDocumentKind,
    document_bytes: bytes,
    resolver: AgentRegistryKeyResolver,
    log: ManifestAdmissionLog,
) -> object:
    if evaluation["mode"] == "first-admission":
        return service.admit_first(
            kind,
            document_bytes,
            ManifestCurrentRegistry(resolver),
            log,
            _trusted_context(evaluation["trustedContext"]),
        )
    return service.verify_historical_admission(
        kind,
        document_bytes,
        resolver,
        log,
    )


def test_executes_all_protocol_owned_admission_evaluations() -> None:
    manifest = json.loads((ROOT / "admission/manifest.json").read_text(encoding="utf-8"))
    service = AdmissionService()
    totals = {
        "evaluations": 0,
        "complete": 0,
        "rejected": 0,
        "admission_failures": 0,
    }

    for case in manifest["cases"]:
        for evaluation in case["evaluations"]:
            totals["evaluations"] += 1
            kind = SignedDocumentKind(evaluation["profileId"])
            document_bytes = (ROOT / evaluation["document"]).read_bytes()
            resolver = AgentRegistryKeyResolver((ROOT / evaluation["registry"]).read_bytes())
            log = ManifestAdmissionLog(evaluation["lookup"], evaluation["append"])
            expected = evaluation["expect"]

            if expected["stage"] == "complete":
                admitted = _execute_evaluation(
                    service,
                    evaluation,
                    kind,
                    document_bytes,
                    resolver,
                    log,
                )
                expected_record = (ROOT / expected["record"]).read_bytes()
                assert admitted.record.raw_bytes == expected_record  # type: ignore[attr-defined]
                totals["complete"] += 1
                continue

            with pytest.raises(AdmissionError) as captured:
                _execute_evaluation(
                    service,
                    evaluation,
                    kind,
                    document_bytes,
                    resolver,
                    log,
                )
            assert captured.value.protected_error.stage.value == expected["stage"]
            assert captured.value.wire_error.code.value == expected["wireCode"]
            assert captured.value.protected_error.reason == expected["reason"]
            totals["rejected"] += 1
            totals["admission_failures"] += 1

    assert totals == {
        "evaluations": 30,
        "complete": 12,
        "rejected": 18,
        "admission_failures": 18,
    }
