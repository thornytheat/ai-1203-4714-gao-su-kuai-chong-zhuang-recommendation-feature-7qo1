"""运营商/车企准入授权、授权版本快照与样本可用依据契约定义。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class StationAccessType(str, Enum):
    """站点对外服务形态：公网站（对全量社会车辆开放）或车企专属站（仅授权车队可用）。"""

    PUBLIC = "PUBLIC"
    FLEET_EXCLUSIVE = "FLEET_EXCLUSIVE"


class GrantStatus(str, Enum):
    """授权条目生命周期状态。"""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class AdmissionReasonCode(str, Enum):
    """推荐候选站准入（是否可出现在推荐中）判定原因码。"""

    ADMITTED = "ADMITTED"
    OPERATOR_CONTRACT_TERMINATED = "OPERATOR_CONTRACT_TERMINATED"
    OPERATOR_GRANT_NOT_EFFECTIVE = "OPERATOR_GRANT_NOT_EFFECTIVE"
    FLEET_STATION_VEHICLE_NOT_AUTHORIZED = "FLEET_STATION_VEHICLE_NOT_AUTHORIZED"
    FLEET_STATION_GRANT_REVOKED = "FLEET_STATION_GRANT_REVOKED"
    FLEET_STATION_GRANT_NOT_EFFECTIVE = "FLEET_STATION_GRANT_NOT_EFFECTIVE"
    STATION_ACCESS_POLICY_MISSING = "STATION_ACCESS_POLICY_MISSING"
    OPERATOR_POLICY_MISSING = "OPERATOR_POLICY_MISSING"


class SampleEligibilityReasonCode(str, Enum):
    """断流估时时单条历史遥测样本是否仍可参与估时的判定原因码。"""

    ELIGIBLE_PUBLIC_WITHIN_OPERATOR_TERM = "ELIGIBLE_PUBLIC_WITHIN_OPERATOR_TERM"
    ELIGIBLE_FLEET_WITHIN_VEHICLE_GRANT_WINDOW = "ELIGIBLE_FLEET_WITHIN_VEHICLE_GRANT_WINDOW"
    EXCLUDED_PUBLIC_OPERATOR_TERMINATED = "EXCLUDED_PUBLIC_OPERATOR_TERMINATED"
    EXCLUDED_PUBLIC_OUTSIDE_OPERATOR_TERM = "EXCLUDED_PUBLIC_OUTSIDE_OPERATOR_TERM"
    EXCLUDED_FLEET_VEHICLE_GRANT_REVOKED = "EXCLUDED_FLEET_VEHICLE_GRANT_REVOKED"
    EXCLUDED_FLEET_OUTSIDE_GRANT_WINDOW = "EXCLUDED_FLEET_OUTSIDE_GRANT_WINDOW"
    EXCLUDED_FLEET_OTHER_VEHICLE_PATTERN = "EXCLUDED_FLEET_OTHER_VEHICLE_PATTERN"
    EXCLUDED_STATION_ACCESS_POLICY_MISSING = "EXCLUDED_STATION_ACCESS_POLICY_MISSING"


@dataclass(frozen=True)
class AuthorizationGrant:
    """一条运营商或车企授权记录（带生效/失效时间窗与撤权标记）。"""

    grant_id: str
    subject_type: str  # OPERATOR / OEM / VEHICLE_GROUP
    subject_name: str
    status: GrantStatus
    effective_from_ts: int
    effective_to_ts: int | None
    version: int
    note: str = ""

    def is_effective_at(self, event_ts: int) -> bool:
        """该授权在指定事件时刻是否处于生效窗内（撤权记录一律失效）。"""
        if self.status is not GrantStatus.ACTIVE:
            return False
        if int(event_ts) < int(self.effective_from_ts):
            return False
        if self.effective_to_ts is not None and int(event_ts) >= int(self.effective_to_ts):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "subject_type": self.subject_type,
            "subject_name": self.subject_name,
            "status": self.status.value,
            "effective_from_ts": self.effective_from_ts,
            "effective_to_ts": self.effective_to_ts,
            "version": self.version,
            "note": self.note,
        }


@dataclass(frozen=True)
class StationAccessPolicy:
    """单站准入策略：服务形态、运营主体及专属站绑定的车队授权主体。"""

    station_id: str
    operator_name: str
    access_type: StationAccessType
    fleet_grant_subject: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "station_id": self.station_id,
            "operator_name": self.operator_name,
            "access_type": self.access_type.value,
            "fleet_grant_subject": self.fleet_grant_subject,
        }


@dataclass(frozen=True)
class StationAdmission:
    """推荐时刻单站对特定车辆的准入结论与依据。"""

    station_id: str
    vehicle_id: str
    admitted: bool
    reason_code: AdmissionReasonCode
    operator_name: str
    access_type: StationAccessType
    matched_grant_id: str | None
    authorization_version: int
    basis: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "station_id": self.station_id,
            "vehicle_id": self.vehicle_id,
            "admitted": self.admitted,
            "reason_code": self.reason_code.value,
            "operator_name": self.operator_name,
            "access_type": self.access_type.value,
            "matched_grant_id": self.matched_grant_id,
            "authorization_version": self.authorization_version,
            "basis": self.basis,
        }


@dataclass(frozen=True)
class SampleEligibility:
    """断流估时时单条历史样本的可用性结论与依据。"""

    station_id: str
    snapshot_id: int
    event_ts: int
    eligible: bool
    reason_code: SampleEligibilityReasonCode
    authorization_version: int
    matched_grant_id: str | None
    basis: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "station_id": self.station_id,
            "snapshot_id": self.snapshot_id,
            "event_ts": self.event_ts,
            "eligible": self.eligible,
            "reason_code": self.reason_code.value,
            "authorization_version": self.authorization_version,
            "matched_grant_id": self.matched_grant_id,
            "basis": self.basis,
        }


@dataclass(frozen=True)
class SampleEligibilitySummary:
    """一次先验估时对历史样本池的准入/隔离汇总及逐条依据。"""

    considered_count: int
    eligible_count: int
    excluded_count: int
    reason_counts: dict[str, int]
    details: tuple[SampleEligibility, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "considered_count": self.considered_count,
            "eligible_count": self.eligible_count,
            "excluded_count": self.excluded_count,
            "reason_counts": dict(self.reason_counts),
            "details": [item.to_dict() for item in self.details],
        }


@dataclass(frozen=True)
class AuthorizationSnapshot:
    """不可变授权版本快照：整条推荐链路（含在算结果与缓存）只绑定同一快照。"""

    authorization_version: int
    issued_at_ts: int
    policy_hash: str
    operator_grants: tuple[AuthorizationGrant, ...]
    oem_grants: tuple[AuthorizationGrant, ...]
    station_access_policies: tuple[StationAccessPolicy, ...]
    vehicle_group_map: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "authorization_version": self.authorization_version,
            "issued_at_ts": self.issued_at_ts,
            "policy_hash": self.policy_hash,
            "operator_grants": [item.to_dict() for item in self.operator_grants],
            "oem_grants": [item.to_dict() for item in self.oem_grants],
            "station_access_policies": [item.to_dict() for item in self.station_access_policies],
            "vehicle_group_map": dict(self.vehicle_group_map),
        }
