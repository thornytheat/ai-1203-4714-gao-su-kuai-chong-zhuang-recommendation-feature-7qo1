"""M8: 运营商/车企准入授权网关门面（版本化不可变快照、推荐准入与断流样本隔离）。"""

from .contracts import (
    AdmissionReasonCode,
    AuthorizationGrant,
    AuthorizationSnapshot,
    GrantStatus,
    SampleEligibility,
    SampleEligibilityReasonCode,
    SampleEligibilitySummary,
    StationAccessPolicy,
    StationAccessType,
    StationAdmission,
)
from .service import AccessControlGateway, compute_policy_hash

__all__ = [
    "AccessControlGateway",
    "AdmissionReasonCode",
    "AuthorizationGrant",
    "AuthorizationSnapshot",
    "GrantStatus",
    "SampleEligibility",
    "SampleEligibilityReasonCode",
    "SampleEligibilitySummary",
    "StationAccessPolicy",
    "StationAccessType",
    "StationAdmission",
    "compute_policy_hash",
]
