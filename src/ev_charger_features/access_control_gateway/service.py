"""运营商/车企准入授权网关：版本化不可变快照、推荐准入与断流估时样本隔离。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterable, Mapping, Sequence

from ev_charger_features.telemetry_snapshot_db import StationProfile, StoredTelemetrySnapshot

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


def compute_policy_hash(payload: Any) -> str:
    """对授权策略集合生成确定性 SHA-256 摘要（用于回执血缘与撤权后缓存失效）。"""
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AccessControlGateway:
    """线程安全的准入授权网关：撤权即换版本，所有读取基于不可变快照，状态持久化于 SQLite WAL。"""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._operator_grants: dict[str, AuthorizationGrant] = {}
        self._oem_grants: dict[str, AuthorizationGrant] = {}
        self._station_policies: dict[str, StationAccessPolicy] = {}
        self._vehicle_group_map: dict[str, str] = {}
        self._version: int = 0
        self._snapshot: AuthorizationSnapshot | None = None
        self._db_path: Path | None = Path(db_path) if db_path is not None else None
        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_persistence()

    # ------------------------------------------------------------------ 持久化
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_persistence(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS authorization_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    authorization_version INTEGER NOT NULL,
                    state_json TEXT NOT NULL,
                    updated_at_ts INTEGER NOT NULL
                );
                """
            )

    def journal_mode(self) -> str:
        if self._db_path is None:
            return "memory"
        with self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    def _persist_locked(self, issued_at_ts: int) -> None:
        if self._db_path is None:
            return
        state_doc = {
            "operator_grants": [item.to_dict() for item in self._operator_grants.values()],
            "oem_grants": [item.to_dict() for item in self._oem_grants.values()],
            "station_access_policies": [item.to_dict() for item in self._station_policies.values()],
            "vehicle_group_map": dict(self._vehicle_group_map),
        }
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO authorization_state (id, authorization_version, state_json, updated_at_ts)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    authorization_version=excluded.authorization_version,
                    state_json=excluded.state_json,
                    updated_at_ts=excluded.updated_at_ts
                """,
                (self._version, json.dumps(state_doc, ensure_ascii=False), issued_at_ts),
            )

    def load_persisted_state(self) -> bool:
        """启动时从 SQLite WAL 恢复撤权状态与单调版本号；无持久化记录时返回 False。"""
        if self._db_path is None:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT authorization_version, state_json FROM authorization_state WHERE id = 1"
            ).fetchone()
        if row is None:
            return False
        state_doc = json.loads(str(row["state_json"]))
        with self._lock:
            self._operator_grants = {
                item["grant_id"]: self._coerce_grant(item) for item in state_doc.get("operator_grants", [])
            }
            self._oem_grants = {
                item["grant_id"]: self._coerce_grant(item) for item in state_doc.get("oem_grants", [])
            }
            self._station_policies = {
                str(item["station_id"]).upper(): self._coerce_station_policy(item)
                for item in state_doc.get("station_access_policies", [])
            }
            self._vehicle_group_map = dict(state_doc.get("vehicle_group_map", {}))
            # 持久化版本是权威版本号；内存版本归零后从该值继续，保证重启后单调不回退。
            self._version = int(row["authorization_version"])
            self._snapshot = None
            self._rebuild_snapshot_locked(increment_version=False)
        return True

    def _rebuild_snapshot_locked(self, *, increment_version: bool) -> AuthorizationSnapshot:
        """重建内存不可变快照；恢复场景不递增版本号，变更场景递增并持久化。"""
        import time

        if increment_version:
            self._version += 1
        material = {
            "operator_grants": [item.to_dict() for item in sorted(self._operator_grants.values(), key=lambda g: g.grant_id)],
            "oem_grants": [item.to_dict() for item in sorted(self._oem_grants.values(), key=lambda g: g.grant_id)],
            "station_access_policies": [
                item.to_dict() for item in sorted(self._station_policies.values(), key=lambda p: p.station_id)
            ],
            "vehicle_group_map": dict(sorted(self._vehicle_group_map.items())),
        }
        self._snapshot = AuthorizationSnapshot(
            authorization_version=self._version,
            issued_at_ts=int(time.time()),
            policy_hash=compute_policy_hash(material),
            operator_grants=tuple(sorted(self._operator_grants.values(), key=lambda g: g.grant_id)),
            oem_grants=tuple(sorted(self._oem_grants.values(), key=lambda g: g.grant_id)),
            station_access_policies=tuple(
                sorted(self._station_policies.values(), key=lambda p: p.station_id)
            ),
            vehicle_group_map=dict(self._vehicle_group_map),
        )
        if increment_version:
            self._persist_locked(self._snapshot.issued_at_ts)
        return self._snapshot

    # ------------------------------------------------------------------ 配置装载
    @classmethod
    def from_policy_dict(
        cls,
        raw_cfg: Mapping[str, Any],
        *,
        db_path: str | Path | None = None,
    ) -> "AccessControlGateway":
        gateway = cls(db_path=db_path)
        # 先装载 JSON 基线策略（不写持久化），再尝试用 SQLite 中更新的撤权状态覆盖。
        gateway._load_baseline_policy(
            operator_grants=raw_cfg.get("operator_grants", []),
            oem_grants=raw_cfg.get("oem_grants", []),
            station_access_policies=raw_cfg.get("station_access_policies", []),
            vehicle_group_map=raw_cfg.get("vehicle_group_map", {}),
        )
        restored = gateway.load_persisted_state()
        if not restored:
            gateway._issue_snapshot_locked()
        return gateway

    def _load_baseline_policy(
        self,
        *,
        operator_grants: Iterable[Mapping[str, Any]],
        oem_grants: Iterable[Mapping[str, Any]],
        station_access_policies: Iterable[Mapping[str, Any]],
        vehicle_group_map: Mapping[str, Any] | None,
    ) -> None:
        """仅刷新内存基线状态，不触发版本递增与持久化（供启动装载与恢复配合使用）。"""
        with self._lock:
            self._operator_grants = {
                str(item["grant_id"]): self._coerce_grant(item) for item in operator_grants
            }
            self._oem_grants = {
                str(item["grant_id"]): self._coerce_grant(item) for item in oem_grants
            }
            self._station_policies = {
                str(item["station_id"]).strip().upper(): self._coerce_station_policy(item)
                for item in station_access_policies
            }
            self._vehicle_group_map = {
                str(vehicle_id).upper(): str(group_name)
                for vehicle_id, group_name in (vehicle_group_map or {}).items()
            }

    @staticmethod
    def _coerce_grant(raw: Mapping[str, Any]) -> AuthorizationGrant:
        status_value = str(raw.get("status", "ACTIVE")).strip().upper()
        return AuthorizationGrant(
            grant_id=str(raw["grant_id"]),
            subject_type=str(raw.get("subject_type", "OPERATOR")).strip().upper(),
            subject_name=str(raw["subject_name"]),
            status=GrantStatus.REVOKED if status_value == "REVOKED" else GrantStatus.ACTIVE,
            effective_from_ts=int(raw.get("effective_from_ts", 0)),
            effective_to_ts=(
                None if raw.get("effective_to_ts") is None else int(raw.get("effective_to_ts"))
            ),
            version=int(raw.get("version", 1)),
            note=str(raw.get("note", "")),
        )

    @staticmethod
    def _coerce_station_policy(raw: Mapping[str, Any]) -> StationAccessPolicy:
        access_value = str(raw.get("access_type", "PUBLIC")).strip().upper()
        access_type = StationAccessType.FLEET_EXCLUSIVE if access_value == "FLEET_EXCLUSIVE" else StationAccessType.PUBLIC
        fleet_subject = raw.get("fleet_grant_subject")
        return StationAccessPolicy(
            station_id=str(raw["station_id"]).strip().upper(),
            operator_name=str(raw["operator_name"]),
            access_type=access_type,
            fleet_grant_subject=None if fleet_subject is None else str(fleet_subject),
        )

    def replace_policy(
        self,
        *,
        operator_grants: Iterable[Mapping[str, Any]],
        oem_grants: Iterable[Mapping[str, Any]],
        station_access_policies: Iterable[Mapping[str, Any]],
        vehicle_group_map: Mapping[str, Any] | None = None,
    ) -> AuthorizationSnapshot:
        """整体替换授权策略并签发新版本不可变快照（配置热更/重启恢复入口）。"""
        with self._lock:
            self._operator_grants = {
                str(item["grant_id"]): self._coerce_grant(item) for item in operator_grants
            }
            self._oem_grants = {
                str(item["grant_id"]): self._coerce_grant(item) for item in oem_grants
            }
            self._station_policies = {
                str(item["station_id"]).strip().upper(): self._coerce_station_policy(item)
                for item in station_access_policies
            }
            self._vehicle_group_map = {
                str(vehicle_id).upper(): str(group_name)
                for vehicle_id, group_name in (vehicle_group_map or {}).items()
            }
            return self._issue_snapshot_locked()

    # ------------------------------------------------------------------ 撤权/授权变更
    def revoke_grant(self, grant_id: str, *, revoked_ts: int | None = None) -> AuthorizationSnapshot:
        """撤销一条运营商或车企授权并立即签发新版本快照（并发安全）。"""
        with self._lock:
            target = self._operator_grants.get(grant_id) or self._oem_grants.get(grant_id)
            if target is None:
                raise KeyError(f"Grant not found: {grant_id}")
            revoked = AuthorizationGrant(
                grant_id=target.grant_id,
                subject_type=target.subject_type,
                subject_name=target.subject_name,
                status=GrantStatus.REVOKED,
                effective_from_ts=target.effective_from_ts,
                effective_to_ts=target.effective_to_ts,
                version=target.version + 1,
                note=target.note,
            )
            if target.subject_type == "OPERATOR":
                self._operator_grants[grant_id] = revoked
            else:
                self._oem_grants[grant_id] = revoked
            return self._issue_snapshot_locked(revoked_ts=revoked_ts)

    def upsert_grant(self, grant: AuthorizationGrant) -> AuthorizationSnapshot:
        """新增或更新单条授权（用于热更新车企准入），并签发新版本快照。"""
        with self._lock:
            if grant.subject_type == "OPERATOR":
                self._operator_grants[grant.grant_id] = grant
            else:
                self._oem_grants[grant.grant_id] = grant
            return self._issue_snapshot_locked()

    def upsert_station_access_policy(self, policy: StationAccessPolicy) -> AuthorizationSnapshot:
        with self._lock:
            self._station_policies[policy.station_id.upper()] = policy
            return self._issue_snapshot_locked()

    def _issue_snapshot_locked(self, *, revoked_ts: int | None = None) -> AuthorizationSnapshot:
        """签发递增版本的新快照并持久化；撤权场景可用 revoked_ts 覆盖签发时间。"""
        snapshot = self._rebuild_snapshot_locked(increment_version=True)
        if revoked_ts is not None:
            # 撤权时间以调用方指定时刻为准，重写不可变快照与持久化记录。
            import time as _time

            snapshot = AuthorizationSnapshot(
                authorization_version=snapshot.authorization_version,
                issued_at_ts=int(revoked_ts),
                policy_hash=snapshot.policy_hash,
                operator_grants=snapshot.operator_grants,
                oem_grants=snapshot.oem_grants,
                station_access_policies=snapshot.station_access_policies,
                vehicle_group_map=snapshot.vehicle_group_map,
            )
            self._snapshot = snapshot
            self._persist_locked(int(revoked_ts))
        return snapshot

    # ------------------------------------------------------------------ 快照读取
    @property
    def current_snapshot(self) -> AuthorizationSnapshot:
        with self._lock:
            if self._snapshot is None:
                return self._issue_snapshot_locked()
            return self._snapshot

    def snapshot_at(self, authorization_version: int | None = None) -> AuthorizationSnapshot:
        """获取指定版本快照；版本不匹配（撤权后旧版本）时抛出 LookupError。"""
        snapshot = self.current_snapshot
        if authorization_version is None or authorization_version == snapshot.authorization_version:
            return snapshot
        raise LookupError(
            f"Stale authorization version requested: {authorization_version}, "
            f"current={snapshot.authorization_version}"
        )

    # ------------------------------------------------------------------ 推荐准入
    def _operator_grant_for(self, snapshot: AuthorizationSnapshot, operator_name: str) -> AuthorizationGrant | None:
        for grant in snapshot.operator_grants:
            if grant.subject_name == operator_name:
                return grant
        return None

    def _fleet_grant_for(
        self,
        snapshot: AuthorizationSnapshot,
        fleet_subject: str,
    ) -> AuthorizationGrant | None:
        for grant in snapshot.oem_grants:
            if grant.subject_name == fleet_subject or grant.grant_id == fleet_subject:
                return grant
        return None

    def evaluate_station_admission(
        self,
        profile: StationProfile,
        vehicle_id: str,
        *,
        as_of_ts: int,
        snapshot: AuthorizationSnapshot | None = None,
    ) -> StationAdmission:
        """判定单站在给定授权快照下能否对该车辆出现在推荐中（公网站看运营商合约，专属站看车队授权）。"""
        snapshot = snapshot or self.current_snapshot
        station_id = profile.station_id.upper()
        policy = snapshot.station_access_policies
        matched = next((item for item in policy if item.station_id == station_id), None)
        operator_name = matched.operator_name if matched is not None else profile.operator_name

        if matched is None:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.STATION_ACCESS_POLICY_MISSING,
                operator_name=operator_name,
                access_type=StationAccessType.PUBLIC,
                matched_grant_id=None,
                authorization_version=snapshot.authorization_version,
                basis=f"station {station_id} has no access policy registered under authorization v{snapshot.authorization_version}",
            )

        operator_grant = self._operator_grant_for(snapshot, matched.operator_name)
        if operator_grant is None:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.OPERATOR_POLICY_MISSING,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=None,
                authorization_version=snapshot.authorization_version,
                basis=f"operator {matched.operator_name} has no grant record under authorization v{snapshot.authorization_version}",
            )
        if operator_grant.status is GrantStatus.REVOKED:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.OPERATOR_CONTRACT_TERMINATED,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=operator_grant.grant_id,
                authorization_version=snapshot.authorization_version,
                basis=(
                    f"operator grant {operator_grant.grant_id} REVOKED at v{operator_grant.version}; "
                    f"contract terminated stations must not be recommended"
                ),
            )
        if not operator_grant.is_effective_at(as_of_ts):
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.OPERATOR_GRANT_NOT_EFFECTIVE,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=operator_grant.grant_id,
                authorization_version=snapshot.authorization_version,
                basis=(
                    f"operator grant {operator_grant.grant_id} window "
                    f"[{operator_grant.effective_from_ts}, {operator_grant.effective_to_ts}) does not cover {as_of_ts}"
                ),
            )

        if matched.access_type is StationAccessType.PUBLIC:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=True,
                reason_code=AdmissionReasonCode.ADMITTED,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=operator_grant.grant_id,
                authorization_version=snapshot.authorization_version,
                basis=(
                    f"public station with active operator grant {operator_grant.grant_id} "
                    f"effective at {as_of_ts} under authorization v{snapshot.authorization_version}"
                ),
            )

        # 车企专属站：还需车辆所属车队持有生效授权
        fleet_subject = matched.fleet_grant_subject
        vehicle_group = snapshot.vehicle_group_map.get(str(vehicle_id).upper())
        fleet_grant = self._fleet_grant_for(snapshot, fleet_subject) if fleet_subject else None
        if fleet_grant is None or vehicle_group != fleet_subject:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.FLEET_STATION_VEHICLE_NOT_AUTHORIZED,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=fleet_grant.grant_id if fleet_grant else None,
                authorization_version=snapshot.authorization_version,
                basis=(
                    f"vehicle {vehicle_id} group={vehicle_group!r} is not bound to fleet subject "
                    f"{fleet_subject!r} of exclusive station {station_id}"
                ),
            )
        if fleet_grant.status is GrantStatus.REVOKED:
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.FLEET_STATION_GRANT_REVOKED,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=fleet_grant.grant_id,
                authorization_version=snapshot.authorization_version,
                basis=f"fleet grant {fleet_grant.grant_id} REVOKED; exclusive station closed to vehicle {vehicle_id}",
            )
        if not fleet_grant.is_effective_at(as_of_ts):
            return StationAdmission(
                station_id=station_id,
                vehicle_id=vehicle_id,
                admitted=False,
                reason_code=AdmissionReasonCode.FLEET_STATION_GRANT_NOT_EFFECTIVE,
                operator_name=matched.operator_name,
                access_type=matched.access_type,
                matched_grant_id=fleet_grant.grant_id,
                authorization_version=snapshot.authorization_version,
                basis=(
                    f"fleet grant {fleet_grant.grant_id} window "
                    f"[{fleet_grant.effective_from_ts}, {fleet_grant.effective_to_ts}) does not cover {as_of_ts}"
                ),
            )
        return StationAdmission(
            station_id=station_id,
            vehicle_id=vehicle_id,
            admitted=True,
            reason_code=AdmissionReasonCode.ADMITTED,
            operator_name=matched.operator_name,
            access_type=matched.access_type,
            matched_grant_id=fleet_grant.grant_id,
            authorization_version=snapshot.authorization_version,
            basis=(
                f"exclusive station admitted via active fleet grant {fleet_grant.grant_id} "
                f"for vehicle group {vehicle_group} under authorization v{snapshot.authorization_version}"
            ),
        )

    def filter_admitted_stations(
        self,
        profiles: Sequence[StationProfile],
        vehicle_id: str,
        *,
        as_of_ts: int,
        snapshot: AuthorizationSnapshot | None = None,
    ) -> tuple[tuple[StationProfile, ...], tuple[StationAdmission, ...]]:
        """批量准入：返回可推荐站点与全部准入结论（含被剔除站点的依据）。"""
        snapshot = snapshot or self.current_snapshot
        admitted: list[StationProfile] = []
        decisions: list[StationAdmission] = []
        for profile in profiles:
            decision = self.evaluate_station_admission(
                profile,
                vehicle_id,
                as_of_ts=as_of_ts,
                snapshot=snapshot,
            )
            decisions.append(decision)
            if decision.admitted:
                admitted.append(profile)
        return tuple(admitted), tuple(decisions)

    # ------------------------------------------------------------------ 断流估时样本隔离
    def evaluate_snapshot_eligibility(
        self,
        snap: StoredTelemetrySnapshot,
        *,
        vehicle_id: str,
        snapshot: AuthorizationSnapshot | None = None,
    ) -> SampleEligibility:
        """判定一条历史遥测样本在当前授权快照下能否继续参与该车辆的等候时间估时。"""
        snapshot = snapshot or self.current_snapshot
        station_id = snap.station_id.upper()
        policy = next((item for item in snapshot.station_access_policies if item.station_id == station_id), None)

        if policy is None:
            return SampleEligibility(
                station_id=station_id,
                snapshot_id=snap.snapshot_id,
                event_ts=snap.event_ts,
                eligible=False,
                reason_code=SampleEligibilityReasonCode.EXCLUDED_STATION_ACCESS_POLICY_MISSING,
                authorization_version=snapshot.authorization_version,
                matched_grant_id=None,
                basis=f"station {station_id} missing access policy; historical sample quarantined",
            )

        operator_grant = self._operator_grant_for(snapshot, policy.operator_name)
        if policy.access_type is StationAccessType.PUBLIC:
            # 公网站：仅保留运营商合约存续期内采集的样本；解约后（含迟到旧遥测）一律隔离
            if operator_grant is None or operator_grant.status is GrantStatus.REVOKED:
                return SampleEligibility(
                    station_id=station_id,
                    snapshot_id=snap.snapshot_id,
                    event_ts=snap.event_ts,
                    eligible=False,
                    reason_code=SampleEligibilityReasonCode.EXCLUDED_PUBLIC_OPERATOR_TERMINATED,
                    authorization_version=snapshot.authorization_version,
                    matched_grant_id=operator_grant.grant_id if operator_grant else None,
                    basis=(
                        f"public station operator {policy.operator_name} contract terminated; "
                        f"sample@{snap.event_ts} quarantined regardless of late arrival"
                    ),
                )
            if operator_grant.is_effective_at(snap.event_ts):
                return SampleEligibility(
                    station_id=station_id,
                    snapshot_id=snap.snapshot_id,
                    event_ts=snap.event_ts,
                    eligible=True,
                    reason_code=SampleEligibilityReasonCode.ELIGIBLE_PUBLIC_WITHIN_OPERATOR_TERM,
                    authorization_version=snapshot.authorization_version,
                    matched_grant_id=operator_grant.grant_id,
                    basis=(
                        f"public sample@{snap.event_ts} inside active operator grant "
                        f"{operator_grant.grant_id} window; retained for wait-time estimation"
                    ),
                )
            return SampleEligibility(
                station_id=station_id,
                snapshot_id=snap.snapshot_id,
                event_ts=snap.event_ts,
                eligible=False,
                reason_code=SampleEligibilityReasonCode.EXCLUDED_PUBLIC_OUTSIDE_OPERATOR_TERM,
                authorization_version=snapshot.authorization_version,
                matched_grant_id=operator_grant.grant_id,
                basis=(
                    f"public sample@{snap.event_ts} outside operator grant "
                    f"{operator_grant.grant_id} effective window; excluded"
                ),
            )

        # 专属站样本：仅当车辆属于该专属车队且样本落在车队授权窗内才可用，杜绝专属车队规律污染公网预测
        fleet_subject = policy.fleet_grant_subject
        vehicle_group = snapshot.vehicle_group_map.get(str(vehicle_id).upper())
        fleet_grant = self._fleet_grant_for(snapshot, fleet_subject) if fleet_subject else None
        if vehicle_group != fleet_subject or fleet_grant is None:
            return SampleEligibility(
                station_id=station_id,
                snapshot_id=snap.snapshot_id,
                event_ts=snap.event_ts,
                eligible=False,
                reason_code=SampleEligibilityReasonCode.EXCLUDED_FLEET_OTHER_VEHICLE_PATTERN,
                authorization_version=snapshot.authorization_version,
                matched_grant_id=fleet_grant.grant_id if fleet_grant else None,
                basis=(
                    f"exclusive fleet pattern of {station_id} must not enter public estimation; "
                    f"vehicle {vehicle_id} group={vehicle_group!r} != fleet subject {fleet_subject!r}"
                ),
            )
        if fleet_grant.status is GrantStatus.REVOKED:
            return SampleEligibility(
                station_id=station_id,
                snapshot_id=snap.snapshot_id,
                event_ts=snap.event_ts,
                eligible=False,
                reason_code=SampleEligibilityReasonCode.EXCLUDED_FLEET_VEHICLE_GRANT_REVOKED,
                authorization_version=snapshot.authorization_version,
                matched_grant_id=fleet_grant.grant_id,
                basis=(
                    f"fleet grant {fleet_grant.grant_id} revoked; late-arriving legacy sample@"
                    f"{snap.event_ts} cannot re-enter wait-time estimation"
                ),
            )
        if fleet_grant.is_effective_at(snap.event_ts):
            return SampleEligibility(
                station_id=station_id,
                snapshot_id=snap.snapshot_id,
                event_ts=snap.event_ts,
                eligible=True,
                reason_code=SampleEligibilityReasonCode.ELIGIBLE_FLEET_WITHIN_VEHICLE_GRANT_WINDOW,
                authorization_version=snapshot.authorization_version,
                matched_grant_id=fleet_grant.grant_id,
                basis=(
                    f"fleet sample@{snap.event_ts} inside vehicle group grant {fleet_grant.grant_id} "
                    f"window; retained for this vehicle's estimation only"
                ),
            )
        return SampleEligibility(
            station_id=station_id,
            snapshot_id=snap.snapshot_id,
            event_ts=snap.event_ts,
            eligible=False,
            reason_code=SampleEligibilityReasonCode.EXCLUDED_FLEET_OUTSIDE_GRANT_WINDOW,
            authorization_version=snapshot.authorization_version,
            matched_grant_id=fleet_grant.grant_id,
            basis=f"fleet sample@{snap.event_ts} outside grant {fleet_grant.grant_id} window; quarantined",
        )

    def partition_eligible_snapshots(
        self,
        snapshots: Sequence[StoredTelemetrySnapshot],
        *,
        vehicle_id: str,
        snapshot: AuthorizationSnapshot | None = None,
        include_details: bool = False,
    ) -> tuple[tuple[StoredTelemetrySnapshot, ...], SampleEligibilitySummary]:
        """将历史样本池拆分为可用/隔离两部分，并输出逐条依据与原因码计数。"""
        snapshot = snapshot or self.current_snapshot
        eligible: list[StoredTelemetrySnapshot] = []
        details: list[SampleEligibility] = []
        reason_counts: dict[str, int] = {}
        for snap in snapshots:
            decision = self.evaluate_snapshot_eligibility(
                snap,
                vehicle_id=vehicle_id,
                snapshot=snapshot,
            )
            details.append(decision)
            reason_counts[decision.reason_code.value] = reason_counts.get(decision.reason_code.value, 0) + 1
            if decision.eligible:
                eligible.append(snap)
        summary = SampleEligibilitySummary(
            considered_count=len(snapshots),
            eligible_count=len(eligible),
            excluded_count=len(snapshots) - len(eligible),
            reason_counts=reason_counts,
            details=tuple(details) if include_details else (),
        )
        return tuple(eligible), summary
