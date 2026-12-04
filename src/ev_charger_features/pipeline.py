"""端到端高速快充桩特征兼容、先验回退与推荐排序 DAG 编排器。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from ev_charger_features.access_control_gateway import (
    AccessControlGateway,
    AuthorizationSnapshot,
    StationAdmission,
)
from ev_charger_features.charge_serve_audit import (
    AtomicExportManifest,
    AuditHealthSummary,
    AuthorizationAuditContext,
    ChargeServeAuditStore,
    ExcludedStationAudit,
    ServeAuditReceipt,
)
from ev_charger_features.offline_prior_backup import (
    OfflinePriorBackupService,
    ResolvedStationFeatures,
)
from ev_charger_features.queue_wait_predictor import QueueWaitPredictor
from ev_charger_features.schema_version_bridge import SchemaVersionBridge
from ev_charger_features.station_order_engine import RankingResult, StationOrderEngine
from ev_charger_features.telemetry_snapshot_db import (
    StationProfile,
    StoredTelemetrySnapshot,
    TelemetryIngestReceipt,
    TelemetrySnapshotDB,
)
from ev_charger_features.trip_context_codec import (
    QuarantinedTripRecord,
    TripContext,
    TripContextCodec,
)

from .config_loader import RuntimeSettings, load_runtime_settings


@dataclass(frozen=True)
class RecommendationOutcome:
    """单次推荐请求的完整返回对象（正常放行或脏请求隔离）。"""

    accepted: bool
    trip_context: TripContext | None
    quarantined: QuarantinedTripRecord | None
    ranking: RankingResult | None
    audit_receipt: ServeAuditReceipt | None
    resolved_features: tuple[ResolvedStationFeatures, ...] = ()
    authorization_snapshot: AuthorizationSnapshot | None = None
    admission_decisions: tuple[StationAdmission, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        if not self.accepted:
            return {
                "accepted": False,
                "quarantined": self.quarantined.to_dict() if self.quarantined else None,
            }
        return {
            "accepted": True,
            "trip_context": self.trip_context.to_dict() if self.trip_context else None,
            "ranking": self.ranking.to_dict() if self.ranking else None,
            "audit_receipt": self.audit_receipt.to_dict() if self.audit_receipt else None,
            "authorization": (
                {
                    "authorization_version": self.authorization_snapshot.authorization_version,
                    "policy_hash": self.authorization_snapshot.policy_hash,
                    "issued_at_ts": self.authorization_snapshot.issued_at_ts,
                    "excluded_stations": (
                        self.audit_receipt.to_dict().get("excluded_stations", [])
                        if self.audit_receipt is not None
                        else []
                    ),
                }
                if self.authorization_snapshot is not None
                else None
            ),
        }


class ChargerRecommendationPipeline:
    """串联 M1..M7 全部独立业务模块的在线特征与推荐主控服务。"""

    def __init__(self, settings: RuntimeSettings) -> None:
        self.settings = settings
        self.trip_codec = TripContextCodec(null_sentinels=settings.schema_registry.get("null_sentinels"))
        self.schema_bridge = SchemaVersionBridge.from_config_dict(settings.schema_registry)
        self.snapshot_db = TelemetrySnapshotDB(
            settings.telemetry_db_path,
            allowed_lateness_seconds=settings.allowed_lateness_seconds,
        )
        self.prior_backup = OfflinePriorBackupService(
            self.snapshot_db,
            stale_ttl_seconds=settings.telemetry_stale_ttl_seconds,
        )
        self.wait_predictor = QueueWaitPredictor.from_policy_dict(settings.ranking_policy)
        self.order_engine = StationOrderEngine.from_policy_dict(settings.ranking_policy)
        self.audit_store = ChargeServeAuditStore(settings.audit_db_path)
        # M8 准入授权网关：无授权配置时退化为空网关（默认拒绝无策略站点，保证缺配置即失败关闭）。
        # 授权状态持久化于独立 SQLite WAL，撤权在进程重启后仍生效且版本号单调递增。
        self.access_gateway = AccessControlGateway.from_policy_dict(
            settings.authorization_policy,
            db_path=settings.authorization_db_path,
        )

    @classmethod
    def from_dirs(
        cls,
        *,
        config_dir: str | Path | None = None,
        data_dir: str | Path | None = None,
        sample_data_dir: str | Path | None = None,
    ) -> "ChargerRecommendationPipeline":
        settings = load_runtime_settings(
            config_dir=config_dir,
            data_dir=data_dir,
            sample_data_dir=sample_data_dir,
        )
        return cls(settings=settings)

    def register_stations(self, station_dicts: Iterable[Mapping[str, Any]]) -> int:
        profiles = [
            StationProfile(
                station_id=str(item["station_id"]).upper(),
                station_name=str(item["station_name"]),
                corridor_id=str(item["corridor_id"]).upper(),
                km_post=float(item["km_post"]),
                direction=str(item.get("direction", "UPBOUND")).upper(),
                detour_km=float(item.get("detour_km", 0.5)),
                total_connectors=int(item.get("total_connectors", 8)),
                rated_power_kw=float(item.get("rated_power_kw", 180.0)),
                voltage_v=float(item.get("voltage_v", 800.0)),
                operator_name=str(item.get("operator_name", "IntercityChargeGrid")),
            )
            for item in station_dicts
        ]
        return self.snapshot_db.upsert_stations(profiles)

    def ingest_telemetry_batch(
        self,
        raw_records: Iterable[Mapping[str, Any]],
        *,
        upstream_digest: str = "live_stream_v1",
        ingested_ts: int | None = None,
    ) -> dict[str, Any]:
        """批量桥接多版本遥测并写入 WAL 快照库，记录迟到帧与非法隔离统计。"""
        receipts: list[TelemetryIngestReceipt] = []
        rejected: list[dict[str, Any]] = []
        cache_hits = 0

        for idx, record in enumerate(raw_records):
            try:
                bridged = self.schema_bridge.bridge(record, upstream_digest=upstream_digest)
                if bridged.cache_hit:
                    cache_hits += 1
                receipt = self.snapshot_db.ingest_frame(bridged.frame, ingested_ts=ingested_ts)
                receipts.append(receipt)
            except (KeyError, TypeError, ValueError) as exc:
                rejected.append({"index": idx, "error": str(exc), "payload": dict(record)})

        on_time = sum(1 for item in receipts if item.arrival_status.value == "ON_TIME")
        late_accepted = sum(1 for item in receipts if item.arrival_status.value == "LATE_ACCEPTED")
        late_expired = sum(1 for item in receipts if item.arrival_status.value == "LATE_EXPIRED")
        return {
            "ingested_count": len(receipts),
            "rejected_count": len(rejected),
            "on_time_count": on_time,
            "late_accepted_count": late_accepted,
            "late_expired_count": late_expired,
            "bridge_cache_hits": cache_hits,
            "config_hash": self.schema_bridge.config_hash,
            "receipts": [item.to_dict() for item in receipts],
            "rejected": rejected,
        }

    def _bind_eligibility_for_request(
        self,
        *,
        vehicle_id: str,
        auth_snapshot: AuthorizationSnapshot,
    ) -> None:
        """把不可变授权快照绑定到先验服务的样本准入回调，整个请求生命周期内不换版本。"""
        gateway = self.access_gateway

        def _eligibility_fn(
            snap: StoredTelemetrySnapshot,
        ) -> tuple[bool, object | None]:
            decision = gateway.evaluate_snapshot_eligibility(
                snap,
                vehicle_id=vehicle_id,
                snapshot=auth_snapshot,
            )
            return decision.eligible, decision

        self.prior_backup.bind_sample_eligibility_fn(_eligibility_fn)

    def recommend(
        self,
        trip_payload: Mapping[str, Any],
        *,
        top_k: int | None = None,
        persist_audit: bool = True,
    ) -> RecommendationOutcome:
        """执行从车主请求解析、授权准入、断流样本隔离到精排与审计回执的完整推荐流水线。"""
        parsed = self.trip_codec.decode(trip_payload)
        if not parsed.accepted or parsed.context is None:
            return RecommendationOutcome(
                accepted=False,
                trip_context=None,
                quarantined=parsed.quarantined,
                ranking=None,
                audit_receipt=None,
            )

        trip = parsed.context

        # 1) 入口处固定不可变授权快照：撤权并发时本请求全程使用同一版本，旧授权结果不签发回执。
        auth_snapshot = self.access_gateway.current_snapshot
        self._bind_eligibility_for_request(
            vehicle_id=trip.vehicle_id,
            auth_snapshot=auth_snapshot,
        )

        # 2) 台账候选先过运营商/车企准入：解约站与车辆无权使用的专属站直接剔除，不进入估时与排序。
        profiles = self.snapshot_db.list_stations(corridor_id=trip.corridor_id, direction=trip.direction)
        if not profiles:
            profiles = self.snapshot_db.list_stations(corridor_id=trip.corridor_id)
        admitted_profiles, admission_decisions = self.access_gateway.filter_admitted_stations(
            profiles,
            trip.vehicle_id,
            as_of_ts=trip.query_ts,
            snapshot=auth_snapshot,
        )

        resolved_list = [
            self.prior_backup.resolve_station_features(
                profile,
                as_of_ts=trip.query_ts,
                is_holiday_peak=trip.is_holiday_peak,
                default_schema_version=self.schema_bridge.active_schema_version,
                default_config_hash=self.schema_bridge.config_hash,
                authorization_version=auth_snapshot.authorization_version,
            )
            for profile in admitted_profiles
        ]
        predictions = self.wait_predictor.predict_batch(trip, resolved_list)
        ranking = self.order_engine.rank_stations(trip, resolved_list, predictions, top_k=top_k)

        # 3) 汇总断流估时样本隔离依据（逐条原因码计数），写入回执证明哪些样本仍可用于估时。
        eligibility_reason_counts: dict[str, int] = {}
        for resolved in resolved_list:
            summary = resolved.sample_eligibility_summary
            if summary is not None:
                for code, count in summary.reason_counts.items():
                    eligibility_reason_counts[code] = eligibility_reason_counts.get(code, 0) + count

        excluded_audit = tuple(
            ExcludedStationAudit(
                station_id=decision.station_id,
                operator_name=decision.operator_name,
                access_type=decision.access_type.value,
                reason_code=decision.reason_code.value,
                matched_grant_id=decision.matched_grant_id,
                basis=decision.basis,
            )
            for decision in admission_decisions
            if not decision.admitted
        )
        admission_reason_map = {
            decision.station_id: decision.reason_code.value for decision in admission_decisions
        }
        access_type_map = {
            decision.station_id: decision.access_type.value for decision in admission_decisions
        }

        audit_receipt = None
        if persist_audit:
            # 4) 签发前再次校验授权版本：若请求在算期间发生撤权，旧授权下的在算结果一律不签发回执。
            if self.access_gateway.current_snapshot.authorization_version != auth_snapshot.authorization_version:
                self.prior_backup.bind_sample_eligibility_fn(None)
                raise LookupError(
                    "Authorization changed while recommendation was in flight; "
                    "stale snapshot result must not produce a serve receipt"
                )
            auth_context = AuthorizationAuditContext(
                authorization_version=auth_snapshot.authorization_version,
                authorization_policy_hash=auth_snapshot.policy_hash,
                excluded_stations=excluded_audit,
                sample_eligibility_reason_counts=eligibility_reason_counts,
                station_admission_reasons=admission_reason_map,
                station_access_types=access_type_map,
            )
            audit_receipt = self.audit_store.record_serve(
                trip,
                ranking,
                active_schema_version=self.schema_bridge.active_schema_version,
                config_hash=self.schema_bridge.config_hash,
                served_ts=trip.query_ts,
                authorization_context=auth_context,
            )

        self.prior_backup.bind_sample_eligibility_fn(None)
        return RecommendationOutcome(
            accepted=True,
            trip_context=trip,
            quarantined=None,
            ranking=ranking,
            audit_receipt=audit_receipt,
            resolved_features=tuple(resolved_list),
            authorization_snapshot=auth_snapshot,
            admission_decisions=admission_decisions,
        )

    def list_stations(self, corridor_id: str | None = None) -> list[dict[str, Any]]:
        return [profile.to_dict() for profile in self.snapshot_db.list_stations(corridor_id=corridor_id)]

    def audit_health(self) -> AuditHealthSummary:
        return self.audit_store.summarize_health()

    def export_audit_snapshot(
        self,
        output_path: str | Path,
        *,
        corridor_id: str | None = None,
        limit: int = 200,
    ) -> AtomicExportManifest:
        return self.audit_store.export_receipts_atomic_json(
            output_path,
            corridor_id=corridor_id,
            limit=limit,
        )

    def health_status(self) -> dict[str, Any]:
        auth_snapshot = self.access_gateway.current_snapshot
        return {
            "status": "ok",
            "active_schema_version": self.schema_bridge.active_schema_version,
            "config_hash": self.schema_bridge.config_hash,
            "feature_graph_topo": list(self.schema_bridge.topo_order),
            "telemetry_journal_mode": self.snapshot_db.journal_mode(),
            "audit_journal_mode": self.audit_store.journal_mode(),
            "telemetry_counts": self.snapshot_db.count_snapshots(),
            "bridge_cache": self.schema_bridge.cache_stats().to_dict(),
            "audit_health": self.audit_store.summarize_health().to_dict(),
            "authorization": {
                "authorization_version": auth_snapshot.authorization_version,
                "policy_hash": auth_snapshot.policy_hash,
                "issued_at_ts": auth_snapshot.issued_at_ts,
                "operator_grant_count": len(auth_snapshot.operator_grants),
                "oem_grant_count": len(auth_snapshot.oem_grants),
                "station_policy_count": len(auth_snapshot.station_access_policies),
                "journal_mode": self.access_gateway.journal_mode(),
            },
        }

    # ------------------------------------------------------------------ 授权管理
    def revoke_authorization_grant(
        self,
        grant_id: str,
        *,
        revoked_ts: int | None = None,
    ) -> dict[str, Any]:
        """撤权入口：立即签发新版本授权快照，使旧版本缓存与在算结果全部失效。"""
        snapshot = self.access_gateway.revoke_grant(grant_id, revoked_ts=revoked_ts)
        return {
            "revoked_grant_id": grant_id,
            "authorization_version": snapshot.authorization_version,
            "policy_hash": snapshot.policy_hash,
            "issued_at_ts": snapshot.issued_at_ts,
        }

    def authorization_status(self) -> dict[str, Any]:
        return self.access_gateway.current_snapshot.to_dict()
