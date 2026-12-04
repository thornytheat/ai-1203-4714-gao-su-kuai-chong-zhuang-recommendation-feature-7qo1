"""M8 access_control_gateway 单元测试。

覆盖授权语义：
- TRAP-61: 运营商解约站与车辆无权使用的车企专属站不得出现在推荐中，回执写清授权版本。
- TRAP-62: 公网站断流后由服务判定历史样本可用性并写明依据，专属车队规律不污染公网预测。
- TRAP-63: 撤权与推荐并发时，旧授权下的在算结果不得签发回执（不可变授权快照 + 版本闸门）。
- TRAP-64: 撤权后晚到的旧遥测不能让已隔离样本重新参与等候时间估时。
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request

from ev_charger_features.access_control_gateway import (
    AccessControlGateway,
    AdmissionReasonCode,
    AuthorizationGrant,
    AuthorizationSnapshot,
    GrantStatus,
    SampleEligibilityReasonCode,
    StationAccessPolicy,
    StationAccessType,
)
from ev_charger_features.bootstrap import bootstrap_sample_workspace
from ev_charger_features.http_api import create_http_server
from ev_charger_features.pipeline import ChargerRecommendationPipeline
from ev_charger_features.schema_version_bridge import CanonicalTelemetryFrame
from ev_charger_features.telemetry_snapshot_db import StationProfile, TelemetrySnapshotDB

PROJECT_ROOT = Path(__file__).resolve().parent.parent

G2_QUERY_TS = 1796265000
STARRIDE_VIN = "VIN_STARRIDE_77"
SOCIAL_VIN = "VIN_E2E_1"


def _station(station_id: str, operator: str) -> StationProfile:
    return StationProfile(
        station_id=station_id,
        station_name=f"{station_id} 测试站",
        corridor_id="G2",
        km_post=50.0,
        direction="UPBOUND",
        detour_km=0.5,
        total_connectors=10,
        rated_power_kw=240.0,
        voltage_v=800.0,
        operator_name=operator,
    )


def _frame(station_id: str, event_ts: int, snapshot_id: int = 1) -> CanonicalTelemetryFrame:
    return CanonicalTelemetryFrame(
        station_id=station_id,
        corridor_id="G2",
        event_ts=event_ts,
        source_schema_version="v3",
        target_schema_version="v3",
        available_connectors=4,
        total_connectors=10,
        queued_vehicles=2,
        rated_power_kw=240.0,
        live_power_kw=180.0,
        ambient_temp_c=18.0,
        voltage_v=800.0,
        fault_codes=(),
        sentinel_missing_fields=(),
        migration_notes=(),
        config_hash="cfg_m8",
        frame_digest=f"dig_{station_id}_{event_ts}",
    )


class TestAccessControlGatewayContract(unittest.TestCase):
    def setUp(self) -> None:
        self.gateway = AccessControlGateway.from_policy_dict(
            json.loads((PROJECT_ROOT / "configs" / "authorization_policy.json").read_text(encoding="utf-8"))
        )

    def test_trap61_terminated_operator_station_never_admitted(self) -> None:
        """已解约运营商的站在任何时刻都不得通过准入。"""
        profile = _station("G2_EXITED_UP", "ExitedCorridorOperator")
        decision = self.gateway.evaluate_station_admission(
            profile, SOCIAL_VIN, as_of_ts=G2_QUERY_TS
        )
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.reason_code, AdmissionReasonCode.OPERATOR_CONTRACT_TERMINATED)
        self.assertIsNotNone(decision.matched_grant_id)
        self.assertIn("REVOKED", decision.basis)

    def test_trap61_fleet_exclusive_station_requires_vehicle_group_grant(self) -> None:
        """专属站只对授权车队车辆放行；社会车辆被拒，授权车队车辆放行。"""
        profile = _station("G2_FLEET_STARRIDE_UP", "DedicatedFleetChargeCo")

        social = self.gateway.evaluate_station_admission(
            profile, SOCIAL_VIN, as_of_ts=G2_QUERY_TS
        )
        self.assertFalse(social.admitted)
        self.assertEqual(social.reason_code, AdmissionReasonCode.FLEET_STATION_VEHICLE_NOT_AUTHORIZED)
        self.assertEqual(social.access_type, StationAccessType.FLEET_EXCLUSIVE)

        fleet = self.gateway.evaluate_station_admission(
            profile, STARRIDE_VIN, as_of_ts=G2_QUERY_TS
        )
        self.assertTrue(fleet.admitted)
        self.assertEqual(fleet.reason_code, AdmissionReasonCode.ADMITTED)
        self.assertEqual(fleet.matched_grant_id, "OEM_GRANT_STARRIDE")

    def test_trap61_public_station_admitted_via_active_operator_grant(self) -> None:
        profile = _station("G2_HUAQIAO_UP", "EastCorridorGrid")
        decision = self.gateway.evaluate_station_admission(
            profile, SOCIAL_VIN, as_of_ts=G2_QUERY_TS
        )
        self.assertTrue(decision.admitted)
        self.assertEqual(decision.access_type, StationAccessType.PUBLIC)

    def test_revocation_issues_new_immutable_snapshot_version(self) -> None:
        before = self.gateway.current_snapshot
        self.assertEqual(before.authorization_version, 1)
        new_snapshot = self.gateway.revoke_grant("OPG_PILOT_EDGE")
        self.assertEqual(new_snapshot.authorization_version, 2)
        self.assertNotEqual(new_snapshot.policy_hash, before.policy_hash)
        # 旧快照对象本身不可变，仍记录撤权前状态
        pilot_before = next(g for g in before.operator_grants if g.grant_id == "OPG_PILOT_EDGE")
        self.assertIs(pilot_before.status, GrantStatus.ACTIVE)
        pilot_after = next(g for g in new_snapshot.operator_grants if g.grant_id == "OPG_PILOT_EDGE")
        self.assertIs(pilot_after.status, GrantStatus.REVOKED)
        # 旧版本号不可再被取用作签发依据
        with self.assertRaises(LookupError):
            self.gateway.snapshot_at(before.authorization_version)

    def test_trap62_public_terminated_station_historical_samples_all_quarantined(self) -> None:
        """公网站运营商解约后，其全部历史样本（无论何时采集）均不可用于估时。"""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = TelemetrySnapshotDB(Path(tmpdir.name) / "m8.sqlite3")
        db.upsert_station(_station("G2_EXITED_UP", "ExitedCorridorOperator"))
        db.ingest_frame(_frame("G2_EXITED_UP", G2_QUERY_TS - 86400))
        db.ingest_frame(_frame("G2_EXITED_UP", G2_QUERY_TS - 7200))
        snaps = db.query_historical_snapshots_before(as_of_ts=G2_QUERY_TS, station_id="G2_EXITED_UP")
        self.assertEqual(len(snaps), 2)

        eligible, summary = self.gateway.partition_eligible_snapshots(
            snaps,
            vehicle_id=SOCIAL_VIN,
            include_details=True,
        )
        self.assertEqual(eligible, ())
        self.assertEqual(summary.eligible_count, 0)
        self.assertEqual(summary.excluded_count, 2)
        self.assertTrue(
            all(
                detail.reason_code == SampleEligibilityReasonCode.EXCLUDED_PUBLIC_OPERATOR_TERMINATED
                for detail in summary.details
            )
        )

    def test_trap62_fleet_pattern_never_enters_public_vehicle_estimation(self) -> None:
        """专属车队样本对社会车辆一律隔离，避免专属规律污染公网站预测。"""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = TelemetrySnapshotDB(Path(tmpdir.name) / "m8b.sqlite3")
        db.upsert_station(_station("G2_FLEET_STARRIDE_UP", "DedicatedFleetChargeCo"))
        db.ingest_frame(_frame("G2_FLEET_STARRIDE_UP", G2_QUERY_TS - 3600))
        snaps = db.query_historical_snapshots_before(
            as_of_ts=G2_QUERY_TS, station_id="G2_FLEET_STARRIDE_UP"
        )

        eligible_social, social_summary = self.gateway.partition_eligible_snapshots(
            snaps, vehicle_id=SOCIAL_VIN
        )
        self.assertEqual(eligible_social, ())
        self.assertIn(
            SampleEligibilityReasonCode.EXCLUDED_FLEET_OTHER_VEHICLE_PATTERN.value,
            social_summary.reason_counts,
        )

        eligible_fleet, fleet_summary = self.gateway.partition_eligible_snapshots(
            snaps, vehicle_id=STARRIDE_VIN
        )
        self.assertEqual(len(eligible_fleet), 1)
        self.assertEqual(
            fleet_summary.reason_counts.get(
                SampleEligibilityReasonCode.ELIGIBLE_FLEET_WITHIN_VEHICLE_GRANT_WINDOW.value
            ),
            1,
        )

    def test_trap64_late_legacy_telemetry_stays_quarantined_after_revocation(self) -> None:
        """撤权后迟到的旧遥测：先入库（保留水位线语义），但样本准入持续判定为隔离。"""
        gateway = AccessControlGateway()
        gateway.replace_policy(
            operator_grants=[
                {
                    "grant_id": "OPG_TEMP",
                    "subject_type": "OPERATOR",
                    "subject_name": "TempOperator",
                    "status": "ACTIVE",
                    "effective_from_ts": 0,
                    "effective_to_ts": None,
                    "version": 1,
                }
            ],
            oem_grants=[],
            station_access_policies=[
                {
                    "station_id": "G2_TEMP_UP",
                    "operator_name": "TempOperator",
                    "access_type": "PUBLIC",
                }
            ],
            vehicle_group_map={},
        )
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = TelemetrySnapshotDB(Path(tmpdir.name) / "m8c.sqlite3", allowed_lateness_seconds=900)
        profile = _station("G2_TEMP_UP", "TempOperator")
        db.upsert_station(profile)
        # 先推进水位线
        db.ingest_frame(_frame("G2_TEMP_UP", G2_QUERY_TS))
        # 撤权发生在迟到帧到达之前
        gateway.revoke_grant("OPG_TEMP")
        # 迟到 10 分钟的旧遥测晚到，水位线窗内仍接收
        late_receipt = db.ingest_frame(_frame("G2_TEMP_UP", G2_QUERY_TS - 600))
        self.assertTrue(late_receipt.included_in_window)

        snaps = db.query_historical_snapshots_before(as_of_ts=G2_QUERY_TS + 1, station_id="G2_TEMP_UP")
        eligible, summary = gateway.partition_eligible_snapshots(snaps, vehicle_id=SOCIAL_VIN)
        self.assertEqual(eligible, ())
        self.assertEqual(summary.excluded_count, 2)
        self.assertTrue(
            all(
                detail.reason_code == SampleEligibilityReasonCode.EXCLUDED_PUBLIC_OPERATOR_TERMINATED
                for detail in summary.details
            )
        )

    def test_revocation_persists_across_gateway_restart_with_monotonic_version(self) -> None:
        """撤权状态持久化于 SQLite WAL：新网关实例重启后恢复 REVOKED 状态且版本号不回退。"""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db_path = Path(tmpdir.name) / "auth_restart.sqlite3"
        policy_doc = json.loads(
            (PROJECT_ROOT / "configs" / "authorization_policy.json").read_text(encoding="utf-8")
        )

        first = AccessControlGateway.from_policy_dict(policy_doc, db_path=db_path)
        self.assertEqual(first.journal_mode(), "wal")
        snapshot_v2 = first.revoke_grant("OPG_PILOT_EDGE")
        self.assertEqual(snapshot_v2.authorization_version, 2)

        # 模拟进程重启：重新从 JSON 基线 + SQLite 持久化状态构建
        second = AccessControlGateway.from_policy_dict(policy_doc, db_path=db_path)
        restored = second.current_snapshot
        self.assertEqual(restored.authorization_version, 2)
        pilot = next(g for g in restored.operator_grants if g.grant_id == "OPG_PILOT_EDGE")
        self.assertIs(pilot.status, GrantStatus.REVOKED)
        # 再次撤权版本号继续单调递增
        snapshot_v3 = second.revoke_grant("OPG_COASTAL")
        self.assertEqual(snapshot_v3.authorization_version, 3)

        third = AccessControlGateway.from_policy_dict(policy_doc, db_path=db_path)
        self.assertEqual(third.current_snapshot.authorization_version, 3)

    def test_grant_effective_window_excludes_samples_outside_term(self) -> None:
        """生效窗外采集的样本被隔离，存续期内样本保留并写明依据。"""
        gateway = AccessControlGateway()
        gateway.replace_policy(
            operator_grants=[
                {
                    "grant_id": "OPG_WIN",
                    "subject_type": "OPERATOR",
                    "subject_name": "WindowOperator",
                    "status": "ACTIVE",
                    "effective_from_ts": G2_QUERY_TS - 10_000,
                    "effective_to_ts": G2_QUERY_TS - 1_000,
                    "version": 1,
                }
            ],
            oem_grants=[],
            station_access_policies=[
                {
                    "station_id": "G2_WIN_UP",
                    "operator_name": "WindowOperator",
                    "access_type": "PUBLIC",
                }
            ],
            vehicle_group_map={},
        )
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        db = TelemetrySnapshotDB(Path(tmpdir.name) / "m8d.sqlite3")
        db.upsert_station(_station("G2_WIN_UP", "WindowOperator"))
        db.ingest_frame(_frame("G2_WIN_UP", G2_QUERY_TS - 5_000))  # 窗内
        db.ingest_frame(_frame("G2_WIN_UP", G2_QUERY_TS - 500))  # 窗外（to_ts 之后）
        snaps = db.query_historical_snapshots_before(as_of_ts=G2_QUERY_TS, station_id="G2_WIN_UP")
        eligible, summary = gateway.partition_eligible_snapshots(
            snaps, vehicle_id=SOCIAL_VIN, include_details=True
        )
        self.assertEqual(len(eligible), 1)
        self.assertEqual(
            summary.reason_counts.get(SampleEligibilityReasonCode.ELIGIBLE_PUBLIC_WITHIN_OPERATOR_TERM.value),
            1,
        )
        self.assertEqual(
            summary.reason_counts.get(SampleEligibilityReasonCode.EXCLUDED_PUBLIC_OUTSIDE_OPERATOR_TERM.value),
            1,
        )


class TestAccessControlPipelineIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmpdir.name) / "runtime_data"
        self.pipeline = ChargerRecommendationPipeline.from_dirs(
            config_dir=PROJECT_ROOT / "configs",
            data_dir=self.data_dir,
            sample_data_dir=PROJECT_ROOT / "sample_data",
        )
        bootstrap_sample_workspace(self.pipeline, include_dirty=True)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _query(self, vehicle_id: str) -> dict:
        return {
            "request_id": f"REQ_AUTH_{vehicle_id}",
            "vehicle_id": vehicle_id,
            "corridor_id": "G2",
            "current_km_post": 22.0,
            "direction": "UPBOUND",
            "query_ts": G2_QUERY_TS,
            "soc_pct": 30.0,
            "battery_kwh": 90.0,
            "vehicle_voltage_v": 800.0,
        }

    def test_trap61_recommendation_excludes_terminated_and_unauthorized_stations(self) -> None:
        outcome = self.pipeline.recommend(self._query(SOCIAL_VIN), top_k=10)
        self.assertTrue(outcome.accepted)
        assert outcome.ranking is not None and outcome.audit_receipt is not None
        ranked_ids = {cand.station_id for cand in outcome.ranking.candidates}
        # 解约运营商站与社会车辆无权使用的专属站均不得出现在推荐中
        self.assertNotIn("G2_EXITED_UP", ranked_ids)
        self.assertNotIn("G2_FLEET_STARRIDE_UP", ranked_ids)

        excluded = {item.station_id: item for item in outcome.audit_receipt.excluded_stations}
        self.assertEqual(
            excluded["G2_EXITED_UP"].reason_code, "OPERATOR_CONTRACT_TERMINATED"
        )
        self.assertEqual(
            excluded["G2_FLEET_STARRIDE_UP"].reason_code,
            "FLEET_STATION_VEHICLE_NOT_AUTHORIZED",
        )
        # 回执写清授权版本与策略哈希
        self.assertEqual(
            outcome.audit_receipt.authorization_version,
            outcome.authorization_snapshot.authorization_version,
        )
        self.assertTrue(outcome.audit_receipt.authorization_policy_hash)
        for item in outcome.audit_receipt.items:
            self.assertEqual(
                item.authorization_version, outcome.authorization_snapshot.authorization_version
            )
            self.assertTrue(item.admission_reason)

    def test_trap61_fleet_vehicle_sees_exclusive_station_after_admission(self) -> None:
        outcome = self.pipeline.recommend(self._query(STARRIDE_VIN), top_k=10)
        self.assertTrue(outcome.accepted)
        assert outcome.ranking is not None
        ranked_ids = {cand.station_id for cand in outcome.ranking.candidates}
        self.assertIn("G2_FLEET_STARRIDE_UP", ranked_ids)
        # 解约站对任何车辆都不可见
        self.assertNotIn("G2_EXITED_UP", ranked_ids)

    def test_trap62_wait_estimation_uses_only_eligible_corridor_samples_with_basis(self) -> None:
        """断流公网站的先验估时只统计授权存续样本，回执样本原因码计数可回放依据。"""
        # G2_XIZHANG_UP 无实时遥测，走历史先验；G2 走廊历史样本中含解约站与专属站样本，均须被隔离
        outcome = self.pipeline.recommend(self._query(SOCIAL_VIN), top_k=10)
        assert outcome.audit_receipt is not None
        reason_counts = outcome.audit_receipt.sample_eligibility_reason_counts
        # 解约运营商样本被隔离的依据必须落盘
        self.assertIn("EXCLUDED_PUBLIC_OPERATOR_TERMINATED", reason_counts)
        # 社会车辆请求下，专属车队样本不得进入估时
        self.assertIn("EXCLUDED_FLEET_OTHER_VEHICLE_PATTERN", reason_counts)

        xizhang = next(
            item for item in outcome.audit_receipt.items if item.station_id == "G2_XIZHANG_UP"
        )
        self.assertTrue(xizhang.fallback_used)

    def test_trap63_concurrent_revocation_blocks_receipt_issuance(self) -> None:
        """撤权与推荐并发：在算期间授权版本变化时，旧授权结果不得签发回执。"""
        original_filter = self.pipeline.access_gateway.filter_admitted_stations

        def revoking_filter(profiles, vehicle_id, *, as_of_ts, snapshot=None):  # type: ignore[no-untyped-def]
            result = original_filter(
                profiles, vehicle_id, as_of_ts=as_of_ts, snapshot=snapshot
            )
            # 模拟在算期间（准入之后、签发之前）运营商被撤权
            self.pipeline.access_gateway.revoke_grant("OPG_EAST_CORRIDOR")
            return result

        self.pipeline.access_gateway.filter_admitted_stations = revoking_filter  # type: ignore[method-assign]
        with self.assertRaises(LookupError):
            self.pipeline.recommend(self._query(SOCIAL_VIN), persist_audit=True)
        # 撤权后没有任何回执被写入
        self.assertEqual(self.pipeline.audit_health().total_receipts, 0)

    def test_trap63_receipt_after_revocation_uses_new_version_and_drops_station(self) -> None:
        """撤权后的新请求使用新版本快照，被撤权运营商站点消失，回执版本号递增。"""
        before = self.pipeline.recommend(self._query(SOCIAL_VIN), top_k=10)
        assert before.audit_receipt is not None
        old_version = before.audit_receipt.authorization_version

        self.pipeline.revoke_authorization_grant("OPG_PILOT_EDGE")
        after = self.pipeline.recommend(self._query(SOCIAL_VIN), top_k=10)
        assert after.audit_receipt is not None
        self.assertEqual(after.audit_receipt.authorization_version, old_version + 1)
        ranked_ids = {cand.station_id for cand in after.ranking.candidates}
        self.assertNotIn("G2_LUZHI_OOD_UP", ranked_ids)
        excluded = {item.station_id for item in after.audit_receipt.excluded_stations}
        self.assertIn("G2_LUZHI_OOD_UP", excluded)

    def test_trap64_late_telemetry_after_oem_revocation_keeps_fleet_samples_quarantined(self) -> None:
        """车企撤权后，专属站迟到旧遥测入库但永不重新参与该车辆估时。"""
        # 撤权车企授权
        self.pipeline.revoke_authorization_grant("OEM_GRANT_STARRIDE")
        # 撤权后专属站迟到一帧旧遥测（事件时间在撤权前）
        late_frame = {
            "schema_version": "v3",
            "station_id": "G2_FLEET_STARRIDE_UP",
            "corridor_id": "G2",
            "event_ts": G2_QUERY_TS - 300,
            "available_connectors": 11,
            "total_connectors": 12,
            "queued_vehicles": 0,
            "rated_power_kw": 480.0,
            "live_power_kw": 450.0,
            "ambient_temp_c": 17.0,
            "voltage_v": 800.0,
            "fault_codes": [],
        }
        ingest = self.pipeline.ingest_telemetry_batch([late_frame], upstream_digest="late_after_revoke")
        self.assertEqual(ingest["ingested_count"], 1)

        outcome = self.pipeline.recommend(self._query(STARRIDE_VIN), top_k=10)
        assert outcome.ranking is not None and outcome.audit_receipt is not None
        # 撤权后专属站对该车队车辆也不可见
        self.assertNotIn(
            "G2_FLEET_STARRIDE_UP",
            {cand.station_id for cand in outcome.ranking.candidates},
        )
        excluded = {item.station_id: item for item in outcome.audit_receipt.excluded_stations}
        self.assertEqual(excluded["G2_FLEET_STARRIDE_UP"].reason_code, "FLEET_STATION_GRANT_REVOKED")

    def test_http_authorization_status_and_revoke_endpoints(self) -> None:
        server = create_http_server(self.pipeline, host="127.0.0.1", port=0)
        port = server.server_address[1]
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        base_url = f"http://127.0.0.1:{port}"
        try:
            with urllib.request.urlopen(f"{base_url}/api/v1/authorization/status", timeout=5) as resp:
                status = json.loads(resp.read().decode("utf-8"))
                initial_version = status["authorization_version"]
                self.assertGreaterEqual(initial_version, 1)
                self.assertGreaterEqual(len(status["station_access_policies"]), 8)

            revoke_req = urllib.request.Request(
                f"{base_url}/api/v1/authorization/revoke",
                data=json.dumps({"grant_id": "OPG_PILOT_EDGE"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(revoke_req, timeout=5) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(result["authorization_version"], initial_version + 1)

            with urllib.request.urlopen(f"{base_url}/api/v1/authorization/status", timeout=5) as resp:
                status_after = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(status_after["authorization_version"], initial_version + 1)
                pilot = next(
                    g for g in status_after["operator_grants"] if g["grant_id"] == "OPG_PILOT_EDGE"
                )
                self.assertEqual(pilot["status"], "REVOKED")
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
