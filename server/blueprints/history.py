"""File history: stored results, re-analysis and deletion."""
import logging
import os
from pathlib import Path

from flasgger import swag_from
from flask import Blueprint, jsonify
from flask_jwt_extended import jwt_required

import k8s_identity
import role_fusion
from access import current_user_id, is_admin, record_for_user
from analysis_service import LEGACY_CACHE_SUFFIXES, analysis_error_response, run_core_analysis
from extensions import limiter
from models import db, ClusterResult, IpRole, PcapFile
from packet_table import CACHE_SUFFIX as PACKET_CACHE_SUFFIX
from settings import CLUSTERING_OUTPUT_DIR, doc

logger = logging.getLogger(__name__)

bp = Blueprint("history", __name__)


def _findings_by_severity(result):
    """{severity: count} from a stored result's security findings, or None
    when the result has no findings report (analysed before findings existed,
    or they failed)."""
    if not isinstance(result, dict):
        return None
    findings = result.get("findings")
    totals = findings.get("totals") if isinstance(findings, dict) else None
    by_severity = totals.get("by_severity") if isinstance(totals, dict) else None
    if not isinstance(by_severity, dict):
        return None
    return {k: v for k, v in by_severity.items() if isinstance(v, int)}


def _pcap_to_dict(r):
    out = {
        "id": r.id,
        "filename": r.filename,
        "original_filename": r.original_filename,
        "file_size": r.file_size,
        "upload_time": r.upload_time.isoformat() if r.upload_time else None,
        "status": r.status,
        "source": r.source,
        "has_result": r.analysis_result is not None,
        "username": r.uploader.username if r.uploader else None,
    }
    by_severity = _findings_by_severity(r.analysis_result)
    if by_severity is not None:
        out["findings_by_severity"] = by_severity
    return out


def _cluster_to_dict(r):
    return {
        "id": r.id,
        "filename": r.filename,
        "original_filename": r.original_filename,
        "pcap_id": r.pcap_id,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "has_result": r.result_json is not None,
        "username": r.owner.username if r.owner else None,
    }


def _history_for_source(source):
    uid = current_user_id()
    q = PcapFile.query.filter_by(source=source)
    if not is_admin(uid):
        q = q.filter_by(user_id=uid)
    records = q.order_by(PcapFile.upload_time.desc()).all()
    return jsonify([_pcap_to_dict(r) for r in records])


@bp.route("/v1/history/pcaps", methods=["GET"])
@jwt_required()
@swag_from(doc("history_pcaps.yml"))
def history_pcaps():
    return _history_for_source("upload")


@bp.route("/v1/history/generated", methods=["GET"])
@jwt_required()
@swag_from(doc("history_generated.yml"))
def history_generated():
    return _history_for_source("generated")


@bp.route("/v1/history/clusters", methods=["GET"])
@jwt_required()
@swag_from(doc("history_clusters.yml"))
def history_clusters():
    uid = current_user_id()
    q = ClusterResult.query
    if not is_admin(uid):
        q = q.filter_by(user_id=uid)
    records = q.order_by(ClusterResult.created_at.desc()).all()
    return jsonify([_cluster_to_dict(r) for r in records])


@bp.route("/v1/history/pcap/<pcap_id>/result", methods=["GET"])
@jwt_required()
@swag_from(doc("history_pcap_result.yml"))
def get_pcap_history_result(pcap_id):
    record, err = record_for_user(PcapFile, pcap_id)
    if err:
        return err
    if not record.analysis_result:
        return jsonify({"error": "No results stored"}), 404
    result = dict(record.analysis_result)
    warnings = []
    try:
        details = _role_details_with_pods(record, warnings)
    except Exception:
        logger.exception("Could not add Kubernetes pods to the stored result")
        warnings.append("Kubernetes pod information could not be added to this result.")
        details = None
    if details:
        result["role_details"] = details
    if warnings:
        result["warnings"] = list(result.get("warnings", [])) + warnings
    return jsonify(result)


def _role_details_with_pods(record, warnings):
    """Per-IP role, confidence and reasoning (from the role cache) with the
    Kubernetes pods behind them, or None when no pod is known for the
    capture's time span (then the stored result is returned unchanged)."""
    if not k8s_identity.has_data():
        return None
    rows = IpRole.query.filter_by(pcap_id=record.id).all()
    details = {
        r.ip_address: {"role": r.role, "confidence": r.confidence or 0.0,
                       "reasoning": r.reasoning or ""}
        for r in rows
    }
    if not details:
        return None
    role_fusion.annotate_capture(details, record.file_path, warnings)
    return details if any("k8s" in d for d in details.values()) else None


@bp.route("/v1/history/cluster/<int:cluster_id>/result", methods=["GET"])
@jwt_required()
@swag_from(doc("history_cluster_result.yml"))
def get_cluster_history_result(cluster_id):
    record, err = record_for_user(ClusterResult, cluster_id)
    if err:
        return err
    if not record.result_json:
        return jsonify({"error": "No results stored"}), 404
    return jsonify(record.result_json)


@bp.route("/v1/history/pcap/<pcap_id>/reanalyze", methods=["POST"])
@jwt_required()
@limiter.limit("5 per minute")
@swag_from(doc("reanalyze_pcap.yml"))
def reanalyze_pcap(pcap_id):
    record, err = record_for_user(PcapFile, pcap_id)
    if err:
        return err

    filepath = Path(record.file_path)
    if not filepath.exists():
        return jsonify({"error": "File no longer exists on disk"}), 410

    try:
        stored_result = run_core_analysis(str(filepath), "rule_based", "Role pipeline")
        record.analysis_result = stored_result
        record.status = "COMPLETED"
        db.session.commit()
        return jsonify(stored_result), 200
    except Exception as exc:
        return analysis_error_response(exc, pcap_id, "Analysis failed", "reanalyze_pcap")


@bp.route("/v1/history/pcap/<pcap_id>", methods=["DELETE"])
@jwt_required()
@swag_from(doc("delete_history_pcap.yml"))
def delete_history_pcap(pcap_id):
    record, err = record_for_user(PcapFile, pcap_id)
    if err:
        return err

    if record.file_path:
        # The caches hold header data from the capture, so they go with it.
        for path in (
            record.file_path,
            record.file_path + PACKET_CACHE_SUFFIX,
            *(record.file_path + suffix for suffix in LEGACY_CACHE_SUFFIXES),
        ):
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    logger.warning("Could not delete file: %s", path)

    db.session.delete(record)
    db.session.commit()
    return jsonify({"message": "Deleted"}), 200


@bp.route("/v1/history/cluster/<int:cluster_id>", methods=["DELETE"])
@jwt_required()
@swag_from(doc("delete_history_cluster.yml"))
def delete_history_cluster(cluster_id):
    record, err = record_for_user(ClusterResult, cluster_id)
    if err:
        return err

    output_path = Path(CLUSTERING_OUTPUT_DIR) / record.filename
    if output_path.exists():
        try:
            output_path.unlink()
        except OSError:
            logger.warning("Could not delete cluster file: %s", record.filename)

    db.session.delete(record)
    db.session.commit()
    return jsonify({"message": "Deleted"}), 200
