from collections import deque
import logging
import time
from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
import sqlalchemy
import asyncio

from backend.models import database, schemas
from backend.services.sse_manager import sse_manager

_demo_metadata_cache: dict = {}
_demo_events_history: deque = deque(maxlen=200)

logger = logging.getLogger(__name__)
router = APIRouter()

def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()

@router.post("/internal/ingest")
async def ingest_event(event: schemas.IngestEvent, request: Request, db: Session = Depends(get_db)):
    """
    Internal endpoint called by the SDN controller event_dispatcher.
    We don't block the controller; it just fires and forgets.
    """
    # Simple IP check for prototype
    if request.client and request.client.host != "127.0.0.1" and request.client.host != "testclient":
        raise HTTPException(status_code=403, detail="Forbidden")

    try:
        if event.type == "FLOW":
            data = event.data
            db_obj = database.FlowModel(
                timestamp=data.get("timestamp", 0),
                eth_src=data.get("eth_src"),
                eth_dst=data.get("eth_dst"),
                ipv4_src=data.get("ipv4_src"),
                ipv4_dst=data.get("ipv4_dst"),
                ip_proto=data.get("ip_proto"),
                tcp_src=data.get("tcp_src"),
                tcp_dst=data.get("tcp_dst"),
                udp_src=data.get("udp_src"),
                udp_dst=data.get("udp_dst"),
                packet_count=data.get("packet_count", 0),
                byte_count=data.get("byte_count", 0),
                duration_sec=data.get("duration_sec", 0.0),
                flow_id=data.get("flow_id")
            )
            db.add(db_obj)
            db.commit()
            db.refresh(db_obj)
            await sse_manager.broadcast("flow", schemas.FlowRecordOut.from_orm(db_obj).dict())

        elif event.type == "DECISION":
            data = event.data
            db_obj = database.SecurityEventModel(
                timestamp=data.get("timestamp", 0),
                eth_src=data.get("eth_src"),
                eth_dst=data.get("eth_dst"),
                ipv4_src=data.get("ipv4_src"),
                ipv4_dst=data.get("ipv4_dst"),
                ip_proto=data.get("ip_proto"),
                flow_id=data.get("flow_id"),
                ai_probability=data.get("ai_probability", 0.0),
                context_risk=data.get("context_risk", 0.0),
                historical_risk=data.get("historical_risk", 0.0),
                final_risk_score=data.get("final_risk_score", 0.0),
                trust_state=data.get("trust_state", "UNKNOWN"),
                action=data.get("action", "ALLOW"),
                shap_explanation=data.get("shap_explanation") if data.get("shap_explanation") is not None else sqlalchemy.sql.null()
            )
            db.add(db_obj)
            db.commit()
            db.refresh(db_obj)
            decision_payload = schemas.SecurityEventOut.from_orm(db_obj).dict()
            # Additive optional lifecycle fields: SSE only (no SQLite schema change)
            for key in ("lifecycle_state", "previous_lifecycle_state", "clean_streak", "block_confirmation", "user"):
                if data.get(key) is not None or key in data:
                    decision_payload[key] = data.get(key)
            await sse_manager.broadcast("decision", decision_payload)
            logger.info(
                f"[INGEST] DECISION id={db_obj.id} stored and broadcast to "
                f"{len(sse_manager.clients)} SSE client(s) "
                f"({db_obj.ipv4_src}->{db_obj.ipv4_dst} state={db_obj.trust_state})"
            )

        elif event.type == "MITIGATION":
            data = event.data
            db_obj = database.MitigationModel(
                timestamp=data.get("timestamp", 0),
                datapath_id=data.get("datapath_id", 0),
                eth_src=data.get("eth_src"),
                eth_dst=data.get("eth_dst"),
                ipv4_src=data.get("ipv4_src"),
                ipv4_dst=data.get("ipv4_dst"),
                ip_proto=data.get("ip_proto"),
                tcp_src=data.get("tcp_src"),
                tcp_dst=data.get("tcp_dst"),
                udp_src=data.get("udp_src"),
                udp_dst=data.get("udp_dst"),
                risk_score=data.get("risk_score", 0.0),
                priority=data.get("priority", 0),
                hard_timeout=data.get("hard_timeout", 0),
                action=data.get("action", "NONE"),
                reason=data.get("reason", ""),
                status=data.get("status", "APPLIED")
            )
            db.add(db_obj)
            db.commit()
            db.refresh(db_obj)
            if data.get("evidence") is not None or data.get("timeline") is not None or data.get("detector") is not None:
                _demo_metadata_cache[db_obj.id] = {
                    "evidence": data.get("evidence"),
                    "timeline": data.get("timeline"),
                    "detector": data.get("detector"),
                }
            mitigation_payload = schemas.MitigationOut.from_orm(db_obj).dict()
            for key in ("evidence", "timeline", "detector", "flow_id"):
                if data.get(key) is not None:
                    mitigation_payload[key] = data.get(key)
            await sse_manager.broadcast("mitigation", mitigation_payload)
            
        elif event.type == "TOPOLOGY":
            # Live topology from the controller (switch ports + hosts seen on them).
            _live_topology["data"] = dict(event.data)
            _live_topology["received_at"] = time.time()
            await sse_manager.broadcast("topology", get_topology())

        elif event.type == "PORTAL_REVOKE":
            # The controller ended a host's session (self-healing block or
            # step-up re-authentication); the host must sign in again.
            from backend.api.portal_routes import handle_revoke_event
            await handle_revoke_event(event.data)

        elif event.type == "LIFECYCLE":
            # Lifecycle events are ephemeral/continuous, so we just broadcast them directly
            # without necessarily storing them in a new SQL table for the prototype.
            await sse_manager.broadcast("lifecycle", event.data)
            logger.info(f"[INGEST] LIFECYCLE broadcast for {event.data.get('eth_src')}: {event.data.get('state')}")

        elif event.type in ("RULE_TRUSTED", "RULE_MONITOR", "DEMO_DETECTION"):
            payload = dict(event.data)
            payload["event_type"] = event.type
            if "status" not in payload:
                payload["status"] = event.type
            if "id" not in payload:
                payload["id"] = f"{event.type}-{payload.get('source') or payload.get('ipv4_src')}-{payload.get('timestamp')}"
            _demo_events_history.append(payload)
            await sse_manager.broadcast("demo", payload)
            logger.info(
                f"[INGEST] {event.type} broadcast for {payload.get('source') or payload.get('ipv4_src')}: "
                f"tier={payload.get('tier')}"
            )
            
        return {"status": "ok"}
    except Exception as e:
        logger.exception(f"Ingest failed for {event.type}: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/stream")
async def sse_stream(request: Request):
    """
    SSE stream for the React Dashboard.
    """
    async def event_generator():
        q = await sse_manager.subscribe()
        try:
            while True:
                if await request.is_disconnected():
                    break
                message = await q.get()
                yield message
        finally:
            sse_manager.unsubscribe(q)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.get("/flows")
def get_flows(db: Session = Depends(get_db), limit: int = 50):
    flows = db.query(database.FlowModel).order_by(database.FlowModel.timestamp.desc()).limit(limit).all()
    return [schemas.FlowRecordOut.from_orm(f) for f in flows]


@router.get("/events")
def get_events(db: Session = Depends(get_db), limit: int = 50):
    events = db.query(database.SecurityEventModel).order_by(database.SecurityEventModel.timestamp.desc()).limit(limit).all()
    return [schemas.SecurityEventOut.from_orm(e) for e in events]


@router.get("/mitigations")
def get_mitigations(db: Session = Depends(get_db), limit: int = 50):
    mits = db.query(database.MitigationModel).order_by(database.MitigationModel.timestamp.desc()).limit(limit).all()
    results = []
    for m in mits:
        item = schemas.MitigationOut.from_orm(m)
        if m.id in _demo_metadata_cache:
            meta = _demo_metadata_cache[m.id]
            if meta.get("evidence") is not None:
                item.evidence = meta["evidence"]
            if meta.get("timeline") is not None:
                item.timeline = meta["timeline"]
            if meta.get("detector") is not None:
                item.detector = meta["detector"]
        results.append(item)
    return results

ACTIVE_FLOW_WINDOW_SECONDS = 15.0


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    """Dashboard counters over the whole database, not the last 50 records that
    /flows and /events return.

    active_flows:     distinct flows with a stats update in the last 15 s
    analyzed_events:  every AI decision stored since the last reset
    blocks_applied:   DROP rules actually installed (status APPLIED), so one
                      quarantined host counts once, not once per flow decision
    """
    import time as _time
    cutoff = _time.time() - ACTIVE_FLOW_WINDOW_SECONDS
    active_flows = (db.query(sqlalchemy.func.count(sqlalchemy.distinct(database.FlowModel.flow_id)))
                    .filter(database.FlowModel.timestamp >= cutoff).scalar() or 0)
    analyzed_events = db.query(sqlalchemy.func.count(database.SecurityEventModel.id)).scalar() or 0
    blocks_applied = (db.query(sqlalchemy.func.count(database.MitigationModel.id))
                      .filter(database.MitigationModel.status == "APPLIED").scalar() or 0)
    return {
        "active_flows": int(active_flows),
        "analyzed_events": int(analyzed_events),
        "blocks_applied": int(blocks_applied),
        "active_flow_window_seconds": ACTIVE_FLOW_WINDOW_SECONDS,
    }


@router.get("/demo/events")
def get_demo_events():
    """Returns in-memory history of three-tier rule events (RULE_TRUSTED, RULE_MONITOR, DEMO_DETECTION)."""
    return list(_demo_events_history)

@router.post("/reset")
def reset_database(db: Session = Depends(get_db)):
    """
    Safely truncate all data tables for a clean demo session.
    Does NOT delete the database file.
    """
    try:
        db.query(database.MitigationModel).delete()
        db.query(database.SecurityEventModel).delete()
        db.query(database.FlowModel).delete()
        db.commit()
        _demo_metadata_cache.clear()
        _demo_events_history.clear()
        return {"status": "ok", "message": "Database reset successfully."}
    except Exception as e:
        db.rollback()
        logger.error(f"Database reset failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# Last topology the controller reported. The controller re-sends it every
# 10 s, so a report older than LIVE_TOPOLOGY_MAX_AGE_SECONDS means the
# controller is no longer running.
LIVE_TOPOLOGY_MAX_AGE_SECONDS = 30.0
_live_topology = {"data": None, "received_at": 0.0}


@router.get("/topology")
def get_topology():
    """Topology for the dashboard map.

    Live (source="live"): what the controller sees on the switch right now, so
    the map follows however many hosts Mininet was started with.
    Fallback (source="config"): the static list in config.yaml, used only while
    no controller is reporting.
    """
    live = _live_topology["data"]
    if live is not None and time.time() - _live_topology["received_at"] <= LIVE_TOPOLOGY_MAX_AGE_SECONDS:
        return live
    try:
        from config.config import load_config
        config = load_config()
        topo = dict(config.get("topology", {"hosts": [], "switch": "s1"}))
    except Exception as e:
        logger.error(f"Failed to load topology config: {e}")
        topo = {"hosts": [], "switch": "s1"}
    topo["source"] = "config"
    return topo
