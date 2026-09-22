import logging
from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
import asyncio

from backend.models import database, schemas
from backend.services.sse_manager import sse_manager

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
    if request.client.host != "127.0.0.1":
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
                duration_sec=data.get("duration_sec", 0.0)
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
                ai_probability=data.get("ai_probability", 0.0),
                context_risk=data.get("context_risk", 0.0),
                historical_risk=data.get("historical_risk", 0.0),
                final_risk_score=data.get("final_risk_score", 0.0),
                trust_state=data.get("trust_state", "UNKNOWN"),
                action=data.get("action", "ALLOW"),
                shap_explanation=data.get("shap_explanation")
            )
            db.add(db_obj)
            db.commit()
            db.refresh(db_obj)
            await sse_manager.broadcast("decision", schemas.SecurityEventOut.from_orm(db_obj).dict())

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
            await sse_manager.broadcast("mitigation", schemas.MitigationOut.from_orm(db_obj).dict())
            
        return {"status": "ok"}
    except Exception as e:
        logger.error(f"Ingest failed: {e}")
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
    return [schemas.MitigationOut.from_orm(m) for m in mits]
