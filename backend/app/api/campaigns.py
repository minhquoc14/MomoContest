"""API Tầng 7: danh sách chiến dịch, chi tiết thực thể & đồ thị hạ tầng, chạy gom cụm."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.security import analyst_or_admin, audit, current_user
from app.models import Campaign, CampaignEntity, DataOrigin, EdgeStrength, GraphEdge, User
from app.services.campaign import correlate_campaigns

router = APIRouter(tags=["campaigns"])


class CorrelateRequest(BaseModel):
    origin: DataOrigin = DataOrigin.LIVE
    min_size: int = 2
    min_lookalike: float = 0.5
    use_ai: bool = True


def _campaign_summary(c: Campaign) -> dict:
    return {
        "id": c.id,
        "name": c.name,
        "summary": c.summary,
        "ai_generated_name": c.ai_generated_name,
        "brand_id": c.brand_id,
        "status": c.status,
        "first_seen": c.first_seen,
        "last_seen": c.last_seen,
        "stats": c.stats or {},
        "pivot_suggestions": c.pivot_suggestions or [],
        "data_origin": c.data_origin.value,
    }


@router.get("/campaigns")
def list_campaigns(
    origin: DataOrigin | None = None,
    brand_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    stmt = select(Campaign)
    count_stmt = select(func.count(Campaign.id))
    if origin is not None:
        stmt = stmt.where(Campaign.data_origin == origin)
        count_stmt = count_stmt.where(Campaign.data_origin == origin)
    if brand_id is not None:
        stmt = stmt.where(Campaign.brand_id == brand_id)
        count_stmt = count_stmt.where(Campaign.brand_id == brand_id)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(stmt.order_by(Campaign.id.desc()).limit(limit).offset(offset))
    return {"items": [_campaign_summary(c) for c in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/campaigns/{campaign_id}")
def get_campaign(
    campaign_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    camp = db.get(Campaign, campaign_id)
    if not camp:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy chiến dịch")

    entities = list(db.scalars(select(CampaignEntity).where(CampaignEntity.campaign_id == camp.id)))
    node_keys = [f"{e.entity_type}:{e.entity_key}" for e in entities]

    edges = []
    if node_keys:
        edge_rows = db.scalars(
            select(GraphEdge).where(or_(GraphEdge.src.in_(node_keys), GraphEdge.dst.in_(node_keys)))
        )
        edges = [
            {
                "id": e.id,
                "src": e.src,
                "dst": e.dst,
                "type": e.type,
                "strength": e.strength.value,
                "weight": e.weight,
                "evidence": e.evidence or {},
            }
            for e in edge_rows
        ]

    nodes_map: dict[str, dict] = {}
    for e in entities:
        nid = f"{e.entity_type}:{e.entity_key}"
        nodes_map[nid] = {"id": nid, "type": e.entity_type, "label": e.entity_key}
    for ed in edges:
        for endpoint in (ed["src"], ed["dst"]):
            if endpoint not in nodes_map:
                kind, _, label = endpoint.partition(":")
                nodes_map[endpoint] = {"id": endpoint, "type": kind, "label": label or endpoint}

    return {
        **_campaign_summary(camp),
        "entities": [{"type": e.entity_type, "key": e.entity_key} for e in entities],
        "graph": {"nodes": list(nodes_map.values()), "edges": edges},
    }


@router.post("/campaigns/correlate")
def run_correlate(
    payload: CorrelateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(analyst_or_admin),
):
    """Chạy Tầng 7 để dựng lại đồ thị hạ tầng và gom chiến dịch."""
    campaigns = correlate_campaigns(
        db,
        origin=payload.origin,
        min_size=payload.min_size,
        min_lookalike=payload.min_lookalike,
        use_ai=payload.use_ai,
    )
    ip = request.client.host if request.client else None
    audit(db, user, action="campaign.correlate", entity_type="campaign",
          detail={"origin": payload.origin.value, "count": len(campaigns)}, ip=ip)
    db.commit()
    return {"count": len(campaigns), "items": [_campaign_summary(c) for c in campaigns]}


@router.get("/graph")
def get_graph(
    strength: EdgeStrength | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _user: User = Depends(current_user),
):
    stmt = select(GraphEdge)
    if strength is not None:
        stmt = stmt.where(GraphEdge.strength == strength)
    rows = list(db.scalars(stmt.order_by(GraphEdge.weight.desc(), GraphEdge.id.desc()).limit(limit)))
    nodes: dict[str, dict] = {}
    edges = []
    for e in rows:
        for endpoint in (e.src, e.dst):
            if endpoint not in nodes:
                kind, _, label = endpoint.partition(":")
                nodes[endpoint] = {"id": endpoint, "type": kind, "label": label or endpoint}
        edges.append({
            "id": e.id, "src": e.src, "dst": e.dst, "type": e.type,
            "strength": e.strength.value, "weight": e.weight, "evidence": e.evidence or {},
        })
    return {"nodes": list(nodes.values()), "edges": edges}
