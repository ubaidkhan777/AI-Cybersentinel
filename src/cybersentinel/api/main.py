"""FastAPI backend. Run with:  python scripts\run_api.py   (docs at http://127.0.0.1:8000/docs)"""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel

from cybersentinel import config
from cybersentinel.db.repository import Repository
from cybersentinel.ml.inference import Detector
from cybersentinel.pipeline import DetectionPipeline


class StatusUpdate(BaseModel):
    status: Literal["Open", "Resolved"]


def build_default_pipeline() -> DetectionPipeline:
    return DetectionPipeline(
        Detector(config.MODEL_DIR),
        Repository(os.environ.get("CYBERSENTINEL_DB", config.DB_PATH)),
        iface=os.environ.get("CYBERSENTINEL_IFACE") or None,
        capture=os.environ.get("CYBERSENTINEL_CAPTURE", "1") != "0")


def create_app(pipeline: DetectionPipeline | None = None, start_pipeline: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.pipeline = pipeline or build_default_pipeline()
        if start_pipeline:
            app.state.pipeline.start()
        yield
        if start_pipeline:
            app.state.pipeline.stop()

    app = FastAPI(title="CyberSentinel AI", version="0.1.0", lifespan=lifespan)

    def pl(request: Request) -> DetectionPipeline:
        return request.app.state.pipeline

    @app.get("/health")
    def health(request: Request):
        return {"status": "ok", **pl(request).status()}

    @app.get("/stats")
    def stats(request: Request):
        return {**pl(request).repo.stats(), "pipeline": pl(request).status()}

    @app.get("/flows/recent")
    def recent_flows(request: Request, limit: int = Query(100, ge=1, le=1000)):
        return pl(request).repo.recent_flows(limit)

    @app.get("/incidents")
    def incidents(request: Request, status: Literal["Open", "Resolved"] | None = None,
                  severity: Literal["Low", "Medium", "High", "Critical"] | None = None,
                  limit: int = Query(100, ge=1, le=1000)):
        return pl(request).repo.list_incidents(status, severity, limit)

    @app.get("/incidents/{incident_id}")
    def incident(request: Request, incident_id: int):
        row = pl(request).repo.get_incident(incident_id)
        if not row:
            raise HTTPException(404, "incident not found")
        return row

    @app.post("/incidents/{incident_id}/status")
    def update_status(request: Request, incident_id: int, body: StatusUpdate):
        if not pl(request).repo.set_status(incident_id, body.status):
            raise HTTPException(404, "incident not found")
        return pl(request).repo.get_incident(incident_id)

    @app.get("/model/metrics")
    def model_metrics():
        path = config.MODEL_DIR / "metrics.json"
        if not path.exists():
            raise HTTPException(404, "models/metrics.json not found; run scripts/train_models.py")
        return json.loads(path.read_text())

    return app


app = create_app()
