"""IncidentOps — Enterprise Incident Response Management Platform."""
import csv
import io
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Integer, String, Text, create_engine, desc
from sqlalchemy.orm import Session, declarative_base, sessionmaker

DB_URL = os.getenv("DATABASE_URL", "sqlite:///./incidentops.db")
engine = create_engine(DB_URL, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {}, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
Base = declarative_base()

SLA_HOURS = {"critical": 1, "high": 4, "medium": 24, "low": 72}


def utcnow():
    return datetime.now(timezone.utc)


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True)
    incident_code = Column(String(32), unique=True, nullable=False)
    title = Column(String(200), nullable=False)
    severity = Column(String(16), nullable=False, default="medium")
    status = Column(String(24), nullable=False, default="triage")  # triage, contained, recovery, closed
    assignee = Column(String(120), nullable=False, default="Unassigned")
    playbook = Column(String(80), nullable=False, default="General IR Playbook")
    containment_summary = Column(Text, default="", nullable=False)
    recovery_summary = Column(Text, default="", nullable=False)
    lessons_learned = Column(Text, default="", nullable=False)
    sla_due_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _seed(db: Session):
    if db.query(Incident).count() > 0:
        return
    now = utcnow()
    db.add_all([
        Incident(incident_code="INC-2026-001", title="Repeated SSH Failures on Bastion", severity="high", status="contained", assignee="SOC Lead", playbook="Brute Force Containment", containment_summary="Source IP blocked via simulation policy.", sla_due_at=now + timedelta(hours=3)),
        Incident(incident_code="INC-2026-002", title="Unsigned Binary Alert on Workstation", severity="critical", status="triage", assignee="IR Responder", playbook="Endpoint Isolation", sla_due_at=now + timedelta(minutes=45)),
    ])
    db.commit()


_s = SessionLocal()
try:
    _seed(_s)
finally:
    _s.close()

app = FastAPI(title="IncidentOps API", version="1.0.0")
UI_PATH = Path(__file__).parent / "ui.html"


class IncidentCreate(BaseModel):
    incident_code: str = Field(..., min_length=3, max_length=32)
    title: str = Field(..., min_length=3, max_length=200)
    severity: str = Field(..., pattern=r"^(critical|high|medium|low)$")
    assignee: str = "Unassigned"
    playbook: str = "General IR Playbook"


class IncidentUpdate(BaseModel):
    status: Optional[str] = Field(default=None, pattern=r"^(triage|contained|recovery|closed)$")
    assignee: Optional[str] = None
    containment_summary: Optional[str] = None
    recovery_summary: Optional[str] = None
    lessons_learned: Optional[str] = None


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return HTMLResponse(UI_PATH.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "IncidentOps", "version": "1.0.0"}


@app.get("/api/incidents")
def list_incidents(status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Incident)
    if status:
        q = q.filter(Incident.status == status)
    now = utcnow()
    rows = q.order_by(desc(Incident.created_at)).all()
    return [
        {
            "id": i.id, "incident_code": i.incident_code, "title": i.title,
            "severity": i.severity, "status": i.status, "assignee": i.assignee,
            "playbook": i.playbook, "containment_summary": i.containment_summary,
            "recovery_summary": i.recovery_summary, "lessons_learned": i.lessons_learned,
            "sla_due_at": i.sla_due_at.isoformat(),
            "sla_breached": i.status != "closed" and (i.sla_due_at if i.sla_due_at.tzinfo else i.sla_due_at.replace(tzinfo=timezone.utc)) < now,
        }
        for i in rows
    ]


@app.post("/api/incidents", status_code=201)
def create_incident(payload: IncidentCreate, db: Session = Depends(get_db)):
    if db.query(Incident).filter(Incident.incident_code == payload.incident_code).first():
        raise HTTPException(status_code=409, detail="Incident code exists")
    inc = Incident(**payload.model_dump(), sla_due_at=utcnow() + timedelta(hours=SLA_HOURS[payload.severity]))
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return {"id": inc.id, "incident_code": inc.incident_code}


@app.patch("/api/incidents/{inc_id}")
def update_incident(inc_id: int, payload: IncidentUpdate, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter(Incident.id == inc_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(inc, k, v)
    db.commit()
    return {"id": inc.id, "status": inc.status}


@app.get("/api/reports/incidents.csv", response_class=PlainTextResponse)
def export_csv(db: Session = Depends(get_db)):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["code", "title", "severity", "status", "assignee", "playbook", "sla_due_at"])
    for i in db.query(Incident).all():
        w.writerow([i.incident_code, i.title, i.severity, i.status, i.assignee, i.playbook, i.sla_due_at.isoformat()])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv")
