"""REST-API: Bereitschaft – Alarme bestätigen/erledigen, wer Dienst hat, Plan, Vertretungen und Einstellungen."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import oncall
from .db import Database, has_role
from .deps import api_role, api_user, get_db

router = APIRouter(prefix="/api/v1", tags=["oncall"])


def _handler(db: Database, request: Request) -> None:
    me = api_user(request)
    if not oncall.may_handle(db, me["username"], me["role"]):
        raise HTTPException(status_code=403, detail="Bestätigen und Erledigen dürfen Operatoren und Mitglieder des "
                                                    "Bereitschaftsplans")


@router.get("/oncall")
def get_oncall(request: Request, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Wer gerade Dienst hat (``now``: Person, bis wann, Vertretung), die nächsten Schichten, Vertretungen, Zahl der
    offenen Alarme und die Einstellungen (ntfy-Themen nur für Admins). ``can_handle``: darf der Aufrufer bestätigen."""
    cfg = oncall.config(db)
    me = api_user(request)
    w = oncall.who(db, cfg=cfg)
    return {"enabled": cfg["enabled"],
            "now": {"user": w["user"], "until": w["until"], "backup": w["backup"],
                    "override": bool(w["override"]), "rotation_user": w["rotation_user"]},
            "shifts": oncall.shifts(db, cfg=cfg), "overrides": oncall.overrides(db),
            "open_alerts": oncall.open_count(db), "can_handle": oncall.may_handle(db, user, me["role"]),
            "targets": oncall.TARGETS, "settings": oncall.public_config(cfg, has_role(me.get("role"), "admin"))}


class OnCallSettings(BaseModel):
    enabled: bool | None = None
    members: list[str] | None = Field(None, description="Rotation in dieser Reihenfolge (Benutzernamen)")
    period: str | None = Field(None, description="week | day")
    handover_day: int | None = Field(None, description="0 = Montag … 6 = Sonntag (bei week)")
    handover_time: str | None = Field(None, description="HH:MM, Zeitzone des Servers")
    anchor: str | None = Field(None, description="JJJJ-MM-TT: ab diesem Dienstwechsel hat die erste Person Dienst")
    steps: list[dict] | None = Field(None, description='[{"after": 0, "to": "oncall"}, …]; to: oncall | backup | '
                                                         'team | members | admins | user:<name>')
    repeat: int | None = Field(None, description="Erinnerung alle n Minuten, 0 = aus")
    kinds: list[str] | None = Field(None, description="Ereignisse, die ein Alarm werden; leer = alle kritischen")
    client_kinds: list[str] | None = Field(None, description="eigene Auswahl für Clients (Notebooks, PCs); null = wie für "
                                                              "Server, [] = Clients lösen keinen Alarm aus")
    contacts: dict | None = Field(None, description='{"anna": {"ntfy": "https://ntfy.sh/thema"}}')


@router.put("/oncall")
def put_oncall(body: OnCallSettings, user: str = Depends(api_role("admin")), db: Database = Depends(get_db)):
    """Bereitschaft einrichten (nur angegebene Felder ändern sich)."""
    try:
        data = body.model_dump(exclude_none=True)
        if "client_kinds" in body.model_fields_set:              # null heißt hier „wie für Server“
            data["client_kinds"] = body.client_kinds
        cfg = oncall.save_config(db, data, user)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return oncall.public_config(cfg, True)


class OverrideIn(BaseModel):
    username: str
    starts_at: int = Field(description="Unix-Sekunden")
    ends_at: int = Field(description="Unix-Sekunden")
    note: str = ""


@router.post("/oncall/overrides")
def add_override(request: Request, body: OverrideIn, user: str = Depends(api_role("viewer")),
                 db: Database = Depends(get_db)):
    """Vertretung eintragen (Operatoren und Mitglieder des Plans)."""
    _handler(db, request)
    try:
        oid = oncall.add_override(db, body.username, body.starts_at, body.ends_at, body.note.strip(), user)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    return db.one("SELECT * FROM oncall_overrides WHERE id = ?", (oid,))


@router.delete("/oncall/overrides/{oid}")
def delete_override(oid: int, request: Request, user: str = Depends(api_role("viewer")),
                    db: Database = Depends(get_db)):
    """Vertretung löschen: Admins, wer sie eingetragen hat, oder die vertretende Person."""
    row = db.one("SELECT * FROM oncall_overrides WHERE id = ?", (oid,))
    if not row:
        raise HTTPException(status_code=404, detail="Vertretung nicht gefunden")
    me = api_user(request)
    if not (has_role(me.get("role"), "admin") or user in (row["created_by"], row["username"])):
        raise HTTPException(status_code=403, detail="Nur eigene Vertretungen (oder als Admin) löschen")
    oncall.delete_override(db, oid, user)
    return {"ok": True}


@router.get("/alerts")
def get_alerts(status: str = "active", limit: int = 100, user: str = Depends(api_role("viewer")),
               db: Database = Depends(get_db)):
    """Alarme: ``status`` = active (offen und bestätigt) | open | acked | resolved | all."""
    try:
        return oncall.list_alerts(db, status, limit)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.get("/alerts/{aid}")
def get_alert(aid: int, user: str = Depends(api_role("viewer")), db: Database = Depends(get_db)):
    """Ein Alarm mit Ablauf (``log``: ausgelöst, gerufen, bestätigt, erledigt)."""
    a = oncall.get_alert(db, aid)
    if not a:
        raise HTTPException(status_code=404, detail="Alarm nicht gefunden")
    return a


@router.post("/alerts/{aid}/ack")
def ack_alert(request: Request, aid: int, user: str = Depends(api_role("viewer")),
              db: Database = Depends(get_db)):
    """Bestätigen („ich kümmere mich“): keine weitere Eskalation; die anderen Gerufenen erfahren, wer übernommen hat."""
    _handler(db, request)
    try:
        return oncall.ack(db, aid, user)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


class ResolveIn(BaseModel):
    note: str = Field("", description="Was war los? (optional)")


@router.post("/alerts/{aid}/resolve")
def resolve_alert(request: Request, aid: int, body: ResolveIn | None = None, user: str = Depends(api_role("viewer")),
                  db: Database = Depends(get_db)):
    """Als erledigt schließen (auch ohne vorheriges Bestätigen)."""
    _handler(db, request)
    try:
        return oncall.resolve(db, aid, user, ((body.note if body else "") or "").strip())
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
