import os, sys, time, getpass, calendar, secrets
from datetime import date, datetime, timedelta, timezone
from typing import Literal
import bcrypt, jwt
from fastapi import FastAPI, HTTPException, Depends, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, ForeignKey, select, or_
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session

engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///gym.db"))
SECRET = os.getenv("SECRET_KEY") or secrets.token_hex(32)
SECURE = os.getenv("COOKIE_SECURE", "true") == "true"

class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    email: Mapped[str] = mapped_column(unique=True)
    phone: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]
    role: Mapped[str] = mapped_column(default="user")
    whatsapp_consent: Mapped[bool] = mapped_column(default=False)
class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    months: Mapped[int]; start: Mapped[date]; expiry: Mapped[date]; amount: Mapped[float]
    method: Mapped[str | None]; txn: Mapped[str | None] = mapped_column(unique=True)
    paid_at: Mapped[datetime | None]
class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(primary_key=True); value: Mapped[str]
class Audit(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    admin_id: Mapped[int]; action: Mapped[str]
    at: Mapped[datetime] = mapped_column(default=lambda: datetime.now(timezone.utc))
Base.metadata.create_all(engine)

def add_months(d, n):
    y, m = divmod(d.month - 1 + n, 12)
    y, m = d.year + y, m + 1
    return date(y, m, min(d.day, calendar.monthrange(y, m)[1]))

def today():  # gym's local date (IST)
    return datetime.now(timezone(timedelta(hours=5, minutes=30))).date()

def status(m):
    if not m.paid_at: return "Pending Payment"
    left = (m.expiry - today()).days
    return "Expired" if left < 0 else "Expiring Soon" if left <= 7 else "Active"

def hash_pw(p): return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()
def db():
    with Session(engine) as s: yield s
def current(request: Request, s: Session = Depends(db)):
    try: uid = jwt.decode(request.cookies.get("session", ""), SECRET, algorithms=["HS256"])["sub"]
    except jwt.PyJWTError: raise HTTPException(401, "Please sign in")
    u = s.get(User, int(uid))
    if not u: raise HTTPException(401, "Please sign in")
    return u
def admin(u: User = Depends(current)):
    if u.role != "admin": raise HTTPException(403, "Unauthorized access")
    return u

def card(s, u):
    rows = s.scalars(select(Membership).where(Membership.user_id == u.id).order_by(Membership.start.desc())).all()
    t = today()
    live = [m for m in rows if m.paid_at and m.start <= t <= m.expiry]
    m = (live or rows or [None])[0]
    item = lambda m: {"id": m.id, "months": m.months, "start": m.start, "expiry": m.expiry, "amount": m.amount,
                      "method": m.method, "txn": m.txn, "status": status(m), "days": max((m.expiry - t).days, 0)}
    return {"id": u.id, "name": u.name, "email": u.email, "phone": u.phone, "consent": u.whatsapp_consent,
            "current": item(m) if m else None, "history": [item(x) for x in rows]}

app = FastAPI()
fails = {}
class Login(BaseModel): login: str; password: str
class Plan(BaseModel):
    months: Literal[1, 3, 6, 12]; start: date; amount: float = Field(gt=0)
class NewMember(Plan):
    name: str = Field(min_length=2)
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    phone: str = Field(pattern=r"^\+[1-9]\d{7,14}$")
    password: str = Field(min_length=10, max_length=72)
    consent: bool = False
class Pay(BaseModel):
    method: str = Field(min_length=2); txn: str = Field(min_length=3)
class Link(BaseModel): url: str = Field(pattern=r"^https://\S+$")

@app.post("/api/login")
def login(b: Login, req: Request, res: Response, s: Session = Depends(db)):
    ip, now = req.client.host, time.time()
    fails[ip] = [t for t in fails.get(ip, []) if now - t < 900]
    if len(fails[ip]) >= 5: raise HTTPException(429, "Too many attempts. Try again in 15 minutes")
    key = b.login.strip().lower()
    u = s.scalar(select(User).where(or_(User.email == key, User.phone == key)))
    if not u or not bcrypt.checkpw(b.password.encode()[:72], u.password_hash.encode()):
        fails[ip].append(now); raise HTTPException(401, "Wrong login or password")
    tok = jwt.encode({"sub": str(u.id), "exp": datetime.now(timezone.utc) + timedelta(hours=8)}, SECRET, "HS256")
    res.set_cookie("session", tok, httponly=True, samesite="strict", secure=SECURE, max_age=28800)
    return {"role": u.role}
@app.post("/api/logout")
def logout(res: Response): res.delete_cookie("session"); return {}
@app.get("/api/me")
def me(u: User = Depends(current), s: Session = Depends(db)): return {**card(s, u), "role": u.role}
@app.get("/api/qr")
def qr(u: User = Depends(current), s: Session = Depends(db)):
    x = s.get(Setting, "form_url")
    return {"url": x.value if x else "https://get-qr.com/9T7gVG"}
@app.put("/api/admin/qr")
def set_qr(b: Link, a: User = Depends(admin), s: Session = Depends(db)):
    s.merge(Setting(key="form_url", value=b.url)); s.add(Audit(admin_id=a.id, action=f"register link: {b.url}")); s.commit(); return {}
@app.get("/api/admin/members")
def members(a: User = Depends(admin), s: Session = Depends(db)):
    return [card(s, u) for u in s.scalars(select(User).where(User.role == "user"))]
def plan(uid, b):
    return Membership(user_id=uid, months=b.months, start=b.start, expiry=add_months(b.start, b.months), amount=b.amount)
@app.post("/api/admin/members")
def create(b: NewMember, a: User = Depends(admin), s: Session = Depends(db)):
    email = b.email.lower()
    if s.scalar(select(User).where(or_(User.email == email, User.phone == b.phone))):
        raise HTTPException(409, "A member with this email or phone already exists")
    u = User(name=b.name, email=email, phone=b.phone, password_hash=hash_pw(b.password), whatsapp_consent=b.consent)
    s.add(u); s.flush(); s.add(plan(u.id, b)); s.add(Audit(admin_id=a.id, action=f"created member {u.id}")); s.commit()
    return {"id": u.id}
@app.post("/api/admin/members/{uid}/renew")
def renew(uid: int, b: Plan, a: User = Depends(admin), s: Session = Depends(db)):
    if not s.get(User, uid): raise HTTPException(404, "Member not found")
    s.add(plan(uid, b)); s.add(Audit(admin_id=a.id, action=f"renewed member {uid}")); s.commit(); return {}
@app.post("/api/admin/payments/{mid}/confirm")
def confirm(mid: int, b: Pay, a: User = Depends(admin), s: Session = Depends(db)):
    m = s.get(Membership, mid)
    if not m or m.paid_at: raise HTTPException(409, "No pending payment found")
    if s.scalar(select(Membership).where(Membership.txn == b.txn)): raise HTTPException(409, "Transaction ID already used")
    m.method, m.txn, m.paid_at = b.method, b.txn, datetime.now(timezone.utc)
    s.add(Audit(admin_id=a.id, action=f"confirmed payment {mid}")); s.commit(); return {}

app.mount("/static", StaticFiles(directory="static"))
@app.get("/")
@app.get("/user/dashboard")
@app.get("/admin/dashboard")
def page(): return FileResponse("static/index.html")

if __name__ == "__main__" and sys.argv[1:2] == ["create-admin"]:
    with Session(engine) as s:
        email, phone = input("Email: ").lower(), input("Phone (+91...): ")
        pw = getpass.getpass("Password (10+ characters): ")
        if len(pw) < 10: sys.exit("Password too short")
        s.add(User(name="Admin", email=email, phone=phone, password_hash=hash_pw(pw), role="admin")); s.commit()
