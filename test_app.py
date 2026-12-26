import os; os.environ.update(DATABASE_URL="sqlite:///test.db", COOKIE_SECURE="false")
if os.path.exists("test.db"): os.remove("test.db")
from datetime import date
from fastapi.testclient import TestClient
from app import *

def test_expiry():
    assert add_months(date(2027,1,1),3) == date(2027,4,1)
    assert add_months(date(2027,1,31),1) == date(2027,2,28)
    assert add_months(date(2028,1,31),1) == date(2028,2,29)
    assert add_months(date(2027,12,15),12) == date(2028,12,15)

def test_roles_and_payment():
    with Session(engine) as s:
        s.add(User(name="A",email="a@x.in",phone="+919000000001",password_hash=hash_pw("adminpass123"),role="admin")); s.commit()
    a, u = TestClient(app), TestClient(app)
    assert a.post("/api/login",json={"login":"a@x.in","password":"adminpass123"}).status_code == 200
    body = dict(name="Ravi",email="r@x.in",phone="+919000000002",password="memberpass123",months=3,start=str(today()),amount=2500)
    assert a.post("/api/admin/members",json=body).status_code == 200
    assert a.post("/api/admin/members",json=body).status_code == 409
    assert u.post("/api/login",json={"login":"+919000000002","password":"memberpass123"}).status_code == 200
    assert u.get("/api/admin/members").status_code == 403
    me = u.get("/api/me").json()
    assert me["current"]["status"] == "Pending Payment"
    mid = me["current"]["id"]
    assert u.post(f"/api/admin/payments/{mid}/confirm",json={"method":"UPI","txn":"T100"}).status_code == 403
    assert a.post(f"/api/admin/payments/{mid}/confirm",json={"method":"UPI","txn":"T100"}).status_code == 200
    assert u.get("/api/me").json()["current"]["status"] == "Active"
