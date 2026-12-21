"""New scope: exact route guards, configuration, plans, work orders, scan and links."""
import pytest
from contextlib import closing
from backend.database.db import db
from backend.database.migrations import migrate
from backend.database.transactions import write_transaction
from backend.database.maintenance_schema_v5 import verify_maintenance_schema
from backend.database.provider import sqlite3
from backend.operations.maintenance_matching import match_key, relative_filename
from backend.operations import maintenance_api
from backend.authentication.auth import sessions

BASE="/api/operations/"

@pytest.fixture
def available(api_client,monkeypatch):
    database=api_client["database"]
    with closing(db(database)) as c:
        migrate(c,target_version=5,unified=True)
    monkeypatch.setattr(maintenance_api,"db",lambda:db(database))
    return api_client

def login(api,name):
    response=api["client"].post("/api/login",json={"name":name,"password":api["password"]})
    assert response.status_code==200, response.text
    return api["client"].cookies.get("session")

def post(api,resource,payload,expected=201):
    response=api["client"].post(BASE+resource,json=payload)
    assert response.status_code==expected,(resource,response.status_code,response.text)
    return response.json()

@pytest.mark.parametrize("name",["testviewer","testlimited",None])
@pytest.mark.parametrize("method,path",maintenance_api.ROUTE_KEYS)
def test_maintenance_route_denies_nonadmin(available,name,method,path):
    if name:
        login(available,name)
    response=available["client"].request(method,path,**({"json":{}} if method=="POST" else {}))
    assert response.status_code==(403 if name else 401)

def test_workflow(available):
    token=login(available,"testadmin")
    config=post(available,"maintenance_configurations",{"aircraft_key":"SCOPE-TEST","properties":[["prodattr","platform",["TEST"]]]})
    second=post(available,"maintenance_configurations",{"aircraft_key":"SCOPE-TEST","properties":[]})
    assert second["version"]==config["version"]+1
    plan=post(available,"maintenance_plans",{"configuration_id":config["id"],"title":"Inspection","due_date":"2027-01-01"})
    other=post(available,"maintenance_plans",{"configuration_id":second["id"],"title":"Other","due_date":"2027-01-01"})
    with closing(db(available["database"])) as c:
        with write_transaction(c):
            user=c.execute("SELECT user_id FROM users WHERE name='testadmin'").fetchone()[0]
            c.execute("INSERT INTO ax_materials(id,part_number,name,unit,created_by) VALUES(?,?,?,?,?)",("testmaterial","SCOPE-PART","Part","EA",user))
            c.execute("INSERT INTO ax_components(id,material_id,serial_number) VALUES(?,?,?)",("testcomponent","testmaterial","SCOPE-SERIAL"))
            seq=c.execute("SELECT COALESCE(MAX(event_sequence),0)+1 FROM ax_component_installations").fetchone()[0]
            c.execute("INSERT INTO ax_component_installations(id,event_sequence,component_id,configuration_id,event_type,actor_id) VALUES(?,?,?,?,?,?)",("testinstall",seq,"testcomponent",config["id"],"INSTALL",user))
            identity=c.execute("SELECT COALESCE(MAX(record_id),0)+1 FROM record_identity_registry").fetchone()[0]
            c.execute("INSERT INTO records(id,code,title,kind,restricted) VALUES(?,?,?,?,?)",(identity,"SCOPEQT","Scope","topic",0))
            c.execute("INSERT INTO records(id,code,title,kind,restricted,filename,stored) VALUES(?,?,?,?,?,?,?)",(identity+1,"SCOPEQT","Inspection document","document",0,"WO-17__report.pdf","scope-fixture.pdf"))
    fields={"plan_id":other["id"],"component_id":"testcomponent","code":"WO-17","classification":"Inspection","title":"Inspect"}
    post(available,"work_orders",fields,409)
    fields["plan_id"]=plan["id"]
    order=post(available,"work_orders",fields)
    post(available,"work_orders",fields,409)
    post(available,"directory_scan",{"files":["../secret.pdf"]},422)
    result=post(available,"directory_scan",{"files":["selected/WO-17__report.pdf","selected/not-matched.pdf"]},200)
    assert result["items"][0]["record_id"]==identity+1
    assert result["items"][0]["work_order_id"]==order["id"]
    assert result["items"][1]["status"]=="UNMATCHED"
    post(available,"work_order_documents",{"work_order_id":order["id"],"record_id":identity},409)
    post(available,"work_order_documents",{"work_order_id":order["id"],"record_id":identity+1})
    post(available,"work_order_documents",{"work_order_id":order["id"],"record_id":identity+1},409)
    post(available,"work_order_completions",{"work_order_id":order["id"]})
    post(available,"work_order_completions",{"work_order_id":order["id"]},409)
    orders=available["client"].get(BASE+"work_orders").json()["items"]
    assert any(item["id"]==order["id"] and item["status"]=="COMPLETED" for item in orders)
    with closing(db(available["database"])) as c:
        with write_transaction(c):
            verify_maintenance_schema(c)
            assert not c.execute("PRAGMA foreign_key_check").fetchall()
            with pytest.raises(sqlite3.IntegrityError):
                c.execute("DELETE FROM ax_work_orders WHERE id=?",(order["id"],))
        # Validate repeat migration of existing V5 rows.
        migrate(c,target_version=5,unified=True)
        assert c.execute("SELECT COUNT(*) FROM ax_work_orders WHERE id=?",(order["id"],)).fetchone()[0]==1
    audit=available["client"].get("/api/audit/integrity")
    assert audit.status_code==200 and audit.json()["status"]=="verified"
    sessions.revoke(token)
    assert available["client"].get(BASE+"work_orders").status_code==401

@pytest.mark.parametrize("path",["../secret.pdf","/etc/passwd","C:/secret.pdf","test\\file.pdf","test//file.pdf","test/../file.pdf"])
def test_no_absolute_or_traversal_paths(path):
    with pytest.raises(ValueError):
        relative_filename(path)

def test_matching_exact_stem_or_delimiter():
    assert match_key("share/WO-17__report.pdf")=="WO-17"
    assert match_key("share/WO-170.pdf")=="WO-170"
    assert match_key("share/WO-17.exe") is None
    assert match_key("share/WO-17extra.pdf")=="WO-17EXTRA"
