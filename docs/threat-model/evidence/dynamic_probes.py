import os, io, re, time, tempfile, threading, json
import app as A
tmp = tempfile.mkdtemp()
A.app.config["DATABASE"]=os.path.join(tmp,"t.sqlite"); A.app.config["UPLOAD_FOLDER"]=os.path.join(tmp,"up"); os.makedirs(A.app.config["UPLOAD_FOLDER"])
print("default SECRET_KEY in use:", A.app.config["SECRET_KEY"], "| MAX_CONTENT_LENGTH:", A.app.config.get("MAX_CONTENT_LENGTH"))
for k in ("SESSION_COOKIE_SECURE","SESSION_COOKIE_HTTPONLY","SESSION_COOKIE_SAMESITE"): print(k, A.app.config.get(k))
def cl(u=None,p=None):
    c=A.app.test_client()
    if u: r=c.post("/login",data={"identity":u,"password":p}); assert r.status_code==302,(u,r.status_code)
    return c
# 1 profile role
m=cl("maya","MayaPass!2026")
r=m.post("/profile",data={"email":"maya@cyberrange.local","role":"admin"}); print("1 profile POST role=admin ->",r.status_code, "role now:", m.get("/api/me").get_json()["role"])
# 2 traversal
for p in ["/challenge-file/../../app.py","/challenge-file/..%2f..%2fapp.py","/challenge-file/%2e%2e/%2e%2e/app.py","/challenge-file//etc/passwd","/challenge-file/nonexistent.txt"]:
    print("2 traversal",p,"->",m.get(p).status_code)
# 3 upload
s=cl("sara","SaraPass!2026")
def up(name,data,title="t"):
    return s.post("/manage/new",data={"title":title,"category":"c","description":"d","points":"5","flag":"f","hint":"h","file":(io.BytesIO(data),name)},content_type="multipart/form-data")
print("3 .html ->",up("x.html",b"<script>").status_code, "| .php ->",up("x.php",b"x").status_code, "| no-ext ->",up("README",b"x").status_code, "| ../../evil.txt ->",up("../../evil.txt",b"hi").status_code, "| png w/ html content ->",up("a.png",b"<html><script>alert(1)</script>").status_code)
print("  11MB .txt ->",up("big.txt",b"A"*(11*1024*1024)).status_code, "| files stored:",os.listdir(A.app.config["UPLOAD_FOLDER"]))
fn=[f for f in os.listdir(A.app.config["UPLOAD_FOLDER"])][0]
r=m.get("/challenge-file/"+fn); print("  download ->",r.status_code, r.headers.get("Content-Disposition"), r.headers.get("Content-Type"), "X-Content-Type-Options:",r.headers.get("X-Content-Type-Options"))
# 4 CSRF
r=m.post("/profile",data={"email":"maya2@cyberrange.local"},headers={"Origin":"http://evil.example","Referer":"http://evil.example/"}); print("4 cross-origin POST /profile no token ->",r.status_code)
m.post("/profile",data={"email":"maya@cyberrange.local"})
# 5 cookie attrs
c=A.app.test_client(); r=c.post("/login",data={"identity":"omar","password":"OmarPass!2026"}); print("5 Set-Cookie:",r.headers.get("Set-Cookie"))
# 6 oracle
o=cl("omar","OmarPass!2026")
print("6 omar /api/team/1/activity",o.get("/api/team/1/activity").status_code,"/api/team/9999",o.get("/api/team/9999/activity").status_code,"| /team/1",o.get("/team/1").status_code,"/team/9999",o.get("/team/9999").status_code)
# 7 invite join
c2=A.app.test_client(); r=c2.post("/register",data={"username":"newbie1","email":"n@x.com","password":"longenough1"}); 
r=c2.post("/team/join",data={"team_id":"1","invite_code":"NULL-2026"}); print("7 new user joins team1 w/ known code ->",r.status_code,r.headers.get("Location"),"| activity:",c2.get("/api/team/1/activity").status_code,"| /team/1 shows invite code?", b"NULL-2026" in c2.get("/team/1").data)
# 8 timing
def t(u):
    c=A.app.test_client(); t0=time.perf_counter()
    for _ in range(5): c.post("/login",data={"identity":u,"password":"wrongpass!!"})
    return (time.perf_counter()-t0)/5
print("8 login avg s: existing=%.4f missing=%.4f"%(t("maya"),t("nosuchuser")))
# 9 concurrency
res=[]
def sub(i):
    cc=cl("maya","MayaPass!2026"); res.append(cc.post("/submit/2",data={"flag":"flag{metadata_matters}"}).status_code)
th=[threading.Thread(target=sub,args=(i,)) for i in range(8)]; [x.start() for x in th]; [x.join() for x in th]
with A.app.app_context():
    cn=A.db(); print("9 concurrent 8x submit -> codes",sorted(res),"solves rows:",cn.execute("SELECT COUNT(*),SUM(points_awarded) FROM solves WHERE team_id=1 AND challenge_id=2").fetchone()[:], "submissions:",cn.execute("SELECT COUNT(*) FROM submissions WHERE team_id=1 AND challenge_id=2").fetchone()[0])
# 10 empty flag / negative points
s.post("/manage/new",data={"title":"empty","category":"c","description":"d","points":"-500","hint":"h"})
with A.app.app_context(): cid=A.db().execute("SELECT id FROM challenges WHERE title='empty'").fetchone()[0]
r=o.post("/submit/%d"%cid,data={"flag":""}); 
with A.app.app_context(): print("10 blank-flag challenge id",cid,"solve by omar team:",A.db().execute("SELECT points_awarded FROM solves WHERE challenge_id=?",(cid,)).fetchall() and [tuple(x) for x in A.db().execute("SELECT team_id,points_awarded FROM solves WHERE challenge_id=?",(cid,))])
# 11 logout replay
c3=A.app.test_client(); c3.post("/login",data={"identity":"maya","password":"MayaPass!2026"})
ck=c3.get_cookie("session").value; c3.get("/logout"); 
c4=A.app.test_client(); c4.set_cookie("session",ck); print("11 replay cookie after logout -> /api/me",c4.get("/api/me").status_code)
# 12 forged cookie with default key
ser=A.app.session_interface.get_signing_serializer(A.app); forged=ser.dumps({"user_id":1,"role":"admin"})
c5=A.app.test_client(); c5.set_cookie("session",forged); print("12 forged admin cookie -> /manage",c5.get("/manage").status_code, "/api/me",c5.get("/api/me").get_json())
# 13 SSTI/XSS spots not in suite
s.post("/manage/new",data={"title":"{{7*7}}<b>x</b>","category":"{{7*7}}","description":"{{config}}","points":"1","flag":"z","hint":"{{7*7}}"})
b=s.get("/manage").get_data(as_text=True); print("13 /manage literal braces:", "{{7*7}}" in b, "| evaluated 49:", ">49<" in b or " 49 " in b, "| raw <b>:", "<b>x</b>" in b)
r=m.post("/profile",data={"email":"{{7*7}}@a.com"}); pb=m.get("/profile").get_data(as_text=True); print("  profile email {{7*7}}@a.com stored literal:", "{{7*7}}@a.com" in pb)
m.post("/profile",data={"email":"maya@cyberrange.local"})
b=m.get("/search",query_string={"q":'" onfocus="alert(1)'}).get_data(as_text=True); print("  search attr-break escaped:", '&#34; onfocus' in b, "| raw quote break:", 'value="" onfocus' in b)
# 14 LIKE wildcards
print("14 search q='%' results:", len(re.findall(r"/challenge/\d+", m.get("/search",query_string={"q":"%"}).get_data(as_text=True))), "q='_':", len(re.findall(r"/challenge/\d+", m.get("/search",query_string={"q":"_"}).get_data(as_text=True))), "q='' :", len(re.findall(r"/challenge/\d+", m.get("/search",query_string={"q":""}).get_data(as_text=True))), "len>100:", m.get("/search",query_string={"q":"a"*101}).status_code)
# 15 enum
print("15 register duplicate msg:", b"already registered" in A.app.test_client().post("/register",data={"username":"maya","email":"zz@x.com","password":"longenough1"},follow_redirects=True).data)
# 16 large body
big=m.post("/submit/1",data={"flag":"A"*(20*1024*1024)}); print("16 20MB flag POST ->",big.status_code)
# 17 admin team access + roles
a=cl("admin","AdminPass!2026"); print("17 admin /api/team/2/activity",a.get("/api/team/2/activity").status_code,"| maya /manage",m.get("/manage").status_code,"| omar /manage/announcement",o.post("/manage/announcement",data={"title":"a","body":"b"}).status_code)
# 18 unauth
an=A.app.test_client(); print("18 anon:",{p:an.get(p).status_code for p in ["/dashboard","/api/me","/api/challenge/1","/api/team/1/activity","/challenge-file/x","/manage","/search"]})
print("19 headers on /dashboard:", {k:v for k,v in m.get("/dashboard").headers.items() if k.lower() in ("x-frame-options","content-security-policy","x-content-type-options","strict-transport-security","referrer-policy")})
