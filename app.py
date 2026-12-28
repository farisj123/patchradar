"""PatchRadar — device patch and security compliance. Copyright (c) 2026 Faris Ali Javed."""
import hashlib,hmac,json,os,re,secrets,sqlite3,time,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlparse
from patch_engine import assess
ROOT=Path(__file__).parent; DB=os.environ.get("DATABASE_PATH",str(ROOT/"patchradar.db"))
ADMIN={e.strip().lower() for e in os.environ.get("ADMIN_EMAILS","").split(",") if e.strip()}
def db():
 c=sqlite3.connect(DB);c.row_factory=sqlite3.Row;return c
def hashpw(p):
 s=secrets.token_hex(16);return s+"$"+hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),200000).hex()
def checkpw(p,h):
 try:s,x=h.split("$");return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),200000).hex(),x)
 except Exception:return False
def init():
 c=db();c.executescript("""
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,email TEXT UNIQUE,pass TEXT,role TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER,expires REAL);
 CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,owner INTEGER,hostname TEXT,owner_name TEXT,dept TEXT,os_name TEXT,days INTEGER,crit INTEGER,imp INTEGER,encryption INTEGER,antivirus INTEGER,firewall INTEGER,admin_user INTEGER,internet INTEGER,status TEXT,risk INTEGER,risk_level TEXT,compliant INTEGER,reasons TEXT,actions TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor TEXT,action TEXT,detail TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,user_id INTEGER,title TEXT,body TEXT,created REAL);
 CREATE TABLE IF NOT EXISTS resets(email TEXT,code TEXT,expires REAL);
 """)
 for name,email,pw,role in [("Demo User","demo@patchradar.app","DemoUser2026!","user"),("Demo IT Admin","admin@patchradar.app","DemoAdmin2026!","agent")]:
  if not c.execute("SELECT 1 FROM users WHERE email=?",(email,)).fetchone():
   c.execute("INSERT INTO users(name,email,pass,role,created) VALUES(?,?,?,?,?)",(name,email,hashpw(pw),role,time.time()))
 c.commit();c.close()
def audit(c,actor,action,detail):c.execute("INSERT INTO audit(actor,action,detail,created) VALUES(?,?,?,?)",(actor,action,detail,time.time()))
def notify(c,uid,title,body):c.execute("INSERT INTO notes(user_id,title,body,created) VALUES(?,?,?,?)",(uid,title,body,time.time()))
DEMO_RECIPIENTS={"demo@patchradar.app","admin@patchradar.app"}
RESERVED_DOMAINS={"example.com","example.net","example.org","patchradar.app"}
def is_demo_recipient(to):
 addr=(to or "").strip().lower();domain=addr.rsplit("@",1)[-1] if "@" in addr else ""
 return addr in DEMO_RECIPIENTS or domain in RESERVED_DOMAINS or domain.endswith((".example",".invalid",".localhost",".test"))
def email(to,subject,body):
 # Demo/test accounts have no real mailbox: never send to Brevo (it fails /
 # harms sender reputation). In-app notifications still record the update.
 if is_demo_recipient(to):return "skipped (demo account)"
 key=os.environ.get("BREVO_API_KEY");sender=os.environ.get("BREVO_SENDER_EMAIL")
 if not key or not sender:return "logged"
 try:
  req=urllib.request.Request("https://api.brevo.com/v3/smtp/email",data=json.dumps({"sender":{"email":sender,"name":"PatchRadar"},"to":[{"email":to}],"subject":subject,"textContent":body}).encode(),headers={"api-key":key,"Content-Type":"application/json"})
  urllib.request.urlopen(req,timeout=10);return "sent"
 except Exception:return "failed"
def truthy(v):return v is True or str(v).lower() in ("1","true","yes","on")
class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def sendj(self,obj,code=200,cookie=None):
  b=json.dumps(obj).encode();self.send_response(code);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)))
  if cookie:self.send_header("Set-Cookie",cookie)
  self.end_headers();self.wfile.write(b)
 def body(self):
  try:return json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))) or b"{}")
  except Exception:return {}
 def user(self):
  ck=SimpleCookie(self.headers.get("Cookie",""));t=ck.get("session")
  if not t:return None
  c=db();r=c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?",(t.value,time.time())).fetchone();c.close();return dict(r) if r else None
 def cookie(self,uid):
  t=secrets.token_urlsafe(32);c=db();c.execute("INSERT INTO sessions VALUES(?,?,?)",(t,uid,time.time()+30*86400));c.commit();c.close()
  return f"session={t}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"+("; Secure" if os.environ.get("SECURE_COOKIES") else "")
 def do_GET(self):
  p=urlparse(self.path).path
  if p in("/api/health","/health"):
   try:
    c=db();c.execute("SELECT 1").fetchone();c.close();db_ok=True
   except Exception:db_ok=False
   return self.sendj({"ok":db_ok,"status":"ok" if db_ok else "error","app":"PatchRadar","database":"sqlite" if db_ok else "unavailable","email_configured":bool(os.environ.get("BREVO_API_KEY") and os.environ.get("BREVO_SENDER_EMAIL"))},200 if db_ok else 503)
  if p=="/api/me":
   u=self.user();return self.sendj({"user":{k:u[k] for k in ("id","name","email","role")} if u else None})
  if p=="/api/stats":
   c=db();q=lambda s:c.execute(s).fetchone()[0]
   return self.sendj({"devices":q("SELECT COUNT(*) FROM devices"),"compliant":q("SELECT COUNT(*) FROM devices WHERE compliant=1 AND status!='Retired'"),"at_risk":q("SELECT COUNT(*) FROM devices WHERE risk>=50 AND status NOT IN ('Remediated','Retired')"),"open":q("SELECT COUNT(*) FROM devices WHERE status NOT IN ('Remediated','Retired')"),"users":q("SELECT COUNT(*) FROM users")})
  if p=="/api/devices":
   u=self.user()
   if not u:return self.sendj({"error":"Please sign in."},401)
   c=db();order="CASE status WHEN 'Needs remediation' THEN 0 WHEN 'In progress' THEN 1 WHEN 'Remediated' THEN 2 ELSE 3 END,risk DESC,id DESC"
   rows=c.execute(f"SELECT * FROM devices ORDER BY {order}").fetchall() if u["role"] in("agent","admin") else c.execute(f"SELECT * FROM devices WHERE owner=? ORDER BY {order}",(u["id"],)).fetchall()
   out=[]
   for r in rows:
    d=dict(r);d["reasons"]=json.loads(d["reasons"]);d["actions"]=json.loads(d["actions"]);out.append(d)
   return self.sendj({"devices":out})
  if p=="/api/audit":
   u=self.user()
   if not u:return self.sendj({"error":"Please sign in to view the audit trail."},401)
   if u["role"] not in("agent","admin"):return self.sendj({"error":"Audit trail is available to IT admin/agent users only."},403)
   c=db();return self.sendj({"audit":[dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 30")]})
  if p=="/api/notes":
   u=self.user()
   if not u:return self.sendj({"notes":[]})
   c=db();return self.sendj({"notes":[dict(r) for r in c.execute("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC LIMIT 20",(u["id"],))]})
  if p in("/","/signup","/signin","/forgot"):p="/index.html"
  f=ROOT/"static"/p.lstrip("/")
  if f.is_file() and ROOT in f.resolve().parents:
   b=f.read_bytes();ct={".html":"text/html",".css":"text/css",".js":"application/javascript",".svg":"image/svg+xml",".webmanifest":"application/manifest+json"}.get(f.suffix,"text/plain")
   self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b);return
  self.sendj({"error":"Not found"},404)
 def do_POST(self):
  p=urlparse(self.path).path;d=self.body();c=db()
  if p=="/api/signup":
   name,emailv,pw=(d.get("name") or "").strip(),(d.get("email") or "").strip().lower(),d.get("password") or ""
   if not name or not re.match(r"[^@\s]+@[^@\s]+\.[^@\s]+",emailv) or len(pw)<8:return self.sendj({"error":"Enter name, valid email and password (8+ characters)."},400)
   if c.execute("SELECT 1 FROM users WHERE email=?",(emailv,)).fetchone():return self.sendj({"error":"Already registered. Please sign in."},409)
   role="admin" if emailv in ADMIN else "user";cur=c.execute("INSERT INTO users(name,email,pass,role,created) VALUES(?,?,?,?,?)",(name,emailv,hashpw(pw),role,time.time()));c.commit()
   return self.sendj({"message":"Welcome to PatchRadar."},201,self.cookie(cur.lastrowid))
  if p=="/api/signin":
   emailv,pw=(d.get("email") or "").strip().lower(),d.get("password") or ""
   if not emailv or not pw:return self.sendj({"error":"Email and password are required."},400)
   r=c.execute("SELECT * FROM users WHERE email=?",(emailv,)).fetchone()
   if not r or not checkpw(pw,r["pass"]):return self.sendj({"error":"Invalid email or password."},401)
   return self.sendj({"message":f"Welcome back, {r['name']}"},200,self.cookie(r["id"]))
  if p=="/api/signout":return self.sendj({"message":"Signed out."},200,"session=; Path=/; Max-Age=0")
  if p=="/api/forgot":
   emailv=(d.get("email") or "").strip().lower()
   if not re.match(r"[^@\s]+@[^@\s]+\.[^@\s]+",emailv):return self.sendj({"error":"Please enter your registered email."},400)
   if c.execute("SELECT 1 FROM users WHERE email=?",(emailv,)).fetchone():
    code=f"{secrets.randbelow(900000)+100000}";c.execute("INSERT INTO resets VALUES(?,?,?)",(emailv,hashlib.sha256(code.encode()).hexdigest(),time.time()+900));c.commit();email(emailv,"PatchRadar reset code",f"Your PatchRadar reset code is {code}. It expires in 15 minutes.")
   return self.sendj({"message":"If that email is registered, a reset code has been sent."})
  if p=="/api/reset":
   emailv,code,pw=(d.get("email") or "").strip().lower(),d.get("code") or "",d.get("password") or ""
   if not emailv or not code or len(pw)<8:return self.sendj({"error":"Enter email, code and new password (8+ characters)."},400)
   r=c.execute("SELECT * FROM resets WHERE email=? AND code=? AND expires>? ORDER BY expires DESC",(emailv,hashlib.sha256(code.encode()).hexdigest(),time.time())).fetchone()
   if not r:return self.sendj({"error":"Invalid or expired code."},400)
   c.execute("UPDATE users SET pass=? WHERE email=?",(hashpw(pw),emailv));c.execute("DELETE FROM resets WHERE email=?",(emailv,));c.commit();return self.sendj({"message":"Password reset. Please sign in."})
  if p=="/api/assess":
   return self.sendj(assess(d.get("os_name",""),d.get("days",0),d.get("crit",0),d.get("imp",0),truthy(d.get("encryption",True)),truthy(d.get("antivirus",True)),truthy(d.get("firewall",True)),truthy(d.get("admin_user")),truthy(d.get("internet"))))
  u=self.user()
  if not u:return self.sendj({"error":"Please sign in."},401)
  if p=="/api/devices":
   host=(d.get("hostname") or "").strip();owner_name=(d.get("owner_name") or "").strip();dept=(d.get("dept") or "").strip();os_name=(d.get("os_name") or "").strip()
   if not host or not owner_name or not os_name:return self.sendj({"error":"Hostname, device owner and operating system are required."},400)
   if c.execute("SELECT 1 FROM devices WHERE lower(hostname)=lower(?) AND status NOT IN ('Remediated','Retired')",(host,)).fetchone():return self.sendj({"error":"This device already has an open compliance record."},409)
   a=assess(os_name,d.get("days",0),d.get("crit",0),d.get("imp",0),truthy(d.get("encryption",True)),truthy(d.get("antivirus",True)),truthy(d.get("firewall",True)),truthy(d.get("admin_user")),truthy(d.get("internet")))
   status="Compliant" if a["compliant"] else "Needs remediation"
   cur=c.execute("INSERT INTO devices(owner,hostname,owner_name,dept,os_name,days,crit,imp,encryption,antivirus,firewall,admin_user,internet,status,risk,risk_level,compliant,reasons,actions,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    (u["id"],host,owner_name,dept,os_name,int(d.get("days") or 0),int(d.get("crit") or 0),int(d.get("imp") or 0),int(truthy(d.get("encryption",True))),int(truthy(d.get("antivirus",True))),int(truthy(d.get("firewall",True))),int(truthy(d.get("admin_user"))),int(truthy(d.get("internet"))),status,a["risk"],a["risk_level"],int(a["compliant"]),json.dumps(a["reasons"]),json.dumps(a["actions"]),time.time()))
   audit(c,u["email"],"device_assessed",f"#{cur.lastrowid} {host} {a['risk_level']} {a['risk']}/100");notify(c,u["id"],f"Device #{cur.lastrowid} assessed",a["explanation"]);c.commit()
   return self.sendj({"id":cur.lastrowid,"assessment":a,"message":"Device assessed. Email update: "+email(u["email"],"PatchRadar device assessed",f"{host}: {a['explanation']}")},201)
  m=re.match(r"/api/devices/(\d+)/(start|remediate|retire)$",p)
  if m:
   if u["role"] not in("agent","admin"):return self.sendj({"error":"Only IT admin/agent can remediate devices."},403)
   rid,act=int(m.group(1)),m.group(2);r=c.execute("SELECT * FROM devices WHERE id=?",(rid,)).fetchone()
   if not r:return self.sendj({"error":"Not found"},404)
   allowed={"start":{"Needs remediation","Compliant"},"remediate":{"In progress","Needs remediation"},"retire":{"Needs remediation","In progress","Compliant"}}[act]
   if r["status"] not in allowed:return self.sendj({"error":f"Cannot {act} a device that is {r['status']}."},409)
   status={"start":"In progress","remediate":"Remediated","retire":"Retired"}[act]
   c.execute("UPDATE devices SET status=? WHERE id=?",(status,rid));audit(c,u["email"],act,f"#{rid} {r['hostname']}");notify(c,r["owner"],f"Device #{rid} {status}",r["hostname"]);c.commit()
   owner=c.execute("SELECT email FROM users WHERE id=?",(r["owner"],)).fetchone()
   if owner:email(owner["email"],f"PatchRadar device #{rid} {status}",f"{r['hostname']} — {status}")
   return self.sendj({"message":status})
  self.sendj({"error":"Not found"},404)
if __name__=="__main__":
 init();port=int(os.environ.get("PORT","8000"));print(f"PatchRadar on {port}");ThreadingHTTPServer(("0.0.0.0",port),H).serve_forever()
