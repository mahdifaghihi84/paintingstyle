import os, json, base64, secrets, hashlib, hmac, time, sqlite3, mimetypes
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT=Path(__file__).resolve().parent
STATIC=ROOT/"static"; UPLOADS=ROOT/"uploads"
STATIC.mkdir(exist_ok=True); UPLOADS.mkdir(exist_ok=True)
DB=Path(os.getenv("DATA_DIR", str(ROOT)))/"data.sqlite3"
DB.parent.mkdir(parents=True, exist_ok=True)
SECRET=os.getenv("APP_SECRET","").strip()
if len(SECRET)<32:
    SECRET=secrets.token_urlsafe(48)
    print("WARNING: APP_SECRET is not configured. Set a persistent APP_SECRET before production.")
TOKEN_TTL=60*60*24*7
app=FastAPI(title="Painting Management API", docs_url="/api/docs")
app.mount("/uploads",StaticFiles(directory=UPLOADS),name="uploads")
app.mount("/static",StaticFiles(directory=STATIC),name="static")

def conn():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute("PRAGMA foreign_keys=ON"); return c
def now(): return datetime.now(timezone.utc).isoformat()
def hash_password(pw,salt=None):
    salt=salt or secrets.token_bytes(16)
    digest=hashlib.pbkdf2_hmac("sha256",pw.encode(),salt,310000)
    return salt.hex()+":"+digest.hex()
def verify_password(pw,stored):
    try:
        s,d=stored.split(":"); return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(s),310000).hex(),d)
    except Exception:return False
def init_db():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','worker')),phone TEXT DEFAULT '',color TEXT DEFAULT '#7547ff',created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY AUTOINCREMENT,worker_id INTEGER NOT NULL REFERENCES users(id),note TEXT DEFAULT '',gps_start TEXT,gps_end TEXT,time_start TEXT NOT NULL,time_end TEXT,duration INTEGER,status TEXT NOT NULL DEFAULT 'active',photo_before TEXT,photo_after TEXT);
        CREATE INDEX IF NOT EXISTS idx_projects_worker ON projects(worker_id);
        CREATE INDEX IF NOT EXISTS idx_projects_status ON projects(status);
        """)
        if c.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]==0:
            username=os.getenv("ADMIN_USERNAME","admin")
            password=os.getenv("ADMIN_PASSWORD","")
            if len(password)<12:
                password=secrets.token_urlsafe(18)
                print(f"INITIAL ADMIN PASSWORD (save it now): {password}")
            c.execute("INSERT INTO users(username,password_hash,name,role,phone,color,created_at) VALUES(?,?,?,?,?,?,?)",
                      (username,hash_password(password),os.getenv("ADMIN_NAME","مدیر سیستم"),"admin","","#7547ff",now()))
init_db()

def token_make(user):
    payload={"uid":user["id"],"exp":int(time.time())+TOKEN_TTL,"nonce":secrets.token_hex(8)}
    raw=base64.urlsafe_b64encode(json.dumps(payload,separators=(",",":")).encode()).decode().rstrip("=")
    sig=hmac.new(SECRET.encode(),raw.encode(),hashlib.sha256).hexdigest()
    return raw+"."+sig
def current_user(authorization: Optional[str]=Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"ابتدا وارد سامانه شوید")
    try:
        raw,sig=authorization[7:].split(".",1)
        expected=hmac.new(SECRET.encode(),raw.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError()
        payload=json.loads(base64.urlsafe_b64decode(raw+"="*((4-len(raw)%4)%4)))
        if payload["exp"]<time.time(): raise ValueError()
        with conn() as c: row=c.execute("SELECT * FROM users WHERE id=?",(payload["uid"],)).fetchone()
        if not row: raise ValueError()
        return dict(row)
    except Exception: raise HTTPException(401,"نشست نامعتبر یا منقضی شده است")
def require_admin(user=Depends(current_user)):
    if user["role"]!="admin": raise HTTPException(403,"دسترسی مدیر لازم است")
    return user
def save_image(data, prefix):
    if not data: return None
    if not isinstance(data,str) or not data.startswith("data:image/"): raise HTTPException(400,"فرمت تصویر نامعتبر است")
    try:
        header,b64=data.split(",",1); mime=header[5:].split(";")[0]
        ext={"image/jpeg":"jpg","image/png":"png","image/webp":"webp"}.get(mime)
        if not ext: raise ValueError()
        raw=base64.b64decode(b64,validate=True)
    except Exception: raise HTTPException(400,"تصویر باید JPG، PNG یا WebP باشد")
    if len(raw)>8*1024*1024: raise HTTPException(413,"حجم هر عکس حداکثر ۸ مگابایت است")
    name=f"{prefix}_{secrets.token_hex(16)}.{ext}"
    (UPLOADS/name).write_bytes(raw)
    return "/uploads/"+name
def user_public(r):
    return {"id":r["id"],"username":r["username"],"name":r["name"],"role":r["role"],"phone":r["phone"],"color":r["color"]}
def project_public(r):
    return {"id":r["id"],"workerId":r["worker_id"],"workerName":r["worker_name"],"note":r["note"],"gpsStart":json.loads(r["gps_start"]) if r["gps_start"] else None,"gpsEnd":json.loads(r["gps_end"]) if r["gps_end"] else None,"timeStart":r["time_start"],"timeEnd":r["time_end"],"duration":r["duration"],"status":r["status"],"photoBefore":r["photo_before"],"photoAfter":r["photo_after"]}
def all_projects():
    with conn() as c:
        rows=c.execute("SELECT p.*,u.name worker_name FROM projects p JOIN users u ON u.id=p.worker_id ORDER BY p.time_start DESC").fetchall()
    return [project_public(r) for r in rows]
class Login(BaseModel):
    username:str; password:str; role:str
class WorkerIn(BaseModel):
    username:str=Field(min_length=3,max_length=40,pattern=r"^[a-zA-Z0-9_.-]+$")
    password:str=Field(min_length=10,max_length=200)
    name:str=Field(min_length=2,max_length=100)
    phone:str=""
class StartIn(BaseModel):
    note:str=""; gpsStart:dict; photoBefore:str
class FinishIn(BaseModel):
    gpsEnd:Optional[dict]=None; photoAfter:str

@app.get("/")
def home(): return FileResponse(STATIC/"index.html")
@app.post("/api/login")
def login(data:Login):
    with conn() as c: row=c.execute("SELECT * FROM users WHERE username=? AND role=?",(data.username,data.role)).fetchone()
    if not row or not verify_password(data.password,row["password_hash"]): raise HTTPException(401,"نام کاربری یا رمز عبور اشتباه است")
    return {"token":token_make(dict(row)),"user":user_public(row)}
@app.post("/api/logout")
def logout(user=Depends(current_user)): return {"ok":True}
@app.get("/api/bootstrap")
def bootstrap(user=Depends(current_user)):
    if user["role"]=="admin":
        with conn() as c:
            users=[user_public(r) for r in c.execute("SELECT * FROM users WHERE role='worker' ORDER BY id").fetchall()]
        return {"users":[user_public(user)],"workers":users,"projects":all_projects()}
    own=[p for p in all_projects() if p["workerId"]==user["id"]]
    return {"users":[user_public(user)],"workers":[],"projects":own}
@app.post("/api/workers")
def add_worker(data:WorkerIn,admin=Depends(require_admin)):
    with conn() as c:
        if c.execute("SELECT 1 FROM users WHERE username=?",(data.username,)).fetchone(): raise HTTPException(409,"این نام کاربری قبلاً ثبت شده است")
        colors=["#5b8ff9","#3ecf8e","#f7a94f","#f75c5c","#8b5cf6","#ec4899"]
        count=c.execute("SELECT COUNT(*) FROM users WHERE role='worker'").fetchone()[0]
        cur=c.execute("INSERT INTO users(username,password_hash,name,role,phone,color,created_at) VALUES(?,?,?,?,?,?,?)",(data.username,hash_password(data.password),data.name,"worker",data.phone,colors[count%len(colors)],now()))
        return {"worker_id":cur.lastrowid}
@app.post("/api/projects/start")
def start_project(data:StartIn,user=Depends(current_user)):
    if user["role"]!="worker": raise HTTPException(403,"فقط کارگر می‌تواند پروژه شروع کند")
    with conn() as c:
        if c.execute("SELECT 1 FROM projects WHERE worker_id=? AND status='active'",(user["id"],)).fetchone(): raise HTTPException(409,"شما یک پروژه فعال دارید")
        before=save_image(data.photoBefore,"before")
        cur=c.execute("INSERT INTO projects(worker_id,note,gps_start,time_start,status,photo_before) VALUES(?,?,?,?,?,?)",(user["id"],data.note,json.dumps(data.gpsStart),now(),"active",before))
        row=c.execute("SELECT p.*,u.name worker_name FROM projects p JOIN users u ON u.id=p.worker_id WHERE p.id=?",(cur.lastrowid,)).fetchone()
    return {"project":project_public(row)}
@app.post("/api/projects/{project_id}/finish")
def finish_project(project_id:int,data:FinishIn,user=Depends(current_user)):
    with conn() as c:
        row=c.execute("SELECT * FROM projects WHERE id=?",(project_id,)).fetchone()
        if not row: raise HTTPException(404,"پروژه پیدا نشد")
        if user["role"]!="admin" and row["worker_id"]!=user["id"]: raise HTTPException(403,"دسترسی به این پروژه ندارید")
        if row["status"]!="active": raise HTTPException(409,"این پروژه قبلاً پایان یافته است")
        after=save_image(data.photoAfter,"after"); end=now()
        start_dt=datetime.fromisoformat(row["time_start"].replace("Z","+00:00"))
        duration=max(0,int((datetime.fromisoformat(end)-start_dt).total_seconds()))
        c.execute("UPDATE projects SET gps_end=?,time_end=?,duration=?,status='done',photo_after=? WHERE id=?",(json.dumps(data.gpsEnd) if data.gpsEnd else None,end,duration,after,project_id))
        updated=c.execute("SELECT p.*,u.name worker_name FROM projects p JOIN users u ON u.id=p.worker_id WHERE p.id=?",(project_id,)).fetchone()
    return {"project":project_public(updated)}
@app.get("/api/health")
def health(): return {"status":"ok"}
