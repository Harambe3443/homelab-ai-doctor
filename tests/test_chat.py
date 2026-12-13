import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, threading, time, types, subprocess, re, struct, glob, shutil
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
HERE=os.path.dirname(os.path.abspath(__file__))
# --- build a sandboxed copy of the host command runner (from the installer) in /tmp/rt
RT="/tmp/rt"; shutil.rmtree(RT, ignore_errors=True)
for d in ("base/requests","base/status","etc","data/r"): os.makedirs(os.path.join(RT,d))
_src=open(os.path.join(HERE,"..","host","install-command-runner.sh")).read()
_runner=re.search(r"cat > /usr/local/sbin/ai-diag-run-commands <<'EOF'\n(.*?)\nEOF\n", _src, re.S).group(1)
_runner=(_runner.replace('BASE = "/var/lib/ai-diagnoser"','BASE = "/tmp/rt/base"').replace('SECRETS_DIR = "/etc/ai-diagnoser"','SECRETS_DIR = "/tmp/rt/etc"')
         .replace('LOG = "/var/log/ai-diagnoser-commands.log"','LOG = "/tmp/rt/cmd.log"')
         .replace("MAX_FAILS, LOCK_SECONDS, TIME_LIMIT = 5, 3600, 600","MAX_FAILS, LOCK_SECONDS, TIME_LIMIT = 5, 3600, 3").replace('cwd="/root"','cwd="/tmp"'))
open(RT+"/runner.py","w").write(_runner)
# enroll an authenticator secret the way the installer does, then make codes like a phone app would
_uri=subprocess.run([sys.executable,"-I",RT+"/runner.py","--enroll"],capture_output=True,text=True,check=True).stdout
import base64, hashlib, hmac
_s=re.search(r"secret=([A-Z2-7]+)",_uri).group(1); _key=base64.b32decode(_s+"="*(-len(_s)%8))
def totp(step=None):
    step=int(time.time())//30 if step is None else step
    mac=hmac.new(_key,struct.pack(">Q",step),hashlib.sha1).digest(); o=mac[-1]&15
    return "%06d"%((struct.unpack(">I",mac[o:o+4])[0]&0x7FFFFFFF)%1000000)
def fresh_code():
    """A code that hasn't been used: in real life you'd wait for the next one; here forget the last use."""
    if os.path.exists(RT+"/etc/totp-used.json"): os.remove(RT+"/etc/totp-used.json")
    return totp()
upd=RT+"/base"; tmp=RT+"/data"; os.makedirs(tmp+"/r", exist_ok=True)
for f in glob.glob(tmp+"/r/*")+glob.glob(RT+"/base/status/*")+glob.glob(RT+"/base/requests/*")+[RT+"/etc/pin-failures.json",RT+"/cmd.log"]:
    if os.path.exists(f): os.remove(f)
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","ANTHROPIC_API_KEY":"x","UPDATER_DIR":upd,"REPORT_ALLOW_FROM":"127.0.0.0/8","PORT":"18770","REPORT_BASE_URL":"http://127.0.0.1:18770",
  "DOCKER_URL":"http://127.0.0.1:23781","DOCKER_FIX_URL":"http://127.0.0.1:23782","WATCH_DOCKER":"false","GLUETUN_WATCH":"false","UPDATES_WATCH":"false"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.DATA_DIR=tmp; app.REPORT_DIR=tmp+"/r"; app.HOST_LOG=tmp; app.HOST_MNT=tmp
app.wait_for_healthy.__defaults__=(2,0)
state={"jellyfin":"running"}; posts=[]
class D(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def out(self,o):
        b=o if isinstance(o,bytes) else json.dumps(o).encode(); self.send_response(200);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/containers/json": return self.out([{"Id":n,"Names":["/"+n],"Image":"i","State":s,"Status":s,"Ports":[]} for n,s in state.items()])
        if p.endswith("/logs"): return self.out(b"")
        if p.endswith("/json"): return self.out({"State":{"Status":"running","StartedAt":"2026-12-11T10:00:00Z"}})
        return self.out(b"" if p=="/events" else {})
class F(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_POST(self):
        posts.append(self.path); self.send_response(204);self.send_header("Content-Length","0");self.end_headers()
for port,h in ((23781,D),(23782,F)): threading.Thread(target=ThreadingHTTPServer(("127.0.0.1",port),h).serve_forever,daemon=True).start()

replies=[]; seen=[]
def fake(model,system,content,tool=None):
    content = content if isinstance(content,str) else "\n".join(b["text"] for b in content)
    seen.append(content); return replies.pop(0), types.SimpleNamespace(input_tokens=10,output_tokens=5)
app.ask_claude=fake
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append((t,m,u))
threading.Thread(target=app.main,daemon=True).start(); time.sleep(0.5)
import requests; B="http://127.0.0.1:18770"
def wait(cond,secs=15):
    t=time.time()
    while time.time()-t<secs:
        if cond(): return True
        time.sleep(0.2)
    raise AssertionError("timeout")
def runner(): subprocess.run([sys.executable,"-I",RT+"/runner.py"],check=True)

# an existing report (e.g. jellyfin incident with no fix)
replies.append("SUMMARY: Library drive missing\nSEVERITY: major\nFIX: none\n\nThe drive is gone.")
rid=app.run_incident("Jellyfin",None,["jellyfin"],send=False)
assert app.load_report(rid)["targets"]==["jellyfin"]

# 1 owner asks; Claude proposes a command (with a dangerous bit + HTML to escape)
replies.append("SUMMARY: Remount the USB drive\nFIX: command\n\n```command\necho '<b>mounting</b>'; mount -a && findmnt /mnt/media\n```\nThis remounts it.")
r=requests.post(B+f"/ask/{rid}",data={"q":"the usb drive dropped, try remounting it"},allow_redirects=False); assert r.status_code==303
page=requests.get(B+f"/r/{rid}").text; assert "Checking the server" in page and "http-equiv='refresh'" in page
wait(lambda: not app.load_report(rid)["thread"][-1].get("pending"))
assert "try remounting it" in seen[-1] and "FRESH DIAGNOSTICS" in seen[-1]
th=app.load_report(rid)["thread"]; prop=th[1]["proposal"]; assert prop["kind"]=="command" and "mount -a" in prop["script"]
assert sent[-1][0]=="💬 Claude replied — needs your approval"
page=requests.get(B+f"/r/{rid}").text
assert "Run this command" in page and "&lt;b&gt;mounting" in page and "<b>mounting" not in page and "inputmode='numeric'" in page
# 2 missing/bad-format pin -> refused, nothing written
r=requests.post(B+f"/approve-step/{rid}",data={"i":"1","n":prop["nonce"],"pin":""}); assert r.status_code==409 and "6-digit code" in r.text
assert not glob.glob(upd+"/requests/cmd-*")
# 3 wrong code -> request written, host refuses, proposal back to pending
r=requests.post(B+f"/approve-step/{rid}",data={"i":"1","n":prop["nonce"],"pin":"%06d"%((int(totp())+500000)%1000000)}); assert r.status_code==200
assert len(glob.glob(upd+"/requests/cmd-*.json"))==1; runner()
wait(lambda: app.load_report(rid)["thread"][1]["proposal"]["status"]=="pending" and app.load_report(rid)["thread"][-1]["role"]=="result")
assert sent[-1][0]=="🔒 Command not run" and "wrong code" in sent[-1][1]
assert "wrong or reused code" in open(RT+"/cmd.log").read() and "mount -a" not in open(RT+"/cmd.log").read()
# 4 right code -> runs on 'host', output attached, Claude auto-reviews
replies.append("SUMMARY: Drive is back\nFIX: restart jellyfin\n\nThe mount worked. Restart Jellyfin so it sees the library.")
th=app.load_report(rid)["thread"]; prop=th[1]["proposal"]
app.load_report(rid)["thread"][1]["proposal"]["script"]
# swap the script for something harmless that runs here (the approved one is what gets sent)
rec=app.load_report(rid); rec["thread"][1]["proposal"]["script"]="echo hello-from-host; echo oops >&2; exit 3"; app.write_report(rec)
code=fresh_code()
r=requests.post(B+f"/approve-step/{rid}",data={"i":"1","n":prop["nonce"],"pin":code}); assert "Sent to the server" in r.text
r=requests.post(B+f"/approve-step/{rid}",data={"i":"1","n":prop["nonce"],"pin":code}); assert r.status_code==409  # no double-run
runner()
wait(lambda: len(app.load_report(rid)["thread"])>=5 and not app.load_report(rid)["thread"][-1].get("pending"))
th=app.load_report(rid)["thread"]
res=[t for t in th if t["role"]=="result"][-1]; assert res["exit_code"]==3 and "hello-from-host" in res["output"] and "oops" in res["output"]
assert th[1]["proposal"]["status"]=="failed"
assert "hello-from-host" in seen[-1], "Claude must see the output"
assert any(t[0]=="❌ Command finished" for t in sent)
assert "hello-from-host" in open(RT+"/cmd.log").read()
# 5 Claude's follow-up container fix -> approve (no code) -> restarts
last=len(th)-1; p2=th[last]["proposal"]; assert p2 and p2["containers"]==["jellyfin"]
r=requests.post(B+f"/approve-step/{rid}",data={"i":str(last),"n":p2["nonce"]}); assert r.status_code==200, r.text
assert posts and "/containers/jellyfin/restart" in posts[-1]
# 6 timeout on host
replies.append("SUMMARY: s\nFIX: command\n\n```command\nsleep 10\n```\nx")
replies.append("SUMMARY: It timed out\nFIX: none\n\nok")
requests.post(B+f"/ask/{rid}",data={"q":"wait a bit"}); wait(lambda: not app.load_report(rid)["thread"][-1].get("pending"))
th=app.load_report(rid)["thread"]; li=len(th)-1; p3=th[li]["proposal"]
requests.post(B+f"/approve-step/{rid}",data={"i":str(li),"n":p3["nonce"],"pin":fresh_code()}); runner()
wait(lambda: any(t.get("error","")and "timed out" in t.get("error","") for t in app.load_report(rid)["thread"] if t["role"]=="result"))
# 7 a code works once: replaying the one just used is refused
used=totp(json.load(open(RT+"/etc/totp-used.json"))["last_step"])
open(upd+"/requests/cmd-r.json","w").write(json.dumps({"id":"r","code":used,"script":"echo replayed"}))
runner(); assert "wrong code" in json.load(open(upd+"/status/cmd-r.json"))["error"]
assert "replayed" not in open(RT+"/cmd.log").read()
os.remove(RT+"/etc/pin-failures.json")
# 7b lockout after 5 wrong codes, even for a right one
for k in range(5):
    open(upd+f"/requests/cmd-x{k}.json","w").write(json.dumps({"id":f"x{k}","code":"%06d"%((int(totp())+k+1)*7919%1000000),"script":"echo no"}))
runner()
open(upd+"/requests/cmd-y.json","w").write(json.dumps({"id":"y","code":fresh_code(),"script":"echo should-not-run"}))
runner(); assert "locked" in json.load(open(upd+"/status/cmd-y.json"))["error"]; assert "should-not-run" not in open(RT+"/cmd.log").read()
# 8 danger warnings + parsing
assert app.command_warnings("rm -rf /mnt/x; mkfs.ext4 /dev/sdb1") == ["deletes files recursively","formats or repartitions a disk"]
s,b,pp=app.parse_chat_reply("SUMMARY: a\nFIX: **command**\n\n```command\nls\n```\nhi"); assert pp=={"kind":"command","script":"ls"} and "```" not in b
s,b,pp=app.parse_chat_reply("SUMMARY: a\nFIX: none\n\n```command\nls\n```"); assert pp is None
# 9 resume after restart
rec=app.load_report(rid); rec["thread"].append({"role":"claude","text":"t","proposal":{"kind":"command","script":"x","status":"running","cmd_id":"zz","approved_at":app.now_local().isoformat(),"nonce":"n","expires":"2099-01-01T00:00:00+00:00"}}); app.write_report(rec)
app._pending_cmds.clear(); app.resume_pending_commands(); assert "zz" in app._pending_cmds
app._pending_cmds.clear()
print("ALL CHAT/COMMAND TESTS PASSED; notifications:", [t for t,_,_ in sent])
