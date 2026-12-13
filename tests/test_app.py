import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, struct, threading, time, tempfile, types
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
tmp = tempfile.mkdtemp()
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","REPORT_ALLOW_FROM":"127.0.0.0/8","ANTHROPIC_API_KEY":"x","DOCKER_URL":"http://127.0.0.1:23750","ENABLE_FIXES":"false","WATCH_MOUNTS":"/mnt/media,/mnt/cloud","PORT":"18765","REPORT_BASE_URL":"http://test"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.DATA_DIR=tmp; app.REPORT_DIR=os.path.join(tmp,"r"); os.makedirs(app.REPORT_DIR)
app.HOST_LOG=tmp; app.HOST_MNT=tmp; os.makedirs(os.path.join(tmp,"media"))
open(os.path.join(tmp,"kern.log"),"w").write("Dec 8 kernel: usb 2-1: USB disconnect, device number 3\nDec 8 kernel: all fine\nDec 8 kernel: EXT4-fs error (device sdb1)\n")

def mux(s):
    b=s.encode(); return b"\x01\x00\x00\x00"+struct.pack(">I",len(b))+b
class D(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/containers/json":
            body=json.dumps([{"Id":"abc","Names":["/jellyfin"],"Image":"jellyfin/jellyfin","State":"exited","Status":"Exited (137)","Ports":[{"PublicPort":8096}]},
                             {"Id":"def","Names":["/pihole"],"Image":"pihole","State":"running","Status":"Up (unhealthy)","Ports":[]}]).encode()
        elif p.endswith("/json"):
            body=json.dumps({"State":{"Status":"exited","OOMKilled":True,"ExitCode":137},"RestartCount":4,"Config":{"Image":"jellyfin"}}).encode()
        elif p.endswith("/logs"):
            body=mux("2026 ERROR db locked password=hunter2\n")+mux("2026 fatal: out of memory\n")
        elif p=="/events":
            body=(json.dumps({"Type":"container","Action":"die","time":int(time.time()),"Actor":{"Attributes":{"name":"jellyfin","exitCode":"137"}}})+"\n"+
                  json.dumps({"Type":"container","Action":"exec_start: sh","time":int(time.time()),"Actor":{"Attributes":{"name":"x"}}})+"\n").encode()
        else: body=b"{}"
        self.send_response(200); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1",23750),D).serve_forever,daemon=True).start()

calls=[]
def fake_claude(model, system, clues, tool=None):
    calls.append((model, clues))
    return "SUMMARY: Jellyfin was OOM-killed\nSEVERITY: major\n\n**What happened**\nOOM", types.SimpleNamespace(input_tokens=100,output_tokens=20)
app.ask_claude=fake_claude
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append((t,m,u))

clues=app.gather_incident("Jellyfin", {"monitor":{"name":"Jellyfin","url":"http://192.168.1.10:8096"},"heartbeat":{"status":0,"msg":"timeout"}})
assert "hunter2" not in clues and "[REDACTED]" in clues, clues
assert "out of memory" in clues and "USB disconnect" in clues and "all fine" not in clues
assert "exec_start" not in clues and "die jellyfin exitCode=137" in clues
assert "NOT MOUNTED" in clues, clues
assert "Also unhappy: 'pihole'" in clues
print("--- clue sample ---\n"+clues[:1500])

# port fallback match
cs=app.list_containers()
assert [c["name"] for c in app.match_containers("Movies", {"url":"http://x:8096/"}, cs)]==["jellyfin"]

app._diagnosed_at.clear()
threading.Thread(target=app.main,daemon=True).start(); time.sleep(0.5)
import requests
B="http://127.0.0.1:18765"
assert requests.post(B+"/kuma?token=bad",json={}).status_code==403
r=requests.post(B+"/kuma?token=tok-0123456789abcdef0123",json={"heartbeat":None,"monitor":None,"msg":"test"}); assert r.text=="test ok", r.text
r=requests.post(B+"/kuma?token=tok-0123456789abcdef0123",json={"heartbeat":{"status":1},"monitor":{"name":"Jellyfin"}}); assert "ignored" in r.text
r=requests.post(B+"/kuma?token=tok-0123456789abcdef0123",json={"heartbeat":{"status":0,"msg":"down"},"monitor":{"name":"Jellyfin"}}); assert r.status_code==202
r=requests.post(B+"/kuma?token=tok-0123456789abcdef0123",json={"heartbeat":{"status":0,"msg":"down"},"monitor":{"name":"Jellyfin"}}); assert "cooldown" in r.text or "already diagnosed" in r.text, r.text
time.sleep(1.5)
assert sent[-1][0].startswith("🟠 Jellyfin is down") , sent
rid=sent[-1][2].split("/r/")[1]
page=requests.get(B+"/r/"+rid); assert page.status_code==200 and "OOM" in page.text
r=requests.get(B+"/run?token=tok-0123456789abcdef0123&mode=daily&notify=false"); assert r.status_code==200, r.text
assert calls[-1][0]=="claude-haiku-5-5" and "restart_count=4" in calls[-1][1]
r=requests.get(B+"/run?token=tok-0123456789abcdef0123&mode=incident&target=jellyfin&notify=false"); assert r.status_code==200
assert requests.get(B+"/health").text=="ok"
print("\nALL TESTS PASSED; notifications:", sent)
