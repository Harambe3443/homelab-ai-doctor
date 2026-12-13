import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, threading, time, tempfile, types, queue
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
tmp=tempfile.mkdtemp()
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","ANTHROPIC_API_KEY":"x","DOCKER_URL":"http://127.0.0.1:23761",
 "DOCKER_FIX_URL":"http://127.0.0.1:1","PORT":"18767","WATCH_SETTLE_SECONDS":"1","ENABLE_FIXES":"false","WATCH_IGNORE":"nebula"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.REPORT_DIR=os.path.join(tmp,"r"); os.makedirs(app.REPORT_DIR); app.HOST_LOG=tmp; app.HOST_MNT=tmp
state={}; health={}; evq=queue.Queue()
class R(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def out(self,body):
        self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/events" and "until" not in self.path:
            self.send_response(200);self.send_header("Transfer-Encoding","chunked");self.end_headers()
            while True:
                e=evq.get(); d=(json.dumps(e)+"\n").encode()
                self.wfile.write(b"%x\r\n%s\r\n"%(len(d),d)); self.wfile.flush()
        if p=="/events": return self.out(b"")
        if p=="/containers/json":
            return self.out(json.dumps([{"Id":n,"Names":["/"+n],"Image":"i","State":s,"Status":s,"Ports":[]} for n,s in state.items()]).encode())
        if p.endswith("/json"):
            n=p.split("/")[2]
            if n not in state: self.send_response(404);self.send_header("Content-Length","0");self.end_headers();return
            return self.out(json.dumps({"State":{"Status":state[n],"ExitCode":137,"Health":({"Status":health[n]} if n in health else None)}}).encode())
        if p.endswith("/logs"): return self.out(b"")
        return self.out(b"{}")
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1",23761),R).serve_forever,daemon=True).start()
diag=[]
app.run_incident=lambda name,payload=None,targets=None,send=True,trigger=None: diag.append((name,trigger))
threading.Thread(target=app.docker_watcher,daemon=True).start(); time.sleep(0.5)
def ev(name,action,code=None):
    a={"name":name}
    if code is not None: a["exitCode"]=str(code)
    evq.put({"Type":"container","Action":action,"time":int(time.time()),"Actor":{"Attributes":a}})

# 1 crash that stays down -> diagnose
state["stirling"]="exited"; ev("stirling","kill"); ev("stirling","die",137)
# 2 intentional docker stop -> ignore
state["radarr"]="exited"; ev("radarr","kill"); ev("radarr","die",143); ev("radarr","stop")
# 3 watchtower recreate -> ignore
state["sonarr"]="running"; ev("sonarr","kill"); ev("sonarr","die",143); ev("sonarr","stop"); ev("sonarr","destroy")
# 4 crash recovered by restart policy once -> ignore
state["bazarr"]="running"; ev("bazarr","die",1); ev("bazarr","start")
# 5 clean exit code 0 -> ignore
state["oneshot"]="exited"; ev("oneshot","die",0)
# 6 crash loop -> diagnose
state["grafana"]="running"
for _ in range(3): ev("grafana","die",1); ev("grafana","start")
# 7 oom -> diagnose
state["ollama"]="running"; ev("ollama","oom"); ev("ollama","die",137); ev("ollama","start")
# 8 unhealthy that recovers -> ignore ; unhealthy that stays -> diagnose
state["homarr"]="running"; health["homarr"]="healthy"; ev("homarr","health_status: unhealthy")
state["gluetun"]="running"; health["gluetun"]="unhealthy"; ev("gluetun","health_status: unhealthy")
# 9 ignored list + our own container
state["nebula"]="exited"; ev("nebula","die",1); state["ai-diagnoser"]="exited"; ev("ai-diagnoser","die",137)
time.sleep(3)
names=sorted(n for n,_ in diag)
print(json.dumps(diag,indent=1))
assert names==["gluetun","grafana","ollama","stirling"], names
assert "crash-looping" in dict(diag)["grafana"] and "out of memory" in dict(diag)["ollama"]
# 10 cooldown: stirling crashes again -> no second diagnosis
app.mark_diagnosed("stirling"); ev("stirling","die",137); time.sleep(2)
assert sum(1 for n,_ in diag if n=="stirling")==1
print("ALL WATCHER TESTS PASSED")
