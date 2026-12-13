import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, threading, time, tempfile, types, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
tmp=tempfile.mkdtemp()
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","ANTHROPIC_API_KEY":"x","DOCKER_URL":"http://127.0.0.1:23771",
 "DOCKER_FIX_URL":"http://127.0.0.1:23772","GLUETUN_CONTROL_URL":"http://127.0.0.1:23773","GLUETUN_API_KEY":"k",
 "QBIT_URL":"http://127.0.0.1:23773/qb","HOME_IP_URL":"http://127.0.0.1:23773/home","PORT":"18768"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.REPORT_DIR=os.path.join(tmp,"r"); os.makedirs(app.REPORT_DIR); app.HOST_LOG=tmp; app.HOST_MNT=tmp
app.wait_for_healthy.__defaults__=(2,0)
G="g"*64
C={ "gluetun":{"id":G,"state":"running","health":"healthy","started":"2026-12-08T20:00:00.123456789Z","nm":"bridge"},
    "qbittorrent":{"id":"q"*64,"state":"running","health":None,"started":"2026-12-08T20:00:30Z","nm":"container:"+G},
    "prowlarr":{"id":"p"*64,"state":"running","health":None,"started":"2026-12-08T20:00:40Z","nm":"container:"+G},
    "jellyfin":{"id":"j"*64,"state":"running","health":None,"started":"2026-12-01T00:00:00Z","nm":"bridge"}}
GA={"vpn":"running","ip":"5.6.7.8","port":51413,"home":"1.2.3.4","qport":51413,"auth_seen":False}
posts=[]
class D(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def out(self,code,obj):
        b=obj if isinstance(obj,bytes) else json.dumps(obj).encode()
        self.send_response(code);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def find(self,ref): return next((n for n,c in C.items() if c["id"]==ref or n==ref),None)
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/containers/json":
            return self.out(200,[{"Id":c["id"],"Names":["/"+n],"Image":"i","State":c["state"],"Status":c["state"],"Ports":[],"HostConfig":{"NetworkMode":c["nm"]}} for n,c in C.items()])
        if p=="/events": return self.out(200,b"")
        m=re.match(r"/containers/([^/]+)/(json|logs)",p)
        if m:
            n=self.find(m.group(1))
            if not n: return self.out(404,{})
            if m.group(2)=="logs": return self.out(200,b"")
            c=C[n]; return self.out(200,{"Id":c["id"],"State":{"Status":c["state"],"StartedAt":c["started"],"ExitCode":0,"Health":({"Status":c["health"]} if c["health"] else None)},
                    "HostConfig":{"NetworkMode":c["nm"]},"Config":{"Labels":{"com.docker.compose.project":"arr","com.docker.compose.project.working_dir":"/data/compose/5"}}})
        return self.out(200,{})
class F(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_POST(self):
        m=re.match(r"/containers/([\w.-]+)/(start|restart)",self.path); n=m.group(1)
        posts.append((n,m.group(2))); C[n]["state"]="running"
        C[n]["started"]=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())
        self.send_response(204);self.send_header("Content-Length","0");self.end_headers()
class A(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def out(self,obj):
        b=obj if isinstance(obj,bytes) else json.dumps(obj).encode()
        self.send_response(200);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/v1/"): GA["auth_seen"]=self.headers.get("X-API-Key")=="k"
        if self.path=="/v1/vpn/status": return self.out({"status":GA["vpn"]})
        if self.path=="/v1/publicip/ip": return self.out({"public_ip":GA["ip"]})
        if self.path=="/v1/portforward": return self.out({"port":GA["port"]})
        if self.path=="/home": return self.out(GA["home"].encode())
        if self.path=="/qb/api/v2/app/preferences": return self.out({"listen_port":GA["qport"]})
        self.send_response(404);self.send_header("Content-Length","0");self.end_headers()
for port,h in ((23771,D),(23772,F),(23773,A)):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1",port),h).serve_forever,daemon=True).start()
diag=[]
app.run_incident=lambda name,payload=None,targets=None,send=True,trigger=None: diag.append((name,targets,trigger)) or "rid"
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append((t,m))
def reset(): app._gluetun_state["fails"]=0; app._last_by_monitor.clear(); app._recent.clear(); diag.clear()

# 1 all good
pr,info,g,deps,st=app.check_gluetun(); assert pr==[] and deps==["qbittorrent","prowlarr"] and GA["auth_seen"], (pr,info)
# 2 gluetun restarted, dependents stale -> only after 2 ticks, targets gluetun+deps
C["gluetun"]["started"]="2026-12-08T21:00:00Z"
app.gluetun_tick(); assert not diag
app.gluetun_tick(); assert diag and diag[0][1]==["gluetun","qbittorrent","prowlarr"] and "BEFORE gluetun" in diag[0][2], diag
# cooldown -> no second diagnosis
app.gluetun_tick(); assert len(diag)==1
# 3 auto reconnect mode restarts only the stuck ones, no AI
reset(); app.GLUETUN_AUTO_RESTART_DEPENDENTS=True
app.gluetun_tick(); app.gluetun_tick()
assert not diag and posts==[("qbittorrent","restart"),("prowlarr","restart")] and sent[-1][0].startswith("🔧"), (posts,sent)
assert app.check_gluetun()[0]==[]
app.GLUETUN_AUTO_RESTART_DEPENDENTS=False
# 4 gluetun recreated: dependent points at a dead id
reset(); C["qbittorrent"]["nm"]="container:"+"x"*64
pr=app.check_gluetun()[0]; assert any("no longer exists" in p for p in pr), pr
C["qbittorrent"]["nm"]="container:"+G
# 5 VPN down / leak / port mismatch
GA.update(vpn="stopped"); assert any("VPN as 'stopped'" in p for p in app.check_gluetun()[0]); GA["vpn"]="running"
GA.update(ip="1.2.3.4"); assert any(p.startswith("LEAK") for p in app.check_gluetun()[0]); GA["ip"]="5.6.7.8"
GA.update(ip=""); assert any("no public IP" in p for p in app.check_gluetun()[0]); GA["ip"]="5.6.7.8"
GA.update(qport=6881); assert any("listens on port 6881" in p for p in app.check_gluetun()[0]); GA["qport"]=51413
C["gluetun"]["health"]="unhealthy"; assert any("UNHEALTHY" in p for p in app.check_gluetun()[0]); C["gluetun"]["health"]="healthy"
assert app.check_gluetun()[0]==[]
# 6 multi-container FIX parsing + ordered execution
for line,exp in (("FIX: restart gluetun, qbittorrent",["gluetun","qbittorrent"]),("FIX: **restart gluetun then qbittorrent and prowlarr**",["gluetun","qbittorrent","prowlarr"]),
                 ("FIX: `start jellyfin`",["jellyfin"]),("FIX: none",None),("FIX: docker rm -f x",None)):
    got=app.parse_reply("SUMMARY: s\nSEVERITY: major\n"+line+"\n\nb")[3]
    assert (got["containers"] if got else None)==exp, (line,got)
posts.clear(); C["qbittorrent"]["state"]="exited"
prop={"action":"restart","containers":["gluetun","qbittorrent"]}; assert app.validate_proposal(prop)[0]
assert [s["action"] for s in prop["steps"]]==["restart","start"]
good,lines,_=app.run_steps(prop["steps"]); assert good and posts==[("gluetun","restart"),("qbittorrent","start")], (posts,lines)
assert not app.validate_proposal({"action":"restart","containers":["gluetun","ai-diagnoser"]})[0]
print("ALL GLUETUN TESTS PASSED")
