import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, struct, threading, time, tempfile, types, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
tmp=tempfile.mkdtemp()
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","REPORT_ALLOW_FROM":"127.0.0.0/8","ANTHROPIC_API_KEY":"x","DOCKER_URL":"http://127.0.0.1:23751",
  "DOCKER_FIX_URL":"http://127.0.0.1:23752","PORT":"18766","REPORT_BASE_URL":"http://127.0.0.1:18766","PROTECTED_CONTAINERS":"vaultwarden"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.REPORT_DIR=os.path.join(tmp,"r"); os.makedirs(app.REPORT_DIR); app.HOST_LOG=tmp; app.HOST_MNT=tmp
app.wait_for_healthy.__defaults__=(3,0)  # speed up
state={"jellyfin":"exited"}; posts=[]
def mux(s): b=s.encode(); return b"\x01\x00\x00\x00"+struct.pack(">I",len(b))+b
class R(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def out(self,code,body=b""):
        self.send_response(code);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def do_GET(self):
        p=self.path.split("?")[0]
        if p=="/containers/json":
            return self.out(200,json.dumps([{"Id":"a","Names":["/jellyfin"],"Image":"j","State":state["jellyfin"],"Status":"x","Ports":[]},
                {"Id":"b","Names":["/vaultwarden"],"Image":"v","State":"exited","Status":"x","Ports":[]},
                {"Id":"c","Names":["/ai-diagnoser"],"Image":"d","State":"running","Status":"x","Ports":[]}]).encode())
        if p.endswith("/json"):
            return self.out(200,json.dumps({"State":{"Status":state["jellyfin"],"ExitCode":137}}).encode())
        if p.endswith("/logs"): return self.out(200,mux("started ok\n"))
        if p=="/events": return self.out(200,b"")
        return self.out(200,b"{}")
class F(BaseHTTPRequestHandler):   # mimics fix-proxy: reads forbidden, start/restart allowed
    def log_message(self,*a):pass
    def do_GET(self): self.send_response(403);self.send_header("Content-Length","0");self.end_headers()
    def do_POST(self):
        m=re.match(r"^/containers/([\w.-]+)/(start|restart)",self.path)
        if not m: self.send_response(403)
        else: posts.append(m.groups()); state[m.group(1)]="running"; self.send_response(204)
        self.send_header("Content-Length","0");self.end_headers()
for port,h in ((23751,R),(23752,F)):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1",port),h).serve_forever,daemon=True).start()

reply={"t":"SUMMARY: Jellyfin crashed\nSEVERITY: major\nFIX: start jellyfin\n\nbody"}
app.ask_claude=lambda m,s,c,tool=None:(reply["t"],types.SimpleNamespace(input_tokens=1,output_tokens=1))
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append((t,m,u,actions))
threading.Thread(target=app.main,daemon=True).start(); time.sleep(0.5)
import requests; B="http://127.0.0.1:18766"

# parse
assert app.parse_reply("SUMMARY: a\nSEVERITY: ok\nFIX: none\n\nx")[3] is None
assert app.parse_reply("SUMMARY: a\nSEVERITY: ok\nFIX: rm -rf /\n\nx")[3] is None
assert app.parse_reply("SUMMARY: a\nSEVERITY: ok\nFIX: restart pihole\n\nx")[3]=={"action":"restart","containers":["pihole"]}
# protected / unknown / self get dropped
for bad in ("start vaultwarden","restart ai-diagnoser","restart nosuch"):
    reply["t"]=f"SUMMARY: s\nSEVERITY: major\nFIX: {bad}\n\nb"
    rid=app.run_incident("x",None,["jellyfin"]); assert app.load_report(rid)["fix"] is None, bad
# good proposal (report page must show the button while pending)
reply["t"]="SUMMARY: Jellyfin crashed\nSEVERITY: major\nFIX: start jellyfin\n\nbody"
rid=app.run_incident("Jellyfin",None,["jellyfin"])
t,m,u,acts=sent[-1]; assert acts and acts[0]["title"]=="Approve: start jellyfin", acts
approve=acts[0]["uri"]; nonce=approve.split("n=")[1]
# GET never runs it
assert "<button" in requests.get(B+"/r/"+rid).text; r=requests.get(approve); assert r.status_code==200 and "<button" in r.text and not posts
assert requests.get(B+f"/approve/{rid}?n=wrong").status_code==403
assert requests.post(B+f"/approve/{rid}",data={"n":"wrong"}).status_code==409 and not posts
r=requests.post(B+f"/approve/{rid}",data={"n":nonce}); assert r.status_code==200 and "Fixed" in r.text, r.text
assert posts==[("jellyfin","start")], posts
assert sent[-1][0]=="✅ start jellyfin", sent[-1]
# replay refused
r=requests.post(B+f"/approve/{rid}",data={"n":nonce}); assert r.status_code==409 and "already done" in r.text
assert len(posts)==1
page=requests.get(B+f"/r/{rid}").text; assert "done" in page and "Approve:" not in page
# expired
reply["t"]="SUMMARY: s\nSEVERITY: major\nFIX: restart jellyfin\n\nb"
rid2=app.run_incident("J",None,["jellyfin"]); rec=app.load_report(rid2)
rec["fix"]["expires"]="2000-01-01T00:00:00-05:00"; app.write_report(rec)
r=requests.post(B+f"/approve/{rid2}",data={"n":rec["fix"]["nonce"]}); assert "expired" in r.text and len(posts)==1
print("ALL FIX TESTS PASSED")
