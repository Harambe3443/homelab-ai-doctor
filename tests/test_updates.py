import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, threading, time, tempfile, types
tmp=tempfile.mkdtemp(); upd=os.path.join(tmp,"upd"); S=os.path.join(upd,"status"); R=os.path.join(upd,"requests")
os.makedirs(S); os.makedirs(R)
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","REPORT_ALLOW_FROM":"127.0.0.0/8","ANTHROPIC_API_KEY":"x","UPDATER_DIR":upd,"PORT":"18769","REPORT_BASE_URL":"http://127.0.0.1:18769",
                   "DOCKER_URL":"http://127.0.0.1:1","WATCH_DOCKER":"false","GLUETUN_WATCH":"false","UPDATES_WATCH":"false"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.DATA_DIR=tmp; app.UPD_STATE_FILE=os.path.join(tmp,"st.json"); app.REPORT_DIR=os.path.join(tmp,"r"); os.makedirs(app.REPORT_DIR)
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append((t,m,u,actions))
w=lambda n,c: open(os.path.join(S,n),"w").write(c)
w("upgradable.txt","openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n"
  "docker-ce/noble 5:29.1.0-1~ubuntu.24.04~noble amd64 [upgradable from: 5:29.0.2-1~ubuntu.24.04~noble]\n"
  "linux-image-generic/noble-updates,noble-security 6.8.0-90.91 amd64 [upgradable from: 6.8.0-88.89]\n")
w("last-check.txt","2026-12-10T07:30:01-05:00\n")
threading.Thread(target=app.main,daemon=True).start(); time.sleep(0.4)
import requests

# not-installed case
app.UPD_STATUS_BAK=app.UPD_STATUS; app.UPD_STATUS="/nope"; assert app.updates_status() is None; app.UPD_STATUS=app.UPD_STATUS_BAK
# 1 new updates -> one notification with approve action
app.updates_tick(); assert len(sent)==1, sent
t,m,u,acts=sent[0]; print(t,"|",m); assert "3 system updates available, 2 security" in m and acts[0]["title"]=="Approve: install 3 updates"
rid=u.split("/r/")[1]; body=app.load_report(rid)["body"]; assert "ALL containers restart" in body and "reboot" in body
app.updates_tick(); assert len(sent)==1   # no repeat for same list
# 2 approve: GET shows button only; POST drops request file
appr=acts[0]["uri"]; assert "<button" in requests.get(appr).text and not os.path.exists(os.path.join(R,"upgrade"))
nonce=appr.split("n=")[1]
r=requests.post(f"http://127.0.0.1:18769/approve/{rid}",data={"n":nonce}); assert "Installing updates now" in r.text, r.text
assert os.path.exists(os.path.join(R,"upgrade"))
r=requests.post(f"http://127.0.0.1:18769/approve/{rid}",data={"n":nonce}); assert r.status_code==409  # no double-run
app.updates_tick(); assert len(sent)==1   # running -> quiet
# 3 host finishes: request consumed, result written, reboot required, list empty
os.remove(os.path.join(R,"upgrade")); w("upgradable.txt",""); w("reboot-required.txt","required\nlinux-image-6.8.0-90-generic\n")
w("apply-log.txt","Setting up openssl ... password=hunter2\n"); w("apply-result.json",json.dumps({"started":"a","finished":"2026-12-10T21:10:00-05:00","exit_code":0}))
app.updates_tick(); t,m,u,acts=sent[-1]; print(t,"|",m)
assert t=="✅ System updates" and "reboot is needed" in m and acts[0]["title"]=="Approve: reboot the server"
rec=app.load_report(rid); assert rec["fix"]["status"]=="done" and "hunter2" not in rec["fix"]["logs_after"]
n=len(sent); app.updates_tick(); assert len(sent)==n   # reboot already announced with the result
# 4 approve reboot -> reboot request file; after "boot", back-up notice
rrid=u.split("/r/")[1]; rn=acts[0]["uri"].split("n=")[1]
r=requests.post(f"http://127.0.0.1:18769/approve/{rrid}",data={"n":rn}); assert "Rebooting in 1 minute" in r.text and os.path.exists(os.path.join(R,"reboot"))
os.remove(os.path.join(R,"reboot")); os.remove(os.path.join(S,"reboot-required.txt")); w("reboot-requested.txt","x")
st=app.load_upd_state(); st["reboot_requested_at"]=(app.now_local()-app.timedelta(days=30)).isoformat(); app.save_upd_state(st)  # boot happened after
app.updates_tick(); print(sent[-1][0],"|",sent[-1][1]); assert sent[-1][0]=="✅ server rebooted" and app.load_report(rrid)["fix"]["status"]=="done"
# 5 failed upgrade path
w("upgradable.txt","curl/noble-updates 8.5.0-2ubuntu10.7 amd64 [upgradable from: 8.5.0-2ubuntu10.6]\n"); app.updates_tick()
rid3=sent[-1][2].split("/r/")[1]; n3=sent[-1][3][0]["uri"].split("n=")[1]
requests.post(f"http://127.0.0.1:18769/approve/{rid3}",data={"n":n3}); os.remove(os.path.join(R,"upgrade"))
w("apply-result.json",json.dumps({"started":"b","finished":"2026-12-11T21:10:00-05:00","exit_code":100}))
app.updates_tick(); print(sent[-1][0],"|",sent[-1][1]); assert sent[-1][0]=="❌ System updates" and app.load_report(rid3)["fix"]["status"]=="failed"
# daily clue section
print(app.updates_summary_lines())
print("ALL UPDATE TESTS PASSED")
