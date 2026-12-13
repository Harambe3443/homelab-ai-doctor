import os as _os, tempfile as _tf; _os.environ.setdefault("DATA_DIR", _tf.mkdtemp())
import os, sys, json, time, tempfile, types
tmp=tempfile.mkdtemp()
os.environ.update({"WEBHOOK_TOKEN":"tok-0123456789abcdef0123","ANTHROPIC_API_KEY":"x","DAILY_BUDGET_USD":"0.50"})
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),".."))
import app
app.DATA_DIR=tmp; app.SPEND_FILE=tmp+"/spend.json"
sent=[]; app.notify=lambda t,m,u=None,actions=None: sent.append(t)
diag=[]; app.run_incident=lambda *a,**k: diag.append(a) or "rid"
problem=["gluetun's healthcheck says UNHEALTHY (the VPN tunnel is likely down)."]
cur={"p":problem}
app.check_gluetun=lambda: (list(cur["p"]), [], "gluetun", ["qbittorrent"], False)
clock={"t":1_000_000.0}; real=time.time; app.time.time=lambda: clock["t"]
# Replay: VPN broken for 12 hours, checked every 5 minutes (144 checks)
for k in range(144):
    app.gluetun_tick(); clock["t"]+=300
print("diagnoses during a 12h outage:", len(diag)); assert len(diag)==1
# still broken past 12h -> exactly one reminder
for k in range(12): app.gluetun_tick(); clock["t"]+=300
assert len(diag)==2, len(diag)
# recovers -> recovery notice, then a NEW problem gets diagnosed
cur["p"]=[]; app.gluetun_tick(); assert sent[-1]=="✅ gluetun is OK again"
cur["p"]=["qbittorrent (uses gluetun's network) is exited."]; clock["t"]+=3600
app.gluetun_tick(); app.gluetun_tick(); assert len(diag)==3
# timestamps in problem text don't defeat the dedupe
clock["t"]+=3600
cur["p"]=["qbittorrent started at 2026-12-11T15:10:00, BEFORE gluetun's last restart at 2026-12-11T15:09:00"]
app.gluetun_tick(); clock["t"]+=300; app.gluetun_tick(); n=len(diag); assert n==4, n
cur["p"]=["qbittorrent started at 2026-12-11T16:40:00, BEFORE gluetun's last restart at 2026-12-11T16:39:00"]
for k in range(5): clock["t"]+=300; app.gluetun_tick()
assert len(diag)==n, "same problem with new timestamps must not re-diagnose"
# watcher / kuma ongoing
app.mark_diagnosed("radarr"); assert app.still_ongoing("radarr"); app.clear_ongoing("radarr"); assert not app.still_ongoing("radarr")
app.time.time=real
# budget cap: spend 0.49 then a call worth 0.03 -> next call refused, one warning only
u=types.SimpleNamespace(input_tokens=245000,output_tokens=0)  # 245k * $2/M = $0.49
app._add_spend("claude-sonnet-5-5",u); app._check_budget()
app._add_spend("claude-sonnet-5-5",types.SimpleNamespace(input_tokens=15000,output_tokens=0))
for k in range(3):
    try: app._check_budget(); raise SystemExit("should have raised")
    except app.BudgetExceeded: pass
assert sent.count("💸 AI diagnoser paused for today")==1
print("spent today:", app.spent_today())
print("ALL LOOP/BUDGET TESTS PASSED")
