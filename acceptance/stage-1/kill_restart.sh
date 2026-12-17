#!/bin/bash
# usage: kill_restart.sh <image> [port]  -- runs container, writes state, SIGKILLs, restarts same container, re-verifies
set -u
IMG=$1; PORT=${2:-18080}; N=s1-accept-$$
cd "$(dirname "$0")"
docker run -d --name $N -e PORT=$PORT -p $PORT:$PORT $IMG >/dev/null || exit 2
wait_health(){ for i in $(seq 60); do curl -sf localhost:$PORT/health >/dev/null && return 0; sleep 1; done; return 1; }
wait_health || { echo "FAIL not healthy"; docker rm -f $N; exit 1; }
PORT=$PORT python3 - <<PY
import json; from lib import *
st(reset(),204); rel("libz","1.0.0"); rel("libz","1.2.0"); adv("A1","libz",[R(None,"1.2.0")],sev=95,day=1)
scan("d1",[("libz","1.0.0")],2)
a=post("/plans",OPS,{"day":7,"slots":2},key="KP"); b=post("/tokens",OPS,{"role":"feed","token":"feed-2","day":8},key="KT")
json.dump({"plan":a,"tok":b,"exp":exps(),"sum":call("GET","/summary",OPS),"dep":call("GET","/deployments/d1",OPS)},open("/tmp/kr_before.json","w"))
PY
docker kill -s KILL $N >/dev/null; docker start $N >/dev/null; wait_health || { echo "FAIL restart unhealthy"; docker rm -f $N; exit 1; }
PORT=$PORT python3 - <<PY
import json; from lib import *
b=json.load(open("/tmp/kr_before.json")); fails=[]
def chk(n,x,y):
    if json.loads(json.dumps(x))!=y: fails.append((n,x,y))
chk("plan replay",post("/plans",OPS,{"day":7,"slots":2},key="KP"),b["plan"])
chk("token replay",post("/tokens",OPS,{"role":"feed","token":"feed-2","day":8},key="KT"),b["tok"])
chk("exposures",exps(),b["exp"]); chk("summary",call("GET","/summary",OPS),b["sum"]); chk("deployment",call("GET","/deployments/d1",OPS),b["dep"])
chk("old token dead",call("GET","/summary","nonexistent"),[401,{"error":{"code":"unauthenticated","message":""}}]) if False else None
r=post("/releases",FEED,{"package":"z","version":"1.0.0","day":9}); 
if r[0]!=401: fails.append(("old feed token still valid",r))
r=post("/releases","feed-2",{"package":"z","version":"1.0.0","day":6})
if r[1]["error"]["code"]!="stale_time": fails.append(("highest day lost",r))
print("KILL/RESTART", "PASS" if not fails else "FAIL %s"%fails)
PY
docker rm -f $N >/dev/null
