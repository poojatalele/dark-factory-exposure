import time
from concurrent.futures import ThreadPoolExecutor
from lib4 import *
def lat(p):
    t=time.time(); r=call("GET",p,OPS); return time.time()-t, r[0]
for label, mk in [("identical as_of=90 summary", lambda i:"/summary?as_of=90"), ("50 distinct as_of summary", lambda i:"/summary?as_of=%d"%(i*3%181)), ("50 distinct as_of+known summary", lambda i:"/summary?as_of=%d&known=180"%(i*3%181))]:
    with ThreadPoolExecutor(50) as ex: r=list(ex.map(lambda i: lat(mk(i)), range(50)))
    print(label, "max %.3f"%max(x[0] for x in r), {x[1] for x in r})
print("single uncached", "%.3f"%lat("/summary?as_of=17&known=179")[0])
