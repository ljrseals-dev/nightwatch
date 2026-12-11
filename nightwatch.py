#!/usr/bin/env python3
"""nightwatch - an on-duty night-shift IT attendant. Stdlib only.

Behaves like a good overnight operator:
  * polls lightly; backs off when quiet, tightens when something is wrong
  * confirms before alarming (flap suppression), alerts only on STATE CHANGE
  * re-reminds on unresolved problems, rate-limits its own noise
  * keeps a tamper-evident, hash-chained duty log
  * optional allow-listed remediation (OFF by default, cooldown + per-shift cap)
  * writes a morning handoff report at end of shift
Usage: nightwatch.py run|once|report -c config.json
"""
import argparse, hashlib, json, os, re, shutil, signal, smtplib, socket, ssl, subprocess, sys, time, urllib.request
from datetime import datetime, timedelta
from email.message import EmailMessage

OK, WARN, CRIT = 0, 1, 2
NAME = ["OK", "WARN", "CRIT"]


def lvl(v, warn, crit, high=True):
    if high:
        return CRIT if v >= crit else WARN if v >= warn else OK
    return CRIT if v <= crit else WARN if v <= warn else OK

# ---------------------------------------------------------------- checks
def c_disk(c, st):
    u = shutil.disk_usage(c["path"]); p = u.used / u.total * 100
    return lvl(p, c.get("warn", 85), c.get("crit", 95)), f"{c['path']} {p:.0f}% used, {u.free // 2**30} GiB free"

def c_mem(c, st):
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
    p = 100 - m["MemAvailable"] / m["MemTotal"] * 100
    return lvl(p, c.get("warn", 90), c.get("crit", 97)), f"memory {p:.0f}% used"

def c_load(c, st):
    r = os.getloadavg()[1] / (os.cpu_count() or 1)
    return lvl(r, c.get("warn", 1.0), c.get("crit", 2.0)), f"5-min load/core {r:.2f}"

def c_tcp(c, st):
    try:
        t = time.time(); socket.create_connection((c["host"], c["port"]), c.get("timeout", 5)).close()
        return OK, f"{c['host']}:{c['port']} open ({(time.time()-t)*1000:.0f} ms)"
    except OSError as e:
        return CRIT, f"{c['host']}:{c['port']} unreachable: {e}"

def c_http(c, st):
    t = time.time()
    try:
        r = urllib.request.urlopen(c["url"], timeout=c.get("timeout", 10)); code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        return CRIT, f"{c['url']} failed: {e}"
    ms = (time.time() - t) * 1000
    if code != c.get("expect", 200): return CRIT, f"{c['url']} returned {code}"
    return (WARN if ms > c.get("slow_ms", 3000) else OK), f"{c['url']} {code} in {ms:.0f} ms"

def c_service(c, st):
    try:
        out = subprocess.run(["systemctl", "is-active", c["unit"]], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as e:
        return WARN, f"cannot query {c['unit']}: {e}"
    return (OK if out == "active" else CRIT), f"{c['unit']} is {out or 'unknown'}"

def c_cert(c, st):
    try:
        with socket.create_connection((c["host"], c.get("port", 443)), 8) as s, \
             ssl.create_default_context().wrap_socket(s, server_hostname=c["host"]) as w:
            days = (ssl.cert_time_to_seconds(w.getpeercert()["notAfter"]) - time.time()) / 86400
    except Exception as e:
        return CRIT, f"{c['host']} TLS check failed: {e}"
    return lvl(days, c.get("warn_days", 21), c.get("crit_days", 7), high=False), f"{c['host']} cert expires in {days:.0f} d"

def c_fileage(c, st):
    try: age = (time.time() - os.path.getmtime(c["path"])) / 3600
    except OSError: return CRIT, f"{c['path']} missing"
    return lvl(age, c.get("warn_h", 26), c.get("crit_h", 50)), f"{c['path']} last updated {age:.1f} h ago"

def c_log(c, st):
    path, rx = c["path"], re.compile(c["pattern"])
    try: size = os.path.getsize(path)
    except OSError: return WARN, f"{path} unreadable"
    off = st.setdefault("offset", size)
    if size < off: off = 0                      # rotated
    with open(path, "rb") as f:
        f.seek(off); data = f.read(2_000_000).decode("utf-8", "replace")
    st["offset"] = off + len(data.encode())
    hits = [l for l in data.splitlines() if rx.search(l)]
    return lvl(len(hits), c.get("warn", 1), c.get("crit", 10)), f"{len(hits)} match(es) in new log lines" + (f"; last: {hits[-1][:120]}" if hits else "")

CHECKS = {"disk": c_disk, "memory": c_mem, "load": c_load, "tcp": c_tcp, "http": c_http,
          "service": c_service, "cert": c_cert, "file_age": c_fileage, "log": c_log}

# ---------------------------------------------------------------- watch
class Watch:
    def __init__(self, cfg, now=time.time):
        self.cfg, self.now = cfg, now
        self.state, self.incidents, self.sent = {}, [], []
        self.interval = cfg.get("base_interval", 300)
        self.remed = {}                           # name -> [timestamps]
        self.log_path = cfg.get("duty_log", "nightwatch.log.jsonl")
        self._prev = self._last_hash()

    # tamper-evident duty log
    def _last_hash(self):
        try:
            return json.loads(open(self.log_path).read().strip().splitlines()[-1])["hash"]
        except Exception:
            return "0" * 64

    def log(self, event, **data):
        rec = {"t": round(self.now(), 1), "event": event, "data": data, "prev": self._prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        self._prev = rec["hash"]
        with open(self.log_path, "a") as f: f.write(json.dumps(rec) + "\n")

    @staticmethod
    def verify(path):
        prev = "0" * 64
        for i, l in enumerate(open(path), 1):
            r = json.loads(l); h = r.pop("hash")
            if r["prev"] != prev or hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest() != h:
                return False, i
            prev = h
        return True, 0

    # alerting with self rate-limit
    def notify(self, level, subject, body):
        t = self.now(); self.sent = [x for x in self.sent if t - x < 3600]
        if len(self.sent) >= self.cfg.get("max_alerts_per_hour", 20) and level < CRIT:
            self.log("alert_suppressed", subject=subject); return
        self.sent.append(t)
        line = f"[{NAME[level]}] {subject} - {body}"; print(line, flush=True); self.log("alert", level=NAME[level], subject=subject, body=body)
        n = self.cfg.get("notify", {})
        try:
            if n.get("webhook"):
                req = urllib.request.Request(n["webhook"], json.dumps({"text": line}).encode(), {"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=10)
            if n.get("email"):
                e = n["email"]; m = EmailMessage(); m["Subject"], m["From"], m["To"] = f"[{NAME[level]}] {subject}", e["from"], e["to"]
                m.set_content(body)
                with smtplib.SMTP(e["host"], e.get("port", 25), timeout=15) as s:
                    if e.get("starttls"): s.starttls()
                    if e.get("user"): s.login(e["user"], e["password"])
                    s.send_message(m)
        except Exception as ex:
            self.log("notify_failed", error=str(ex))

    def remediate(self, name):
        r, t = self.cfg.get("remediation", {}), self.now()
        if not self.cfg.get("remediation_enabled", False) or name not in r: return
        a = r[name]; hist = [x for x in self.remed.get(name, []) if t - x < 12 * 3600]
        if len(hist) >= a.get("max_per_shift", 2) or (hist and t - hist[-1] < a.get("cooldown_min", 30) * 60):
            return
        self.remed[name] = hist + [t]
        try:
            p = subprocess.run(a["cmd"], capture_output=True, text=True, timeout=60)   # list argv, no shell
            self.log("remediation", check=name, cmd=a["cmd"], rc=p.returncode)
            self.notify(WARN, f"{name}: ran approved remediation", f"{' '.join(a['cmd'])} -> rc {p.returncode}")
        except Exception as ex:
            self.log("remediation_failed", check=name, error=str(ex))

    def tick(self):
        t, confirm, remind = self.now(), self.cfg.get("confirm", 2), self.cfg.get("remind_hours", 4) * 3600
        for c in self.cfg["checks"]:
            n = c.get("name") or f"{c['type']}:{c.get('path') or c.get('host') or c.get('unit') or c.get('url') or ''}"
            s = self.state.setdefault(n, {"level": OK, "pend": OK, "count": 0, "since": t, "alerted": 0})
            try: raw, detail = CHECKS[c["type"]](c, s)
            except Exception as ex: raw, detail = WARN, f"check error: {ex}"
            s["detail"] = detail
            if raw == s["level"]:
                s["pend"], s["count"] = raw, 0
                if raw > OK and t - s["alerted"] > remind:
                    s["alerted"] = t; self.notify(raw, f"{n} still {NAME[raw]}", detail)
                continue
            s["count"] = s["count"] + 1 if raw == s["pend"] else 1
            s["pend"] = raw
            if s["count"] < confirm: continue          # flap suppression: must persist for `confirm` polls
            old = s["level"]; s["level"], s["since"], s["count"], s["alerted"] = raw, t, 0, t
            self.log("transition", check=n, frm=NAME[old], to=NAME[raw], detail=detail)
            if raw > OK:
                inc = next((i for i in self.incidents if i["check"] == n and i["end"] is None), None)
                if inc: inc["peak"] = max(inc["peak"], raw)
                else: self.incidents.append({"check": n, "start": t, "end": None, "peak": raw, "detail": detail})
                self.notify(raw, f"{n} {NAME[raw]}", detail)
                if raw == CRIT: self.remediate(n)
            else:
                for i in self.incidents:
                    if i["check"] == n and i["end"] is None: i["end"] = t
                self.notify(OK, f"{n} recovered", detail)
        bad = any(s["level"] > OK for s in self.state.values())
        b = self.cfg.get("base_interval", 300)
        # tighten while anything is wrong; otherwise return to base, then gently back off when quiet
        self.interval = self.cfg.get("alert_interval", 60) if bad else (b if self.interval < b else min(self.cfg.get("max_interval", 900), int(self.interval * 1.25)))
        hb = self.cfg.get("heartbeat_file")
        if hb: open(hb, "w").write(str(int(t)))
        return self.interval

    def report(self, path=None):
        fmt = lambda x: datetime.fromtimestamp(x).strftime("%H:%M") if x else "ongoing"
        L = ["# Night shift handoff", f"Generated {datetime.fromtimestamp(self.now()):%Y-%m-%d %H:%M}", ""]
        cur = [(k, v) for k, v in self.state.items() if v["level"] > OK]
        L += ["## Open issues (action needed)" if cur else "## All clear at handoff"]
        L += [f"- **{k}** {NAME[v['level']]} since {fmt(v['since'])}: {v['detail']}" for k, v in cur]
        L += ["", "## Incidents this shift"] + ([f"- {i['check']}: {fmt(i['start'])}-{fmt(i['end'])}, peak {NAME[i['peak']]} - {i['detail']}" for i in self.incidents] or ["- none"])
        L += ["", f"Remediations run: {sum(len(v) for v in self.remed.values())}", f"Alerts sent: {len(self.sent)}",
              f"Duty log integrity: {'OK' if self.verify(self.log_path)[0] else 'BROKEN'}"]
        txt = "\n".join(L)
        if path: open(path, "w").write(txt)
        return txt

# ---------------------------------------------------------------- shift loop
def in_shift(cfg, dt):
    sh = cfg.get("shift")
    if not sh: return True
    a, b = sh["start"], sh["end"]; hm = dt.strftime("%H:%M")
    return (a <= hm < b) if a < b else (hm >= a or hm < b)

def run(cfg):
    w, stop, was = Watch(cfg), [False], False
    for s in (signal.SIGTERM, signal.SIGINT): signal.signal(s, lambda *_: stop.__setitem__(0, True))
    w.log("on_duty", pid=os.getpid())
    while not stop[0]:
        if in_shift(cfg, datetime.now()):
            was = True; time.sleep(min(w.tick(), 3600)) if not stop[0] else None
        else:
            if was:
                w.report(cfg.get("report_path", "handoff.md")); w.incidents.clear(); w.remed.clear(); was = False
                w.log("off_duty")
            time.sleep(30)
    w.report(cfg.get("report_path", "handoff.md")); w.log("stopped")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["run", "once", "report", "verify"])
    ap.add_argument("-c", "--config", default="config.json"); a = ap.parse_args()
    cfg = json.load(open(a.config))
    if a.cmd == "run": run(cfg)
    elif a.cmd == "once": w = Watch(cfg); w.tick(); w.tick(); print(w.report())
    elif a.cmd == "verify": print(Watch.verify(cfg.get("duty_log", "nightwatch.log.jsonl")))
    else: print(Watch(cfg).report())

if __name__ == "__main__":
    main()
