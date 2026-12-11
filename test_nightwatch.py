import json, os, socket, tempfile, unittest
import nightwatch as nw

class Clock:
    t = 1_000_000.0
    def __call__(self): return self.t

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.clk = Clock()
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(50); self.s, self.port = s, s.getsockname()[1]
        self.cfg = {"duty_log": os.path.join(self.d, "l.jsonl"), "confirm": 2, "remind_hours": 1,
                    "checks": [{"type": "tcp", "host": "127.0.0.1", "port": self.port, "name": "svc"}]}
        self.w = nw.Watch(self.cfg, self.clk)

    def test_flap_suppression_and_recovery(self):
        self.s.close()
        self.w.tick(); self.assertEqual(self.w.state["svc"]["level"], nw.OK)      # 1st failure: not alarmed yet
        self.w.tick(); self.assertEqual(self.w.state["svc"]["level"], nw.CRIT)    # confirmed
        self.assertEqual(self.w.interval, 60)                                      # tightened
        self.assertEqual(len(self.w.sent), 1)
        self.w.tick(); self.assertEqual(len(self.w.sent), 1)                       # no repeat spam
        self.clk.t += 3700; self.w.tick()                                          # reminder after remind_hours
        self.assertEqual(open(self.cfg["duty_log"]).read().count('"event": "alert"'), 2)
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", self.port)); s.listen(50)
        self.w.tick(); self.w.tick(); self.assertEqual(self.w.state["svc"]["level"], nw.OK)
        self.assertIsNotNone(self.w.incidents[0]["end"]); s.close()

    def test_backoff_when_quiet(self):
        for _ in range(8): self.w.tick()
        self.assertGreater(self.w.interval, 300); self.assertLessEqual(self.w.interval, 900)

    def test_log_chain_tamper(self):
        self.w.log("a"); self.w.log("b"); self.assertTrue(nw.Watch.verify(self.cfg["duty_log"])[0])
        L = open(self.cfg["duty_log"]).read().replace('"a"', '"x"'); open(self.cfg["duty_log"], "w").write(L)
        self.assertFalse(nw.Watch.verify(self.cfg["duty_log"])[0])

    def test_remediation_off_by_default_and_capped(self):
        self.cfg["remediation"] = {"svc": {"cmd": ["true"], "max_per_shift": 1}}
        self.w.remediate("svc"); self.assertEqual(self.w.remed, {})
        self.cfg["remediation_enabled"] = True
        self.w.remediate("svc"); self.w.remediate("svc"); self.assertEqual(len(self.w.remed["svc"]), 1)

    def test_report(self):
        self.s.close(); self.w.tick(); self.w.tick()
        self.assertIn("Open issues", self.w.report())

if __name__ == "__main__": unittest.main()
