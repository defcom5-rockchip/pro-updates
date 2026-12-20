# SPDX-License-Identifier: GPL-3.0-or-later
"""The window's section ⑤: what it shows and offers for each state of yt-dlp and Deno.
The window module is loaded with a stand-in for GTK (only its plain functions are used);
the helper's code is the real one, with its paths in a temp dir and GitHub stubbed.

    python3 -m unittest discover -s tests
"""
import hashlib, importlib.machinery, importlib.util, json, os, sys, tempfile, time, types, unittest, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


class _Classes(types.ModuleType):
    def __getattr__(self, name): return type(name, (), {})


gi = types.ModuleType("gi"); gi.require_version = lambda *a: None
gi.repository = types.ModuleType("gi.repository")
for lib in ("Gtk", "GLib", "Gdk"): setattr(gi.repository, lib, _Classes(lib))
saved_gi = {k: sys.modules.get(k) for k in ("gi", "gi.repository")}
sys.modules.update({"gi": gi, "gi.repository": gi.repository})
try:
    W = load("pro_updates_window", os.path.join(ROOT, "pro-updates-gui.py"))
finally:
    for k, v in saved_gi.items():
        if v is None: sys.modules.pop(k, None)
        else: sys.modules[k] = v
H = load("helper_for_window", os.path.join(ROOT, "pro-updates-helper"))

TAG, NEWER = "2026.12.18.232715", "2026.12.19.010101"
ARCH = os.uname().machine


class Window(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); t = self.tmp.name
        self.saved = {k: getattr(H, k) for k in ("TOOLS_JSON", "TOOLS_STATE", "latest_tag", "https_get", "sig_ok")}
        self.saved_code, self.saved_wait = W.helper_code, W.TOOLS_WAIT
        W.helper_code = lambda: H
        H.TOOLS_STATE = os.path.join(t, "state")
        os.makedirs(os.path.join(t, "bin"))
        with open(os.path.join(ROOT, "data", "tools.json")) as fh: self.tools = json.load(fh)
        self.yt, self.deno = os.path.join(t, "bin", "yt-dlp"), os.path.join(t, "bin", "deno")
        self.tools["yt-dlp"]["dest"], self.tools["deno"]["dest"] = self.yt, self.deno
        self.deno_pin = b"pinned deno"
        self.tools["deno"]["builds"] = {ARCH: {"url": "https://example.invalid/deno.zip", "zip_sha256": "0" * 64,
                                               "member": "deno", "size": len(self.deno_pin),
                                               "sha256": hashlib.sha256(self.deno_pin).hexdigest()}}
        H.TOOLS_JSON = os.path.join(t, "tools.json"); self.write_tools()
        self.latest = b"latest yt-dlp"
        self.github(TAG)

    def tearDown(self):
        for k, v in self.saved.items(): setattr(H, k, v)
        W.helper_code = self.saved_code
        self.tmp.cleanup()

    def write_tools(self):
        with open(H.TOOLS_JSON, "w") as fh: json.dump(self.tools, fh)

    def github(self, tag, sig=True, error=None):
        sums = f"{hashlib.sha256(self.latest).hexdigest()}  yt-dlp\n".encode()
        def latest_tag(repo):
            if error: raise error
            return tag
        H.latest_tag = latest_tag
        H.https_get = lambda url, limit: sums if url.endswith("SHA2-256SUMS") else b"sig"
        H.sig_ok = lambda *a: sig

    def put(self, path, body, mode=0o755, record=None, tool=None):
        with open(path, "wb") as fh: fh.write(body)
        os.chmod(path, mode)
        if record: H.write_state(tool, hashlib.sha256(body).hexdigest(), record)

    def rows(self):
        scan = W.tools_scan()
        self.assertIsNone(scan["error"])
        return {r["tool"]: r for r in scan["rows"]}

    def check(self, tool, offer, *words):
        r = self.rows()[tool]
        self.assertEqual(r["offer"], offer, r)
        for w in words: self.assertIn(w, r["text"])

    # ── yt-dlp ───────────────────────────────────────────────────────────
    def test_yt_dlp_missing(self): self.check("yt-dlp", "unticked", "Install the yt-dlp nightly " + TAG)

    def test_yt_dlp_current(self):
        self.put(self.yt, self.latest)
        self.check("yt-dlp", None, "✓", TAG)

    def test_yt_dlp_ours_and_older(self):
        self.put(self.yt, b"older", record="2026.12.01.000000", tool="yt-dlp")
        self.check("yt-dlp", "ticked", "2026.12.01.000000 → " + TAG)

    def test_yt_dlp_foreign_files_are_offered_unticked_and_never_run(self):
        marker = os.path.join(self.tmp.name, "ran")
        for body, mode in ((f"#!/bin/sh\ntouch {marker}\n".encode(), 0o755),   # a program
                           (b"no exec bit", 0o644),                             # downloaded without chmod
                           (b"\x7fELF wrong architecture", 0o755)):             # cannot be run here
            with self.subTest(mode=oct(mode)):
                self.put(self.yt, body, mode)
                self.check("yt-dlp", "unticked", "Replace", "not installed by Pro Updates")
        self.assertFalse(os.path.exists(marker), "the window ran a file it found")

    def test_yt_dlp_unreadable_foreign_file_is_replace(self):
        self.put(self.yt, b"secret", 0o000)
        if os.access(self.yt, os.R_OK): self.skipTest("running as root")
        self.check("yt-dlp", "unticked", "Replace")

    def test_yt_dlp_never_offered_backwards(self):
        self.put(self.yt, b"newer", record=NEWER, tool="yt-dlp")
        self.check("yt-dlp", None, "not going back")

    def test_yt_dlp_bad_signature_is_not_called_offline(self):
        self.github(TAG, sig=False)
        r = self.rows()["yt-dlp"]
        self.assertIsNone(r["offer"]); self.assertIn("no good signature", r["text"]); self.assertNotIn("reach", r["text"])

    def test_yt_dlp_error_without_a_message_is_named(self):
        self.github(TAG, error=ConnectionError())
        self.check("yt-dlp", None, "couldn't reach GitHub", "ConnectionError")

    def test_yt_dlp_offline(self):
        self.github(TAG, error=urllib.error.URLError("no route"))
        self.check("yt-dlp", None, "couldn't reach GitHub")

    # ── Deno ─────────────────────────────────────────────────────────────
    def test_deno_pinned(self):
        self.put(self.deno, self.deno_pin)
        self.check("deno", None, "✓ Deno")

    def test_deno_ours_older(self):
        self.put(self.deno, b"deno 2.0", record="2.0.0", tool="deno")
        self.check("deno", "ticked", "2.0.0 → ")

    def test_deno_foreign(self):
        self.put(self.deno, b"someone's deno", 0o644)
        self.check("deno", "unticked", "Replace", "not installed by Pro Updates")

    def test_deno_offered_ticked_with_our_yt_dlp(self):
        self.put(self.yt, self.latest, record=TAG, tool="yt-dlp")
        self.check("deno", "ticked", "Install Deno", "yt-dlp needs it")

    def test_deno_unticked_with_someone_elses_yt_dlp(self):
        self.put(self.yt, self.latest)
        self.check("deno", "unticked", "Install Deno")

    def test_deno_removed_after_install_is_unticked(self):
        self.put(self.yt, self.latest, record=TAG, tool="yt-dlp")
        H.write_state("deno", hashlib.sha256(self.deno_pin).hexdigest(), "2.9.9")   # installed once, then removed
        self.check("deno", "unticked", "Install Deno")

    def test_deno_without_yt_dlp_is_unticked(self):
        self.check("deno", "unticked", "Install Deno")

    def test_deno_no_pin_for_this_arch(self):
        self.tools["deno"]["builds"] = {"riscv128": self.tools["deno"]["builds"][ARCH]}; self.write_tools()
        self.check("deno", None, "no build is pinned")

    def test_slow_github_still_shows_deno(self):
        def slow(repo): time.sleep(1.5); raise urllib.error.URLError("late")   # the thread must not go on to the network
        H.latest_tag = slow; W.TOOLS_WAIT = 0.2
        try:
            rows = self.rows()
        finally:
            W.TOOLS_WAIT = self.saved_wait
        self.assertIsNone(rows["yt-dlp"]["offer"]); self.assertIn("no answer within 0.2 s", rows["yt-dlp"]["text"])
        self.assertIn("deno", rows)

    def test_run_reports_files_that_cannot_start(self):
        p = os.path.join(self.tmp.name, "not-a-program"); self.put(p, b"no exec bit", 0o644)
        r = W.run([p, "--version"])
        self.assertEqual(r.returncode, 126)

    def test_loading_the_helper_writes_no_bytecode(self):
        d = os.path.join(self.tmp.name, "libexec"); os.makedirs(d)
        copy = os.path.join(d, "pro-updates-helper")
        with open(os.path.join(ROOT, "pro-updates-helper"), "rb") as src, open(copy, "wb") as dst: dst.write(src.read())
        saved = (W.HELPER, sys.dont_write_bytecode)
        W.HELPER, sys.dont_write_bytecode = copy, False
        try:
            self.saved_code()
        finally:
            W.HELPER, sys.dont_write_bytecode = saved
        self.assertEqual(os.listdir(d), ["pro-updates-helper"])

    def test_scan_backstop_still_takes_a_late_answer(self):
        saved = (W.tools_scan, W.TOOLS_WAIT)
        answer = {"error": None, "rows": [{"tool": "deno", "offer": None, "text": "late"}]}
        W.tools_scan, W.TOOLS_WAIT = (lambda: time.sleep(0.5) or answer), 0.1      # after TOOLS_WAIT, within the backstop
        try:
            got = W.tools_scan_started()()
        finally:
            W.tools_scan, W.TOOLS_WAIT = saved
        self.assertEqual(got, answer)

    def test_scan_has_a_backstop(self):
        saved = (W.tools_scan, W.TOOLS_WAIT)
        W.tools_scan, W.TOOLS_WAIT = (lambda: time.sleep(3) or {"error": None, "rows": []}), -29.8   # waits 0.2 s
        try:
            got = W.tools_scan_started()()
        finally:
            W.tools_scan, W.TOOLS_WAIT = saved
        self.assertEqual(got["rows"], []); self.assertIn("did not finish", got["error"])

    # ── Apply: a dismissed password dialog stops the later password steps ──
    def apply(self, rcs, apt=True, tools=True, gated=False):
        class CB:
            def __init__(cb, active=True, **kw): cb.__dict__.update(kw); cb.active = active
            def get_active(cb): return cb.active
        app = object.__new__(W.App)
        log, prompts = [], []
        app.logln, app._job, app._flathub_ok = log.append, (lambda fn: fn()), (lambda: True)
        def stream(cmd):
            if cmd[:1] == ["pkexec"]: prompts.append(cmd[2])
            return rcs.get(cmd[2] if cmd[:1] == ["pkexec"] else cmd[0], 0)
        app.stream = stream
        app.checks = {"gated": [CB(appid="org.videolan.VLC")] if gated else [], "flatpak": [],
                      "apt": [CB(pkgname="bash"), CB(pkgname="zsh", active=apt != "some")] if apt else [CB(pkgname="bash", active=False)], "tools": [CB(tool="deno"), CB(tool="yt-dlp")] if tools else []}
        saved = (W.split_by_transport, W.have, W.run)
        W.split_by_transport, W.have = (lambda p: (p, {}, {})), (lambda c: c != "flatpak")
        W.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")
        try:
            app.on_apply()
        finally:
            W.split_by_transport, W.have, W.run = saved
        return prompts, log

    def test_apply_dismissed_apt_password_skips_the_tools(self):
        prompts, log = self.apply({"upgrade-all": 126})
        self.assertEqual(prompts, ["upgrade-all"]); self.assertTrue(any("⑤ yt-dlp/Deno skipped" in l for l in log), log)
        self.assertIn("❌ finished with failures: apt, ⑤ yt-dlp/Deno (skipped)", log)

    def test_apply_dismissed_flatpak_password_skips_the_rest(self):
        prompts, log = self.apply({"install-flatpak": 126}, apt="some", gated=True)   # a partial selection has a pre-flight
        self.assertEqual(prompts, ["install-flatpak"])
        self.assertTrue(any(l.startswith("❌ finished with failures:") and "apt (skipped)" in l and "⑤ yt-dlp/Deno (skipped)" in l
                            for l in log), log)
        self.assertFalse(any(l.startswith("apt: updating") or l.startswith("pre-flight") for l in log), log)

    def test_apply_dismissed_without_apt_names_no_apt(self):
        _, log = self.apply({"install-flatpak": 126}, apt=False, gated=True)
        self.assertIn("❌ finished with failures: Flathub, ⑤ yt-dlp/Deno (skipped)", log)

    def test_apply_failed_apt_still_offers_the_tools(self):
        prompts, _ = self.apply({"upgrade-all": 100})
        self.assertEqual(prompts, ["upgrade-all", "install-tools"])

    def test_apply_tools_failure_is_named_once(self):
        prompts, log = self.apply({"install-tools": 1}, apt=False)
        self.assertEqual(prompts, ["install-tools"]); self.assertIn("❌ finished with failures: ⑤ yt-dlp/Deno", log)

    # ── the scan as a whole ──────────────────────────────────────────────
    def test_scan_never_raises(self):
        with open(H.TOOLS_JSON, "w") as fh: fh.write("{not json")
        scan = W.tools_scan()
        self.assertEqual(scan["rows"], []); self.assertIn("JSONDecodeError", scan["error"])


if __name__ == "__main__":
    unittest.main()
