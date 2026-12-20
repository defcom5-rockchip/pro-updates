# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the helper's tool installs (yt-dlp nightly, pinned Deno). No root and no
network: downloads come from a table, the test run as "nobody" becomes a plain run of
the staged file, and every path points into a temp dir. The signature tests use a real
yt-dlp nightly checksum list and its signature (tests/fixtures) with the pinned key in
data/keys, through the build machine's gpgv.

    python3 -m unittest discover -s tests
"""
import base64, fcntl, hashlib, importlib.machinery, importlib.util, io, json, os, subprocess, tempfile, threading, unittest, urllib.error, urllib.request, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
loader = importlib.machinery.SourceFileLoader("helper_tools", os.path.join(ROOT, "pro-updates-helper"))
spec = importlib.util.spec_from_loader("helper_tools", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)

KEYRING = os.path.join(ROOT, "data", "keys", "yt-dlp.pgp")
FPR = "AC0CBBE6848D6A873464AF4E57CF65933B5A7581"
FIX = os.path.join(HERE, "fixtures", "yt-dlp-2026.12.18.232715.SHA2-256SUMS")
TAG = "2026.12.18.232715"
REPO = "yt-dlp/yt-dlp-nightly-builds"
BASE = f"https://github.com/{REPO}/releases/download/{TAG}/"


def read(path):
    with open(path, "rb") as fh: return fh.read()


def script(text):
    return ("#!/bin/sh\n" + text + "\n").encode()


class Tools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.saved = {k: getattr(H, k) for k in ("TOOLS_JSON", "TOOLS_STATE", "STAGE", "BACKUPS", "PYTHON", "DEADLINE",
                                                 "https_get", "latest_tag", "self_test", "sig_ok", "say", "_opener")}
        self.said = []
        H.say = lambda text, err=False: self.said.append(text)
        H.TOOLS_STATE, H.STAGE, H.BACKUPS = (os.path.join(t, d) for d in ("state", "stage", "backups"))
        H.PYTHON = "/bin/sh"                      # the staged fake yt-dlp is a shell script
        os.makedirs(os.path.join(t, "bin"))
        self.yt_dest, self.deno_dest = os.path.join(t, "bin", "yt-dlp"), os.path.join(t, "bin", "deno")
        with open(os.path.join(ROOT, "data", "tools.json")) as fh: tools = json.load(fh)
        tools["yt-dlp"]["dest"], tools["yt-dlp"]["keyring"] = self.yt_dest, KEYRING
        tools["deno"]["dest"] = self.deno_dest
        self.tools = tools
        H.TOOLS_JSON = os.path.join(t, "tools.json")
        self.write_tools()
        self.web, self.fetched = {}, []
        def get(url, limit):
            self.fetched.append(url)
            if url not in self.web: raise urllib.error.URLError("not in the test table")
            if len(self.web[url]) > limit: raise H.ToolError("too large")
            return self.web[url]
        H.https_get = get
        H.latest_tag = lambda repo: TAG
        # the real test run switches to nobody, which needs root: here the staged file just runs
        H.self_test = lambda argv: subprocess.run(argv, capture_output=True, text=True, check=True).stdout

    def tearDown(self):
        for k, v in self.saved.items(): setattr(H, k, v)
        self.tmp.cleanup()

    def write_tools(self):
        with open(H.TOOLS_JSON, "w") as fh: json.dump(self.tools, fh)

    # a nightly whose checksum list we "sign" by trusting sig_ok (the real signature is tested apart)
    def nightly(self, body, tag=TAG):
        sums = f"{hashlib.sha256(body).hexdigest()}  yt-dlp\n{'1' * 64}  yt-dlp_linux\n".encode()
        self.web.update({BASE + "SHA2-256SUMS": sums, BASE + "SHA2-256SUMS.sig": b"sig", BASE + "yt-dlp": body})
        H.sig_ok = lambda sums_, sig, keyring, fpr: sig == b"sig" and fpr == FPR and keyring == KEYRING
        return body

    def old_yt(self, body=b"old"):
        with open(self.yt_dest, "wb") as fh: fh.write(body)
        H.write_state("yt-dlp", hashlib.sha256(body).hexdigest(), "old")

    # ── tools.json ───────────────────────────────────────────────────────
    def test_shipped_tools_json_is_valid(self):
        H.TOOLS_JSON = os.path.join(ROOT, "data", "tools.json")
        t = H.load_tools()
        self.assertEqual(t["yt-dlp"]["fingerprint"], FPR)
        self.assertEqual(t["yt-dlp"]["dest"], "/usr/local/bin/yt-dlp")
        self.assertEqual(t["deno"]["dest"], "/usr/local/bin/deno")

    def test_tools_json_rejects_bad_values(self):
        cases = [("yt-dlp", "fingerprint", "57CF65933B5A7581"), ("yt-dlp", "repo", "../x"),
                 ("yt-dlp", "dest", "usr/local/bin/yt-dlp"), ("yt-dlp", "dest", "/usr/local/bin/../bin/yt-dlp"),
                 ("yt-dlp", "asset", "yt-dlp/../x"), ("yt-dlp", "min_tag", "latest"), ("yt-dlp", "min_tag", "\u0662\u0660\u0662\u0666.12.18"),
                 ("deno", "version", "latest")]
        for tool, key, value in cases:
            with self.subTest(key=key, value=value):
                self.setUp_tools()
                self.tools[tool][key] = value; self.write_tools()
                with self.assertRaises(H.ToolError): H.load_tools()
        for key, value in (("url", "http://github.com/x.zip"), ("zip_sha256", "abc"), ("sha256", "Z" * 64), ("size", 0)):
            with self.subTest(key=key):
                self.setUp_tools()
                self.tools["deno"]["builds"]["aarch64"][key] = value; self.write_tools()
                with self.assertRaises(H.ToolError): H.load_tools()

    def setUp_tools(self):
        with open(os.path.join(ROOT, "data", "tools.json")) as fh: self.tools = json.load(fh)

    # ── the pinned key and the real signature ────────────────────────────
    def test_keyring_is_the_armored_key(self):
        lines = read(os.path.join(ROOT, "data", "keys", "yt-dlp-public.key.asc")).decode().splitlines()
        body = lines[lines.index("") + 1:]
        b64 = "".join(l for l in body if not l.startswith(("=", "-----")))
        self.assertEqual(base64.b64decode(b64), read(KEYRING))

    def test_real_signature(self):
        sums, sig = read(FIX), read(FIX + ".sig")
        self.assertTrue(self.saved["sig_ok"](sums, sig, KEYRING, FPR))
        self.assertFalse(self.saved["sig_ok"](sums.replace(b"yt-dlp_linux", b"yt-dlp_linuy"), sig, KEYRING, FPR))
        self.assertFalse(self.saved["sig_ok"](sums, sig, KEYRING, "0" * 40))
        self.assertFalse(self.saved["sig_ok"](sums, b"not a signature", KEYRING, FPR))

    def test_sums_entry(self):
        sums = read(FIX)
        self.assertRegex(H.sums_entry(sums, "yt-dlp"), r"^[0-9a-f]{64}$")
        self.assertNotEqual(H.sums_entry(sums, "yt-dlp"), H.sums_entry(sums, "yt-dlp_linux"))
        with self.assertRaises(H.ToolError): H.sums_entry(sums, "yt-dlp.exe.missing")
        with self.assertRaises(H.ToolError): H.sums_entry(b"a" * 64 + b"  yt-dlp\n" + b"b" * 64 + b"  yt-dlp\n", "yt-dlp")
        with self.assertRaises(H.ToolError): H.sums_entry(b"xyz  yt-dlp\n", "yt-dlp")

    def test_https_only(self):
        H._opener = lambda *a: self.fail("an http URL must be refused before any connection")
        with self.assertRaisesRegex(H.ToolError, "not an https URL"): self.saved["https_get"]("http://github.com/x", 10)
        with self.assertRaisesRegex(H.ToolError, "refusing a redirect"):
            H._HttpsRedirects().redirect_request(None, None, 302, "Found", {}, "http://example.com/x")

    def fake_web(self, chunks):
        """_opener for the real https_get: the response yields these chunks."""
        class R:
            def __init__(s): s.parts = list(chunks)
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def read1(s, n): return s.parts.pop(0)[:n] if s.parts else b""
        def open_(o, req, timeout=None):
            self.assertEqual(timeout, 30)                         # every socket read is bounded
            return R()
        H._opener = lambda *a: type("O", (), {"open": open_})()

    def test_download_size_cap(self):
        self.fake_web([b"x" * 6, b"y" * 6])
        self.assertEqual(self.saved["https_get"]("https://a.example/f", 12), b"x" * 6 + b"y" * 6)
        self.fake_web([b"x" * 6, b"y" * 6, b"z"])
        with self.assertRaisesRegex(H.ToolError, "larger than 12 bytes"): self.saved["https_get"]("https://a.example/f", 12)

    def test_download_deadline(self):
        H.DEADLINE = -1                          # every chunk arrives "too late"
        self.fake_web([b"slow", b"slower"])
        with self.assertRaisesRegex(H.ToolError, "not complete after"): self.saved["https_get"]("https://a.example/f", 100)

    def test_latest_tag_reads_the_redirect(self):
        real = self.saved["latest_tag"]
        def opener(loc, code=302):
            class O:
                def open(self, req, timeout=None):
                    assert timeout == 30, timeout
                    raise urllib.error.HTTPError(req.full_url, code, "Found", {"Location": loc}, None)
            return O()
        orig = H.urllib.request.build_opener
        try:
            H.urllib.request.build_opener = lambda *a: opener(f"https://github.com/{REPO}/releases/tag/{TAG}")
            self.assertEqual(real(REPO), TAG)
            for loc in (f"https://github.com/{REPO}/releases/tag/../../x", f"https://evil.example/{REPO}/releases/tag/{TAG}",
                        f"https://github.com/{REPO}/releases/tag/latest", ""):
                with self.subTest(loc=loc):
                    H.urllib.request.build_opener = lambda *a, loc=loc: opener(loc)
                    with self.assertRaisesRegex(H.ToolError, "no release tag"): real(REPO)
            good = f"https://github.com/{REPO}/releases/tag/{TAG}"
            H.urllib.request.build_opener = lambda *a: opener(good, code=200)      # only a redirect code counts
            with self.assertRaisesRegex(H.ToolError, "no release tag"): real(REPO)
            H.urllib.request.build_opener = lambda *a: type("O", (), {"open": lambda s, req, timeout=None: None})()
            with self.assertRaisesRegex(H.ToolError, "expected a redirect"): real(REPO)
        finally:
            H.urllib.request.build_opener = orig

    # ── install-tools yt-dlp ─────────────────────────────────────────────
    def test_yt_dlp_installs_and_records(self):
        self.old_yt()
        body = self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        self.assertEqual(read(self.yt_dest), body)
        self.assertEqual(os.stat(self.yt_dest).st_mode & 0o7777, 0o755)
        self.assertEqual(H.read_state("yt-dlp"), {"sha256": hashlib.sha256(body).hexdigest(), "version": TAG})
        self.assertEqual(os.listdir(os.path.dirname(self.yt_dest)), ["yt-dlp"])      # no temp file left
        self.assertFalse(os.path.exists(H.BACKUPS))                                   # it was ours: no backup

    def test_yt_dlp_current_downloads_nothing_more(self):
        body = self.nightly(script(f"echo {TAG}"))
        with open(self.yt_dest, "wb") as fh: fh.write(body)
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        self.assertNotIn(BASE + "yt-dlp", self.fetched)
        self.assertEqual(H.read_state("yt-dlp")["version"], TAG)

    def refused(self, fn, why):
        """fn() must return 1 with a refusal that names why."""
        self.said.clear()
        self.assertEqual(fn(), 1, self.said)
        msg = [l for l in self.said if l.startswith("refused, nothing changed:")]
        self.assertTrue(msg and why in msg[-1], f"expected a refusal naming {why!r}, got {self.said}")

    def assert_yt_unchanged(self):
        self.assertEqual(read(self.yt_dest), b"old")
        self.assertEqual(H.read_state("yt-dlp")["version"], "old")
        self.assertEqual(os.listdir(os.path.dirname(self.yt_dest)), ["yt-dlp"])

    def test_yt_dlp_bad_signature_changes_nothing(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        H.sig_ok = lambda *a: False
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "no good signature")
        self.assertNotIn(BASE + "yt-dlp", self.fetched)
        self.assert_yt_unchanged()

    def test_yt_dlp_tampered_download_changes_nothing(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.web[BASE + "yt-dlp"] = script(f"echo {TAG}; echo evil")
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "does not match its signed checksum")
        self.assert_yt_unchanged()

    def test_yt_dlp_that_does_not_run_changes_nothing(self):
        self.old_yt(); self.nightly(script("exit 3"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "exit status 3")
        self.assert_yt_unchanged()

    def test_yt_dlp_with_the_wrong_version_changes_nothing(self):
        self.old_yt(); self.nightly(script("echo 2020.01.01"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "expected " + TAG)
        self.assert_yt_unchanged()

    def test_yt_dlp_offline_changes_nothing(self):
        self.old_yt()
        H.latest_tag = lambda repo: (_ for _ in ()).throw(urllib.error.URLError("offline"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "offline")
        self.assert_yt_unchanged()

    def test_yt_dlp_backs_up_a_file_it_did_not_install(self):
        with open(self.yt_dest, "wb") as fh: fh.write(b"someone else's")
        self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        (b,) = os.listdir(H.BACKUPS)
        self.assertEqual(read(os.path.join(H.BACKUPS, b, "yt-dlp")), b"someone else's")

    def test_install_tools_takes_only_tool_names(self):
        for args in ([], ["--update-to", "x"], ["yt-dlp", "yt-dlp"], ["yt-dlp", "ffmpeg"]):
            with self.subTest(args=args), self.assertRaises(SystemExit): H.cmd_install_tools(args)

    def test_yt_dlp_never_goes_back(self):
        newer = "2026.12.25.000000"
        with open(self.yt_dest, "wb") as fh: fh.write(b"old")
        H.write_state("yt-dlp", hashlib.sha256(b"old").hexdigest(), newer)    # ours, and newer than GitHub's latest
        self.nightly(script(f"echo {TAG}"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), f"older than {newer}: not going back")
        self.assertEqual(read(self.yt_dest), b"old")
        self.assertNotIn(BASE + "yt-dlp", self.fetched)

    def test_yt_dlp_min_tag_is_a_floor(self):
        self.tools["yt-dlp"]["min_tag"] = "2027.01.01"; self.write_tools()     # nothing installed, no record
        self.nightly(script(f"echo {TAG}"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "older than 2027.01.01")
        self.assertFalse(os.path.exists(self.yt_dest))

    def test_one_install_at_a_time(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        os.makedirs(H.TOOLS_STATE, exist_ok=True)
        with open(os.path.join(H.TOOLS_STATE, ".lock"), "w") as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "another tool install is still running")
        self.assert_yt_unchanged()

    def test_leftover_staging_is_cleaned(self):
        os.makedirs(os.path.join(H.STAGE, "tools", "tmpold"))
        with open(os.path.join(H.STAGE, "tools", "tmpold", "deno"), "wb") as fh: fh.write(b"x" * 1000)
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        self.assertEqual(os.listdir(os.path.join(H.STAGE, "tools")), [])

    def can_be_nobody():
        try: return subprocess.run(["true"], user="nobody", group="nogroup", extra_groups=[]).returncode == 0
        except (OSError, subprocess.SubprocessError): return False

    @unittest.skipUnless(can_be_nobody(), "switching to nobody needs real root (not fakeroot or a user namespace)")
    def test_self_test_as_nobody(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o755)
            ok, bad = os.path.join(d, "ok"), os.path.join(d, "bad")
            for p, body in ((ok, script("id -un")), (bad, script("exit 4"))):
                with open(p, "wb") as fh: fh.write(body)
                os.chmod(p, 0o755)
            self.assertEqual(self.saved["self_test"]([ok]).strip(), "nobody")
            with self.assertRaisesRegex(H.ToolError, "exit 4"): self.saved["self_test"]([bad])

    # ── install-tools deno ───────────────────────────────────────────────
    def deno_build(self, body, version="2.9.9", member="deno"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z: z.writestr(member, body)
        z = buf.getvalue()
        arch = os.uname().machine
        url = f"https://github.com/denoland/deno/releases/download/v{version}/deno-test.zip"
        self.tools["deno"]["builds"] = {arch: {"url": url, "zip_sha256": hashlib.sha256(z).hexdigest(), "member": "deno",
                                               "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}}
        self.write_tools()
        self.web[url] = z
        return url

    def test_deno_installs_the_pin(self):
        body = script('echo "deno 2.9.9 (stable, release, test)"')
        self.deno_build(body)
        self.assertEqual(H.cmd_install_tools(["deno"]), 0)
        self.assertEqual(read(self.deno_dest), body)
        self.assertEqual(H.read_state("deno")["version"], "2.9.9")

    def test_deno_pinned_already_downloads_nothing(self):
        body = script('echo "deno 2.9.9"')
        url = self.deno_build(body)
        with open(self.deno_dest, "wb") as fh: fh.write(body)
        self.assertEqual(H.cmd_install_tools(["deno"]), 0)
        self.assertNotIn(url, self.fetched)

    def test_deno_refusals_change_nothing(self):
        good = script('echo "deno 2.9.9 (stable)"')
        def tamper_zip(url): self.web[url] = self.web[url] + b"x"
        def tamper_size(url):
            arch = os.uname().machine; self.tools["deno"]["builds"][arch]["size"] += 1; self.write_tools()
        def tamper_bin(url):
            arch = os.uname().machine; self.tools["deno"]["builds"][arch]["sha256"] = "0" * 64; self.write_tools()
        def wrong_member(url):
            arch = os.uname().machine; self.tools["deno"]["builds"][arch]["member"] = "denoo"; self.write_tools()
        def no_arch(url):
            self.tools["deno"]["builds"] = {"riscv128": self.tools["deno"]["builds"][os.uname().machine]}; self.write_tools()
        for name, fn, why in (("zip", tamper_zip, "does not match the pinned checksum"),
                              ("size", tamper_size, "bytes, pinned"),
                              ("binary", tamper_bin, "deno does not match the pinned checksum"),
                              ("member", wrong_member, "denoo"), ("arch", no_arch, "no Deno build is pinned")):
            with self.subTest(name):
                with open(self.deno_dest, "wb") as fh: fh.write(b"old deno")
                fn(self.deno_build(good))
                self.refused(lambda: H.cmd_install_tools(["deno"]), why)
                self.assertEqual(read(self.deno_dest), b"old deno")
        with open(self.deno_dest, "wb") as fh: fh.write(b"old deno")
        self.deno_build(script('echo "deno 2.9.8 (stable)"'))
        self.refused(lambda: H.cmd_install_tools(["deno"]), "expected 2.9.9")   # pinned bytes, another version inside
        self.assertEqual(read(self.deno_dest), b"old deno")

    # ── the test run, the lock, staging, proxies (each guard has a test that fails without it) ──
    def spy_run(self, mode, out="2026.12.18.232715\n", rc=0):
        calls, killed = [], []
        class P:
            def __init__(p, argv, **kw): calls.append((argv, kw)); p.pid, p.returncode = 4242, None
            def __enter__(p): return p
            def __exit__(p, *a): return False
            def communicate(p, timeout=None):
                calls.append(("timeout", timeout))
                if mode == "timeout": raise subprocess.TimeoutExpired("x", timeout)
                p.returncode = rc; return out, "boom"
        saved = (H.subprocess.Popen, H.os.killpg)
        H.subprocess.Popen, H.os.killpg = P, lambda pid, sig: killed.append((pid, sig))
        try: return self.saved["self_test"](["/staged/tool", "--version"]), calls, killed
        except H.ToolError as e: return e, calls, killed
        finally: H.subprocess.Popen, H.os.killpg = saved

    def test_self_test_is_contained(self):
        got, calls, killed = self.spy_run("ok")
        self.assertEqual(got, "2026.12.18.232715\n")
        argv, kw = calls[0]
        self.assertEqual(argv, ["/staged/tool", "--version"])
        self.assertEqual((kw["stdin"], kw["start_new_session"], kw["user"], kw["group"], kw["extra_groups"], kw["cwd"]),
                         (subprocess.DEVNULL, True, "nobody", "nogroup", [], "/"))
        self.assertEqual(kw["env"], {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C.UTF-8"})
        self.assertEqual(calls[1], ("timeout", 120))
        self.assertEqual(killed, [(4242, H.signal.SIGKILL)])          # the whole group, after a normal exit too

    def test_self_test_timeout_and_failure(self):
        err, _, killed = self.spy_run("timeout")
        self.assertIsInstance(err, H.ToolError); self.assertIn("did not finish within 120 s", str(err))
        self.assertEqual(killed, [(4242, H.signal.SIGKILL)])
        err, _, _ = self.spy_run("ok", rc=4)
        self.assertIsInstance(err, H.ToolError); self.assertIn("exit 4", str(err)); self.assertIn("boom", str(err))

    def test_lock_is_created_root_only(self):
        made = []
        real = H.os.open
        def spy(path, flags, mode=0o777, **kw):
            if str(path).endswith(".lock"): made.append((flags & os.O_NOFOLLOW, mode))
            return real(path, flags, mode, **kw)
        H.os.open = spy
        try:
            self.old_yt(); self.nightly(script(f"echo {TAG}"))
            self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        finally:
            H.os.open = real
        self.assertEqual(made, [(os.O_NOFOLLOW, 0o600)])

    def test_hashing_never_hangs_on_a_fifo_or_device(self):
        fifo, dev = os.path.join(self.tmp.name, "fifo"), os.path.join(self.tmp.name, "zero")
        os.mkfifo(fifo); os.symlink("/dev/zero", dev)
        got = {}
        t = threading.Thread(target=lambda: got.update((p, H.file_sha256(p)) for p in (fifo, dev)), daemon=True)
        t.start(); t.join(5)
        self.assertFalse(t.is_alive(), "file_sha256 blocked")
        self.assertEqual(got, {fifo: "", dev: ""})

    def test_hashing_a_directory_leaks_nothing(self):
        d = os.path.join(self.tmp.name, "a-dir"); os.mkdir(d)
        before = len(os.listdir("/proc/self/fd"))
        self.assertEqual([H.file_sha256(d) for _ in range(50)], [""] * 50)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_lock_is_root_only(self):
        os.makedirs(H.TOOLS_STATE, exist_ok=True)
        lock = os.path.join(H.TOOLS_STATE, ".lock")
        with open(lock, "w"): pass
        os.chmod(lock, 0o644)                                       # as made by an earlier test build
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        self.assertEqual(os.stat(lock).st_mode & 0o777, 0o600)

    def test_two_tools_one_refused(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        url = self.deno_build(script('echo "deno 2.9.9"'))
        self.web[url] += b"x"                                       # the Deno download is tampered with
        self.said.clear()
        self.assertEqual(H.cmd_install_tools(["yt-dlp", "deno"]), 1)
        self.assertTrue(any(l.startswith("refused, nothing changed: deno: ") for l in self.said), self.said)
        self.assertEqual(read(self.yt_dest), script(f"echo {TAG}"))  # yt-dlp still installed
        self.assertLess(self.fetched.index(url), self.fetched.index(BASE + "SHA2-256SUMS"))   # Deno first

    def test_no_proxy(self):
        saved = {k: os.environ.get(k) for k in ("https_proxy", "HTTPS_PROXY")}
        os.environ["https_proxy"] = os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
        try:
            proxied = lambda o: [h.proxies for h in o.handlers if isinstance(h, urllib.request.ProxyHandler) and h.proxies]
            self.assertTrue(proxied(urllib.request.build_opener()))          # control: the default reads the variable
            for redirects in (H._HttpsRedirects, H._NoRedirects):
                self.assertEqual(proxied(self.saved["_opener"](redirects)), [])
        finally:
            for k, v in saved.items():
                if v is None: os.environ.pop(k, None)
                else: os.environ[k] = v

    def test_staging_cleanup_stays_in_its_folder(self):
        os.makedirs(H.STAGE); other = os.path.join(H.STAGE, "pkg.deb")
        with open(other, "wb") as fh: fh.write(b"an install-deb in progress")
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)
        self.assertTrue(os.path.exists(other))

    def test_floor_uses_the_record_only_for_our_file(self):
        with open(self.yt_dest, "wb") as fh: fh.write(b"someone else's")
        H.write_state("yt-dlp", hashlib.sha256(b"what we installed once").hexdigest(), "2026.12.25.000000")
        self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)       # floor = min_tag, not the stale record

    def test_tags_compare_as_numbers(self):
        with open(self.yt_dest, "wb") as fh: fh.write(b"old")
        H.write_state("yt-dlp", hashlib.sha256(b"old").hexdigest(), "2026.12.18.99999")   # as text it sorts after TAG
        self.tools["yt-dlp"]["min_tag"] = "2026.01.01"; self.write_tools()
        self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_tools(["yt-dlp"]), 0)             # 232715 > 99999

    def test_lock_never_follows_a_symlink(self):
        os.makedirs(H.TOOLS_STATE, exist_ok=True)
        elsewhere = os.path.join(self.tmp.name, "elsewhere")
        os.symlink(elsewhere, os.path.join(H.TOOLS_STATE, ".lock"))
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "yt-dlp: ")
        self.assertFalse(os.path.exists(elsewhere))
        self.assert_yt_unchanged()

    def test_web_page_instead_of_checksums(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.web[BASE + "SHA2-256SUMS"] = b"\n\n  <!DOCTYPE html><html>rate limited</html>"   # GitHub's pages start with blank lines
        self.refused(lambda: H.cmd_install_tools(["yt-dlp"]), "web page")
        self.assert_yt_unchanged()


if __name__ == "__main__":
    unittest.main()
