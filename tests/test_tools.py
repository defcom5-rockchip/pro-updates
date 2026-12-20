# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the helper's tool installs (yt-dlp nightly, pinned Deno). No root and no
network: downloads come from a table, the test run as "nobody" becomes a plain run of
the staged file, and every path points into a temp dir. The signature tests use a real
yt-dlp nightly checksum list and its signature (tests/fixtures) with the pinned key in
data/keys, through the build machine's gpgv.

    python3 -m unittest discover -s tests
"""
import base64, hashlib, importlib.machinery, importlib.util, io, json, os, subprocess, tempfile, unittest, urllib.error, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
loader = importlib.machinery.SourceFileLoader("helper_tools", os.path.join(ROOT, "pro-updates-helper"))
spec = importlib.util.spec_from_loader("helper_tools", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)

KEYRING = os.path.join(ROOT, "data", "keys", "yt-dlp.gpg")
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
        self.saved = {k: getattr(H, k) for k in ("TOOLS_JSON", "TOOLS_STATE", "STAGE", "BACKUPS", "PYTHON",
                                                 "https_get", "latest_tag", "self_test", "sig_ok", "say")}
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
        def get(url, limit, timeout=60):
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
        t = H.load_tools(os.path.join(ROOT, "data", "tools.json"))
        self.assertEqual(t["yt-dlp"]["fingerprint"], FPR)
        self.assertEqual(t["yt-dlp"]["dest"], "/usr/local/bin/yt-dlp")
        self.assertEqual(t["deno"]["dest"], "/usr/local/bin/deno")

    def test_tools_json_rejects_bad_values(self):
        cases = [("yt-dlp", "fingerprint", "57CF65933B5A7581"), ("yt-dlp", "repo", "../x"),
                 ("yt-dlp", "dest", "usr/local/bin/yt-dlp"), ("yt-dlp", "dest", "/usr/local/bin/../bin/yt-dlp"),
                 ("yt-dlp", "asset", "yt-dlp/../x"), ("deno", "version", "latest")]
        for tool, key, value in cases:
            with self.subTest(key=key, value=value):
                self.setUp_tools()
                self.tools[tool][key] = value; self.write_tools()
                with self.assertRaises(H.ToolError): H.load_tools(H.TOOLS_JSON)
        for key, value in (("url", "http://github.com/x.zip"), ("zip_sha256", "abc"), ("sha256", "Z" * 64), ("size", 0)):
            with self.subTest(key=key):
                self.setUp_tools()
                self.tools["deno"]["builds"]["aarch64"][key] = value; self.write_tools()
                with self.assertRaises(H.ToolError): H.load_tools(H.TOOLS_JSON)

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
        with self.assertRaises(H.ToolError): self.saved["https_get"]("http://github.com/x", 10)
        with self.assertRaises(H.ToolError):
            H._HttpsRedirects().redirect_request(None, None, 302, "Found", {}, "http://example.com/x")

    def test_latest_tag_reads_the_redirect(self):
        real = self.saved["latest_tag"]
        def opener(loc, code=302):
            class O:
                def open(self, req, timeout=None):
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
                    with self.assertRaises(H.ToolError): real(REPO)
        finally:
            H.urllib.request.build_opener = orig

    # ── install-yt-dlp ───────────────────────────────────────────────────
    def test_yt_dlp_installs_and_records(self):
        self.old_yt()
        body = self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_yt_dlp([]), 0)
        self.assertEqual(read(self.yt_dest), body)
        self.assertEqual(os.stat(self.yt_dest).st_mode & 0o7777, 0o755)
        self.assertEqual(H.read_state("yt-dlp"), {"sha256": hashlib.sha256(body).hexdigest(), "version": TAG})
        self.assertEqual(os.listdir(os.path.dirname(self.yt_dest)), ["yt-dlp"])      # no temp file left
        self.assertFalse(os.path.exists(H.BACKUPS))                                   # it was ours: no backup

    def test_yt_dlp_current_downloads_nothing_more(self):
        body = self.nightly(script(f"echo {TAG}"))
        with open(self.yt_dest, "wb") as fh: fh.write(body)
        self.assertEqual(H.cmd_install_yt_dlp([]), 0)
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
        self.refused(lambda: H.cmd_install_yt_dlp([]), "no good signature")
        self.assertNotIn(BASE + "yt-dlp", self.fetched)
        self.assert_yt_unchanged()

    def test_yt_dlp_tampered_download_changes_nothing(self):
        self.old_yt(); self.nightly(script(f"echo {TAG}"))
        self.web[BASE + "yt-dlp"] = script(f"echo {TAG}; echo evil")
        self.refused(lambda: H.cmd_install_yt_dlp([]), "does not match its signed checksum")
        self.assert_yt_unchanged()

    def test_yt_dlp_that_does_not_run_changes_nothing(self):
        self.old_yt(); self.nightly(script("exit 3"))
        self.refused(lambda: H.cmd_install_yt_dlp([]), "exit status 3")
        self.assert_yt_unchanged()

    def test_yt_dlp_with_the_wrong_version_changes_nothing(self):
        self.old_yt(); self.nightly(script("echo 2020.01.01"))
        self.refused(lambda: H.cmd_install_yt_dlp([]), "expected " + TAG)
        self.assert_yt_unchanged()

    def test_yt_dlp_offline_changes_nothing(self):
        self.old_yt()
        H.latest_tag = lambda repo: (_ for _ in ()).throw(urllib.error.URLError("offline"))
        self.refused(lambda: H.cmd_install_yt_dlp([]), "offline")
        self.assert_yt_unchanged()

    def test_yt_dlp_backs_up_a_file_it_did_not_install(self):
        with open(self.yt_dest, "wb") as fh: fh.write(b"someone else's")
        self.nightly(script(f"echo {TAG}"))
        self.assertEqual(H.cmd_install_yt_dlp([]), 0)
        (b,) = os.listdir(H.BACKUPS)
        self.assertEqual(read(os.path.join(H.BACKUPS, b, "yt-dlp")), b"someone else's")

    def test_yt_dlp_takes_no_arguments(self):
        with self.assertRaises(SystemExit): H.cmd_install_yt_dlp(["--update-to", "x"])

    # ── install-deno ─────────────────────────────────────────────────────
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
        self.assertEqual(H.cmd_install_deno([]), 0)
        self.assertEqual(read(self.deno_dest), body)
        self.assertEqual(H.read_state("deno")["version"], "2.9.9")

    def test_deno_pinned_already_downloads_nothing(self):
        body = script('echo "deno 2.9.9"')
        url = self.deno_build(body)
        with open(self.deno_dest, "wb") as fh: fh.write(body)
        self.assertEqual(H.cmd_install_deno([]), 0)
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
                self.refused(lambda: H.cmd_install_deno([]), why)
                self.assertEqual(read(self.deno_dest), b"old deno")
        with open(self.deno_dest, "wb") as fh: fh.write(b"old deno")
        self.deno_build(script('echo "deno 2.9.8 (stable)"'))
        self.refused(lambda: H.cmd_install_deno([]), "expected 2.9.9")   # pinned bytes, another version inside
        self.assertEqual(read(self.deno_dest), b"old deno")


if __name__ == "__main__":
    unittest.main()
