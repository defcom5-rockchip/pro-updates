# Pro Updates

A window (and a terminal tool) for the updates on an apt-based system: pending apt and
Flatpak updates, held packages, which repository each browser updates from, and what the
Ubuntu Pro client says is published only through Ubuntu Pro.

Canonical publishes some security fixes for Universe and Multiverse packages only through
Ubuntu Pro (ESM, at `esm.ubuntu.com`). On a machine that is not attached to Ubuntu Pro
those updates never appear in `apt list --upgradable`, `unattended-upgrades` or the desktop
updater; `pro security-status` lists them. (Ubuntu Pro is free for personal use on a few
machines; attaching one makes them installable through apt.) Pro Updates shows that list
next to the ordinary updates and, where one exists, a free remedy.

```
0 apt  ·  2 flatpak  ·  31 Pro-only (ESM)  ·  1 held
```

## What it shows

**① Ubuntu Pro (ESM)** — each package `pro security-status` lists as ESM-only, with a
remedy where there is one: a Flathub build (a curated mapping, or a strict name match you
confirm), or a newer version in another repository you already use (whether that build has
the fix is not checked, and the tool says so). Without the Ubuntu Pro client this section
says **not checked**, never "nothing to fix".

**② Flatpak updates** — every pending ref, in both `--user` and `--system` scopes, each
with its own checkbox. Scope matters: a `--user`-only update silently skips everything
installed system-wide.

**③ Regular apt updates** — the ordinary upgrade, with held packages honoured and shown,
dependencies nested under the package that drags them in, and kept-back updates named.
Package lists that were never downloaded are reported as such, not as "up to date".

**Vendor sources** — which repository each browser, mail client and editor would update
from. A distribution that ships a vendor pin file (Pi-Desktop does) also gets a
**Repair sources** button that copies its own file back into place.

**④ Builds** — packages a distribution builds from source, one `build.json` each
(download over https, checked against a sha256 when `build.json` gives one; build as a
systemd user unit; install). Hidden when there are none.

**⑤ yt-dlp and Deno** — two programs that live outside apt, in `/usr/local/bin`:

- **yt-dlp, the nightly build.** YouTube changes break older yt-dlp releases every few
  weeks, so each time the window opens it looks up the newest nightly
  (`yt-dlp/yt-dlp-nightly-builds`), checks that the release's `SHA2-256SUMS` carries a good
  signature from the yt-dlp signing key pinned in this package (`gpgv`, fingerprint
  `AC0C BBE6 848D 6A87 3464 AF4E 57CF 6593 3B5A 7581`), and offers the update, ticked, when
  the file there is one Pro Updates installed. A yt-dlp that something else put there is
  offered unticked and backed up before it is replaced. It **never goes backwards**: a
  nightly older than the one Pro Updates installed, or than `min_tag` in `tools.json`, is
  refused, whatever GitHub calls "latest".
- **Deno**, the JavaScript runtime yt-dlp needs for YouTube, **pinned**: one release, by the
  checksums of its download and of the program in it (`data/tools.json`), checked against
  the release's GitHub attestation when the pin was made. Pinned for arm64 (aarch64) only.
  The window installs or repairs exactly that file. A Deno from an older pin is offered
  ticked, like any update. A missing Deno is offered ticked while the yt-dlp there is Pro
  Updates' own and Pro Updates never installed Deno, and unticked otherwise (also after
  you removed a Deno it had installed). A newer Deno comes with a newer Pro Updates.

Each install downloads over https only (no proxy), checks the signature or the pins, runs
the new file once as `nobody` (no input, no terminal, its whole process group stopped
afterwards; it must report the version it was downloaded as), and only then moves it over
the old one in one step. On any failure the old file stays as it was. One tool install runs
at a time, and one password covers both tools; when you dismiss Pro Updates' own password
dialog, the later steps that need it are skipped (Flatpak's own dialog is not watched). What
Pro Updates installed is recorded in `/var/lib/pro-updates/tools/`. The window never runs a
program it finds there; it only compares the checksums of regular files.

Trade-offs and what they mean for you:

- **The test run is a check, not a sandbox.** It runs a file that already passed its
  signature or pin check, only to prove that it starts and names its version. It has the
  network, it uses the shared `nobody` account, and a child process that leaves its process
  group outlives it; closing those would need more machinery than the check is worth.
- **One polkit action** covers the window's apt work and the tool downloads; either asks
  for the administrator password.
- **Downloads have a deadline**: the data of each file within 600 s, so Deno's 41 MB
  download needs about 70 KB/s. Connecting, headers, redirects and chunked-transfer framing
  are bounded only by a 30 s limit on each read. The window waits for GitHub's answer about
  the newest nightly at most 20 s from the start of its scan, then shows the section without
  it (Refresh asks again).
- **The pins move only with Pro Updates.** If yt-dlp starts signing with a new key, the
  window says the check failed and installs nothing until a Pro Updates with the new key is
  installed. `gpgv` still accepts a signature from a key the yt-dlp project has revoked, so
  a revoked key stays trusted here until a Pro Updates without it. If yt-dlp ever needs a
  newer Deno than the pinned one, YouTube still plays but with fewer formats until then. On
  Pi-Desktop, a newer Pro Updates comes with a new image.
- **`yt-dlp -U` and `deno upgrade`.** As a user they fail (the files belong to root). With
  `sudo` they work, and the window then treats the file as not installed by Pro Updates
  (offered unticked). To go back to an older nightly on purpose:
  `sudo yt-dlp --update-to nightly@TAG`.
- **Another yt-dlp first on your PATH** (pip or pipx in `~/.local/bin`) is the one your
  programs run. `/usr/local/bin/yt-dlp` itself runs with the first `python3` on your PATH
  (its first line is `#!/usr/bin/env python3`); the test run used `/usr/bin/python3`.
  yt-dlp looks for Deno next to Python's scripts first, which is `/usr/local/bin` here;
  another Deno needs `--js-runtimes deno:/path/to/deno`.
- **Removing Pro Updates leaves both programs** in `/usr/local/bin` (they are not files of
  the package), and nothing updates them any more; `sudo rm /usr/local/bin/yt-dlp
  /usr/local/bin/deno` removes them. A purge also deletes the records, so a reinstalled
  Pro Updates treats them as not its own.

One **Apply Selected** button runs whatever is ticked.

## Install

```sh
git clone https://github.com/defcom5-rockchip/pro-updates
cd pro-updates
bash install-pro-updates.sh          # builds the .deb (needs dpkg-dev, debhelper) and installs it
```

Or build it yourself with `dpkg-buildpackage -b -us -uc` and `sudo apt install
../pro-updates_2.0.0_all.deb`. `sudo apt remove pro-updates` takes it away again (yt-dlp
and Deno in `/usr/local/bin` stay; see ⑤). The installer also removes a 1.x install from
`/usr/local`, which would otherwise shadow it.

Audit first, change nothing:

```sh
pro-updates --check
```

## Safety

- **The window's root work goes through one helper**, `/usr/libexec/pro-updates/pro-updates-helper`,
  started with `pkexec` under its own polkit action (`io.github.defcom5-rockchip.pro-updates.helper`),
  which asks for your password each time (nothing is remembered). It accepts a fixed set of
  commands (refresh, upgrade, install a local .deb, hold/unhold, install flatpak, switch named
  hosts to https, restore the vendor pin file, install yt-dlp and/or Deno as described
  above, which takes only those two names), accepts only package names that are exactly
  one installed package (apt would otherwise expand them as patterns), checks host names and
  paths, installs a root-owned copy of a local .deb, and never runs a shell. apt's output also
  goes to `/var/log/pro-updates.log`, and apt finishes even if the window is closed. The
  terminal tool uses `sudo`; a system-wide Flatpak update follows Flatpak's own polkit rules
  (by default no password for updating apps that are already installed).
- **apt never removes a package** from the window (`--no-remove`: apt stops instead). The
  only removal anywhere is the terminal tool's offer to remove the VLC .debs after installing
  the Flathub VLC, where apt shows the list and asks.
- apt waits up to five minutes for a running update (the daily job) instead of failing,
  keeps your changed config files (`--force-confdef --force-confold`), and every failure is
  reported with its exit code.
- Held packages are never upgraded. "Hold back" holds are recorded, shown separately and
  can be released; holds the system made cannot be released through the helper. A hold also
  stops automatic security updates for that package, and it stays when Pro Updates is
  removed (release it first, or `sudo apt-mark unhold NAME`).
- Flathub is added **for your user only, and only after asking**. Name-guessed Flathub
  matches start unticked; a Flathub app installs alongside the .deb, it does not replace it.
- `/etc/pro-updates/pinned` (and `~/.config/pro-updates/pinned`) list packages that are
  never offered a Flathub swap, for hardware-tuned builds.
- One job at a time: everything is greyed out while one runs.

## Network

Nothing runs in the background: no timer, no autostart. When you open it, it makes DNS
lookups of the update hosts it lists, asks your Flatpak remotes (if any) for updates, and
fetches the newest yt-dlp nightly's tag, checksum list and signature from `github.com`
(which redirects the files to `release-assets.githubusercontent.com`), without a proxy.
Applying contacts your apt sources; Flathub only after you agree; yt-dlp and Deno come from
the same GitHub hosts (the yt-dlp nightly repository and `denoland/deno`); the Builds
section contacts `api.github.com` and the download URL only when a `build.json` asks for it.

## Design notes

**Unticking an apt package is best-effort; `apt-mark hold` is what actually sticks.**
apt upgrades any dependency that merely *happens* to be upgradable, and exact-version pins
bind in both directions — bumping a `-data` package can drag its parent up with it. So the
tool nests dependencies under their master and, whenever your selection is partial, asks
apt what it will *really* do and prints the answer before applying.

Attempting to model apt's resolver statically was tried and abandoned: a dependency graph
built from `Depends`/`Pre-Depends` agreed with apt on 11 of 64 packages. apt is the oracle.

**Secure transport by default.** Package files must come over `https`, `file:`, `cdrom:`
or `copy:`; updates from a plaintext source are skipped and named, and the rest go ahead.
"Allow http" is there for a LAN mirror or a caching proxy such as apt-cacher-ng. This is a
*privacy* measure, not an integrity one: apt already verifies every package against a
GPG-signed `Release` file, so HTTP cannot get a tampered package past it. What HTTP does
leak is which packages and versions you fetch.

## Requirements

Debian/Ubuntu with `apt`, Python 3.11 or newer, `python3-gi` + `gir1.2-gtk-3.0`,
`python3-apt`, `pkexec`, `gpgv` and `ca-certificates` (the package depends on them).
`flatpak` for the Flatpak sections (installed on first use if you agree), and the Ubuntu Pro
client for section ①.

## Tests

```sh
python3 -m unittest discover -s tests     # helper and window section ⑤; no root, no network
```

Run as root, the tests also try the real test run as `nobody`.

## Related

[ByteBender](https://github.com/defcom5-rockchip/ByteBender) rebuilds fixes that are
published only through ESM from public upstream patches, and publishes them to
`ppa:defcom5-rockchip/security`.

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

Not affiliated with or endorsed by Canonical. Ubuntu and Ubuntu Pro are trademarks of
Canonical Ltd.
