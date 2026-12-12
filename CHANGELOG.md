# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.8.0] — 2026-12-12

### Fixed

- **Shared UID permissions are no longer merged into every package.** The
  report now separates `permissions` (this package's manifest requests),
  `grantedPermissions` (granted to this package) and `uidPermissions` (granted
  to the shared UID). A small `android.uid.system` component no longer inherits
  SMS, camera and contacts from its neighbours, and the score no longer counts
  the union.
- **`leaks` no longer fabricates data-to-host pairs.** The old field was a
  Cartesian product (every data type × every upload host). It is now empty;
  `dataTypes` and `uploadHosts` are two independent observations.
- **Static scanning covers more than dex.** `resources.arsc` (compiled
  `strings.xml`), `assets/`, `res/raw/` and native `.so` files are scanned, and
  `ws://`, `wss://`, `coap://`, `coaps://` and `ftp://` are recognised. The
  carrier URL that lived only in resources is no longer missed.
- **Endpoint sanitizer.** Templates (`%s`), loopback/RFC1918, documentation and
  schema hosts, HTML/CSS debris and single-letter TLDs are dropped. Ignored
  documentation domains now match subdomains (`commons.apache.org`), and push
  transports (`umengcloud`, `tpns`) are functional, not trackers.
- **Vendor attribution is package-prefix only.** A Baidu/Google SDK inside a
  bank or tax app no longer labels the app as Baidu/Google. Known Chinese
  publishers (税务局, 招商银行, 知乎, 12306, WPS, 建设银行, 芒果TV…) have package
  rules.
- **Accessibility/sync/health apps** (TalkBack, contacts sync adapter, Huawei
  Health) are no longer labelled telemetry/ad, and a system component with no
  upload host no longer gets a DNS-block reason.
- **Coverage is observable.** `coverage.txt` lists packages on the device,
  candidates, every skip reason (no INTERNET, no sensitive permission, no APK
  path, ignored, `--only`, `--user-only`) and the packages in each bucket, plus
  failed endpoint scans. Stale uninstalled system packages in `dumpsys` are
  filtered out, so they no longer trigger pointless pull fallbacks.
- **Requested permissions come from the APK manifest.** The full `dumpsys
  package` omits them for most packages and per-package dumpsys is very slow;
  NOIR now reads `AndroidManifest.xml` from each installed APK (cached by
  `package + versionCode` in `~/.noir/permissions-v1.tsv`). This recovers the
  real request for shared-UID carrier apps and GMS without the 15-minute
  per-package dumpsys pass.
- **Carrier/OMA-DM components are first-class review items.** Components with
  CoAP endpoints or a carrier category get a HIGH `REVIEW` recommendation, and
  `plan.txt` lists those before generic telemetry reviews, together with DNS
  tier counts.

### Added

- `versionName`, `versionCode`, `grantedPermissions`, `uidPermissions`,
  `scoreReasons` and `endpointsTruncated` in `report.json` / `report.csv`;
  version, score breakdown and shared-UID rows in `report.md` / `report.html`.
- `ws`/`coap` endpoints count as command channels; tracker hosts count as
  upload evidence even when the path has no `/collect`.
- Caches are versioned (`endpoints-v4.tsv`, `permissions-v1.tsv`) so an upgrade
  re-reads APKs with the new resource/native scanner.

## [0.7.0] — 2026-12-12

### Added

- **`noir policy`** — turn a report into a versioned baseline and check for
  drift later. `noir policy init` writes `noir.policy.json`; `noir policy check`
  exits 1 on new permissions, new endpoints, score increases, new apps above a
  threshold, forbidden permissions/hosts, or any app above `maxScore`. No daemon,
  so cron, Task Scheduler and CI can run it. `--json` is machine-readable.
- **`noir plan`** — show the app-ops plan from a report without a device.
  `--simulate` estimates the score reduction from revoking sensitive permissions
  and blocking tracker hosts, keeps functional hosts, and lists what may break
  (SMS verification, contacts, push, login).
- **`noir undo`** — read `rollback.txt` / `block-rollback.txt` and restore AppOps
  modes or reinstall user-uninstalled apps. Dry-run by default; `--apply` executes
  and exits 1 on any failure.

### Changed

- **Report readability** — `report.md` and `report.html` start with a
  “Read this first” table: top apps, permissions translated into what may break,
  tracker hosts that are safe to block, functional hosts to keep, and hosts that
  need a human. Per-app details also list `may break`.

### Fixed

- **Windows portable launcher** — `Start NOIR.bat` now calls the jpackage
  `NOIR.exe` launcher instead of a `-cp "NOIR\app\*"` wildcard. Extracting a new
  release over an old folder no longer loads a stale `cli-*.jar` and crashes
  with `NoSuchMethodError`. The build fails if the wildcard comes back.
- **Device scan performance** — the device-side scanner streams each
  `classes*.dex` through `strings | grep | awk` instead of writing a 100+ MB
  scratch file, and splits the target list across four `adb shell` workers.
  A 166 MB APK no longer blocks the scan for minutes.
- **Orphan processes** — Ctrl+C or closing the console now kills running `adb`
  children through a shutdown hook, the device script traps `INT`/`TERM`/`HUP`,
  and the next scan reaps stale `/data/local/tmp/noir-*` scripts.
- **Resource-only APKs** — an APK with no `classes*.dex` is reported as "no
  endpoints" instead of a failed pull; only a real `unzip -l` failure triggers
  the pull fallback.
- **URL cap** — the device path and the pull fallback now share
  `ApkScan.URL_LIMIT` (1000), and multi-dex APKs no longer merge the last URL
  of one dex with the first of the next. Partial files from a failed pull are
  deleted.

## [0.6.0] — 2026-12-11

**Signed reports, and a clear answer to the macOS 28 Rosetta warning.**

### Added

- **Report signing** — `noir keygen`, `noir sign <dir|report.json>` and
  `noir verify <dir|report.json>`. Ed25519 signatures over the exact bytes of
  `report.json`, written to `report.sig.json` with the embedded public key,
  keyId, SHA-256 and timestamp. Any edit fails verification with exit code 1.
- `noir doctor` and `noir doctor --json` now report the runtime architecture
  and whether the build is running under Rosetta.

### Changed

- macOS artifacts are named `macOS-AppleSilicon` and `macOS-Intel` instead of
  `macOS-arm64` / `macOS-x86_64`, so the right download is obvious.
- On Apple silicon, an Intel build running under Rosetta now prints a warning
  pointing at the Apple Silicon download. `Start NOIR.command` refuses to
  launch the wrong architecture and says which build to get.
- The release workflow asserts the launcher and bundled runtime architecture
  with `lipo` before uploading, so a mislabelled macOS zip cannot ship.

## [0.5.0] — 2026-12-05

**APK version diff, scan history, and CI output.**

### Added

- **APK version diff** — `noir diff old.apk new.apk` audits both APKs offline
  (APK directories work too) and lists added/removed permissions, endpoints and
  score changes after an app update.
- **Scan history** — every device scan appends a gzip snapshot to
  `~/.noir/history/` (last 50 per device). `noir history` shows apps, high-risk
  apps, endpoints, uploads, total score and deltas, plus added apps, score
  changes, new permissions and new upload hosts since the previous scan.
  Supports `--json`, `--serial`, `--limit` and `--clear`.
- **SARIF output** — `--format sarif` writes `report.sarif` for GitHub Code
  Scanning and other SARIF viewers.
- **JUnit output** — `--format junit` writes `report.junit.xml` with one test
  case per app for Jenkins / GitLab / Buildkite.
- **Score gate** — `--fail-on-score <n>` exits 1 when any reported app reaches
  the score, after the report has been written.
- `--format` now applies to `scan`, `apk`, `auto`, `ui`, `deepscan` and
  `report`; `report.json` is always written.

## [0.4.7] — 2026-11-30

**Honor / Android 14 path fallback from dumpsys.**

### Fixed

- **dumpsys package paths** — when `pm list packages` and `pm path` are both
  blocked or return no paths, NOIR now reads `codePath`/`path` from the
  `dumpsys package` blocks it already received. It also tries
  `cmd package list packages` and `pm list packages --user 0` before giving up.
  This fixes `packages: 0` on Honor/Android 14 devices where `dumpsys` parsed
  hundreds of packages but `pm` returned nothing.

## [0.4.6] — 2026-11-29

**Honor / Android 14 package path compatibility.**

### Fixed

- **OEM package paths** — when `pm list packages -f` returns no paths (seen on Honor / Android 14), fall back to `cmd package list packages -f`, then `pm list packages` plus `pm path <pkg>`, and fail clearly if paths still cannot be read. This fixes `packages: 0` scans even when `dumpsys package` parsed hundreds of packages.

## [0.4.5] — 2026-11-22

**Offline APK audit, explain, doctor JSON, and user-only scans.**

### Added

- **doctor JSON** — `noir doctor --json` reports platform, Docker, adb, jadx,
  devices, and an overall `ok` flag for automation and bug reports.
- **user-only scan** — `--user-only` skips system apps while keeping the full
  permission/endpoint pipeline for user-installed apps.
- **explain** — `noir explain [package...]` answers "why is this app flagged?"
  from an existing report. With no package it explains the top 10, `--all`
  covers every flagged app, and multiple packages can be passed explicitly.
  Batch mode is compact by default; `--full` and `--json` are available.
- **offline APK audit** — `noir apk <file|dir>` reads manifests and dex files
  without a device, merges split APKs by package, and writes the same
  JSON/Markdown/HTML/CSV reports plus domain lists.

## [0.4.4] — 2026-11-16

**Reports, ignore rules, Scoop install, and a faster scanner.**

### Added

- **CSV report** — `noir scan` now writes `report.csv` alongside the JSON,
  Markdown, and HTML reports, one row per flagged app with the same evidence.
- **Scoop** — Windows users can install and update NOIR from the Verlintas
  Scoop bucket; WinGet manifests are prepared for submission.
- **ignore rules** — `--ignore <file>` accepts package names and upload hosts,
  removes matching endpoints before scoring/reporting, and writes the applied
  rules to `ignore.txt` for reproducibility.
- **report re-rendering** — `noir report <dir|report.json>` regenerates
  Markdown, HTML, and CSV from an existing report without a device.
- **JSON device list** — `noir devices --json` emits a machine-readable array
  for scripts and CI.

### Changed

- **scan performance** — the device-side scanner lists the `classes*.dex`
  entries that actually exist instead of probing `classes.dex` through
  `classes99.dex` one by one, removing up to 98 `unzip` calls per split APK.
  A 502-package cold scan dropped from roughly 3s to 1s per APK; the endpoint
  sets were identical to the previous scanner.

## [0.4.3] — 2026-11-12

**Docker support and Android 16 / OEM dumpsys compatibility.**

### Added

- **Docker detection** — `noir doctor` now reports whether Docker is installed
  and whether its daemon is running, and prints the fix when the daemon is
  stopped or refuses access. Any other failure, such as a rejected TLS
  certificate, is shown as unknown with Docker's own message. Docker stays
  optional: the row never changes the exit code, and the check only runs the
  local `docker --version` and `docker version`.
- **container awareness** — NOIR recognises when it runs inside Docker, Podman,
  Kubernetes or LXC. `doctor` shows a `container` row, and the "no device"
  guidance explains USB passthrough instead of blaming the cable.
- **Docker image** — a `Dockerfile` builds an image with a JRE, adb and NOIR,
  so a Linux host needs nothing but Docker. The README documents the USB
  passthrough flags and the volume that keeps the adb authorisation. Docker
  Desktop cannot pass USB through, so macOS and Windows stay with the
  portable build.

### Fixed

- **dumpsys compatibility** — package parsing now tolerates OEM indentation
  and section order (`Shared users:` before `Packages:`), and a scan that sees
  packages but parses none fails loudly instead of producing a clean report.
  If you saw `parsed: 0` on ColorOS 16 / Android 16, update and retry.

## [0.4.2] — 2026-11-07

**Security and safety release. All users of 0.4.1 or earlier should update.**

### Fixed

- **destructive option parsing** — `--apply=false`, `--yes=false` and
  `--purge=false` are now treated as false, unknown options fail fast, and
  missing values are rejected instead of silently changing command behaviour.
- **rollback safety** — `rollback.txt` is written only by a successful apply,
  includes the device serial, preserves earlier entries, and is no longer
  erased by a later scan or dry run. AppOps failures now exit nonzero.
- **`noir block`** — no longer emits the obsolete `PROJECT_MEDIA` no-op or
  AppOps after a per-user uninstall; it writes a concrete rollback file and
  validates package names.
- **timeouts and extraction** — adb/jadx commands have real deadlines, and the
  tool downloader rejects non-HTTPS redirects and zip-slip paths.
- **scan correctness** — split APKs and `classes16.dex`+ are scanned, failed
  pulls are not cached as empty results, the endpoint cache is device-scoped,
  and stale DeepScan APKs/reports are refreshed.
- **detection** — `Runtime.getRuntime().exec` is detected, upload paths include
  stats/logs/tracking/analytics, coarse location and legacy storage are
  sensitive, domain classification no longer treats `static`/`biometrics`/
  `soundtrack` as trackers, and manifest/AXML/Dumpsys parsing handles
  permissions, defaults, legacy UIDs and malformed input.
- **reports and diff** — stable `leaksByType` keys, upload-host deduplication,
  escaped Markdown/HTML fields, schema validation, recorded scan filters and
  rollback/failure semantics.
- **CLI/UI** — global flags work before commands, `--help` no longer runs a
  scan, invalid regex/numeric options fail fast, ASCII mode covers guidance
  and progress, and 40/50-column/CJK layouts are tested.
- **release** — tagged releases run tests, build Intel and arm64 macOS
  packages, derive a valid jpackage bundle version from the tag, include
  LICENSE, and grant write permissions only to the publish job.
- **site/docs** — demo matches the current flow, English/Chinese labels are
  separated, PWA manifest is locale-aware, and README/SECURITY/contributor
  instructions match the code.

## [0.4.1] — 2026-11-06

### Added

- **automatic English interface** — NOIR now follows the Android device
  locale, then the host locale, and renders the CLI, dashboard and reports in
  English when the device is not Chinese. `--lang zh|en|auto` and `NOIR_LANG`
  override the detection. Reports keep stable `categoryKey` / `actionKey`
  fields so a Chinese report can still be diffed against an English one.

### Fixed

- **screen-capture recommendations** — removed the misleading
  `PROJECT_MEDIA ignore` suggestion. Capability alone is not an action, and
  that app-op only controls a permanent grant. AppOp plans now query the
  current effective mode and omit actions that would be no-ops.

## [0.4.0] — 2026-11-06

### Added

- **offline HTML report** — every scan now writes a self-contained
  `report.html` with environment details, category exposure, top findings,
  recommendations, searchable app cards and shared-UID groups. No external
  assets, fonts or network calls.

## [0.3.0] — 2026-11-06

### Added

- **`noir diff`** — compare two `report.json` files and report added, removed
  and changed apps, including score deltas, permissions and endpoints.
  Supports `--json` and `--fail-on-regression` for CI.

## [0.2.7] — 2026-11-06

### Fixed

- **legacy Windows console** — ANSI colour is no longer emitted when stdout is
  a classic `cmd.exe`/conhost window. This prevents raw `←[38;2;…m` sequences
  from flooding the dashboard; `--color` still forces colour, and Windows
  Terminal / VS Code / ANSI-enabled shells are detected automatically.

## [0.2.6] — 2026-11-04

### Fixed

- **AppOps diagnostics** — `applied.txt` now keeps each command's full adb
  stdout/stderr, exit code and timeout state; failures are summarized in the
  terminal. Reports now include Android release/SDK, build id, fingerprint,
  current user, host and tool version.
- **rollback accuracy** — when an AppOp change succeeds, the previous mode is
  queried and written to `rollback.txt` instead of always assuming `default`.
- **Windows launcher** — the generated `noir.bat` switches the console to
  UTF-8 and passes UTF-8 JVM encodings, so box-drawing and CJK output render
  correctly from `installDist`.

## [0.2.5] — 2026-11-02

### Fixed

- **vendor attribution** — the package name is now authoritative, and host
  fallback scores vendors by suffix instead of "first substring wins".
  Infrastructure hosts (`schemas.android.com`, `github.com`, …) are ignored, and
  OPPO / vivo / Huawei / Samsung / Meituan / Pinduoduo / JD / Bilibili / Kuaishou /
  Weibo were added. Fixes hundreds of apps being labelled Google. Reported in [#12].
- **domain export** — split into `domains-trackers.txt` (safe to block),
  `domains-other.txt` (review) and `domains-functional.txt` (push/login/update/
  payment/store/cloud; do not block). Bare IPs, `localhost` and test/staging
  hosts are dropped; `domains.txt` now contains only the tracker tier.
  Reported in [#11].

[#11]: https://github.com/Verlintas/NOIR/issues/11
[#12]: https://github.com/Verlintas/NOIR/issues/12

## [0.2.4] — 2026-11-01

### Changed

- scan progress is now streamed from the device and redrawn **once per APK**
  (spinner + ETA), instead of once per batch of eight

### Docs

- dashboard screenshot (`docs/screenshot.png`) in the README

## [0.2.3] — 2026-11-01

### Fixed

- `--apply` in a non-interactive run (piped stdin, CI) now refuses to execute
  unless `--yes` is also passed. `deepscan --apply` previously skipped the
  confirmation because it only prompted on a TTY.

## [0.2.2] — 2026-11-01

### Changed

- build: Gradle wrapper 9.8.2, Kotlin 2.4.21 (both plugins pinned to the same version)
- CI: `actions/checkout@v7`, `actions/setup-java@v6`, `actions/upload-artifact@v7`,
  `actions/download-artifact@v8`, `softprops/action-gh-release@v3`

No user-facing behaviour changed in this release; it exists to validate the
upgraded release pipeline.

## [0.2.1] — 2026-11-01

### Fixed

- **dumpsys runtime permissions** — lines ending in `, flags=[…]` or `; flags=[…]`
  were dropped, so apps holding granted location / camera / microphone never
  entered the candidate list. Reported in [#9].
- **device-side extraction** — `unzip -p apk 'classes*.dex'` is not portable; some
  vendor builds (Huawei/HarmonyOS) do not expand entry wildcards and return
  nothing with exit code 0. The scanner now names `classes.dex … classes15.dex`
  explicitly, and pulls the APK for host-side parsing when nothing is extractable.
  Reported in [#10].
- **cache invalidation** — endpoint cache is versioned (`endpoints-v2.tsv`) so
  results produced by the broken extraction are not reused.
- **Windows portable** — `Start NOIR.bat` now runs the bundled
  `runtime\bin\java.exe` directly with UTF-8 console settings, and jpackage is
  built with `--win-console`; the release workflow smoke-tests `NOIR.exe --version`
  on Windows, `NOIR` on Linux and the `.app` binary on macOS.

[#9]: https://github.com/Verlintas/NOIR/issues/9
[#10]: https://github.com/Verlintas/NOIR/issues/10

## [0.2.0] — 2026-11-01

### Added

- manifest-level audit via an in-house AXML parser (no external dependency):
  exported components without a permission, `usesCleartextTraffic`, `allowBackup`,
  `debuggable`, `targetSdk`, `networkSecurityConfig`
- data-type correlation: each permission is mapped to the data it exposes
  (location / contacts / SMS / calls / mic / camera / screen / apps / identity /
  files / calendar / accounts) and joined with upload hosts — `leaks` in the report
- shared-UID section: lists packages that share one Linux uid and therefore hold
  the union of each other's permissions
- SDK / tracker fingerprinting from domains and decompiled class paths
  (Umeng, Firebase, AppsFlyer, Adjust, Meta, ByteDance, Tencent, Alibaba, Baidu,
  Sogou, iFlytek, Sentry, Mixpanel, OneSignal, Bugly, Getui, JPush, MiPush …)
- deeper code signals: `SystemProperties.set`, SMS APIs, device-id getters,
  WebView bridges, accessibility / notification-listener / device-admin services
- deepscan risk now includes manifest exposure (exported services/receivers/providers,
  cleartext + upload endpoint, backup, debuggable)

## [0.1.2] — 2026-11-01

### Fixed

- deepscan: skip decompiled library code (androidx / kotlin / okhttp / gson …) when
  counting signals — the filter used paths relative to the output root instead of
  `sources/`, so `Class.forName` in androidX was inflating `reflection`
- deepscan: surface a `jadx exit != 0` as an error instead of silently scoring an
  empty output directory

## [0.1.1] — 2026-11-01

### Added

- `noir deepscan` — pull + decompile the riskiest apps in parallel and score
  code-level signals (`exec`, dynamic loading, app disabling, accessibility
  rewriting, screen capture, reflection, crypto, networking)
- `--apply` / `--purge` cleanup flow after DeepScan, with per-app confirmation
- decompilation cache keyed by package + APK path
- portable, double-clickable builds with a bundled runtime (jpackage):
  `Start NOIR.command` / `Start NOIR.bat` / `Start-NOIR.sh`

### Changed

- multiple connected devices: a physical device is preferred over an emulator;
  interactive runs ask which one to use

## [0.1.0] — 2026-11-01

### Added

- `noir scan` — inventory every app with INTERNET + sensitive permissions
- endpoint extraction from APKs on-device (`unzip | strings`), with a pull-based fallback
- classifier (telemetry / ads / security / AI / location / IME / carrier …) and vendor attribution
- risk scoring based on permissions, endpoints and system/privileged status
- `noir ui` — adaptive monospace dashboard (CJK-aware width, ANSI gradient, `--ascii` fallback)
- `noir auto` — plan + `--apply` for reversible app-ops, plus `plan.txt` / `rollback.txt`
- `noir deep <pkg>` — pull one APK, run jadx, grep for red-flag calls
- `noir block <pkg…>` — print or apply neutralisation commands with restore hints
- `noir setup` — download `adb` / `jadx` into `~/.noir/tools` when missing
- `noir doctor` — environment check
- guided first run when invoked without arguments
- device onboarding: developer-mode / USB-debugging instructions, 180 s wait loop,
  dedicated messaging for `unauthorized`
- `noir --about`, `noir --version`
- shared-UID aware `dumpsys package` parser (system-uid permissions live in a separate section)
- endpoint cache keyed by package + APK path
- cross-platform CI on Ubuntu, macOS and Windows
- release workflow producing SHA-256 checksum files alongside zip archives per OS

### Known limits

- static analysis only: it proves capability and endpoints, not actual traffic
- app-ops cannot revoke `QUERY_ALL_PACKAGES` or device identifiers
- DNS-level blocking is exported as `domains.txt`, not applied
