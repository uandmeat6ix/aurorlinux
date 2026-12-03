# AurorLinux

```
      _                               _      _
     / \    _   _  _ __   ___   _ __ | |    (_) _ __   _   _ __  __
    / _ \  | | | || '__| / _ \ | '__|| |    | || '_ \ | | | |\ \/ /
   / ___ \ | |_| || |   | (_) || |   | |___ | || | | || |_| | >  <
  /_/   \_\ \__,_||_|    \___/ |_|   |_____||_||_| |_| \__,_|/_/\_\
```

**Author:** [uandmeat6ix](https://github.com/uandmeat6ix)

[![Release](https://img.shields.io/github/v/release/uandmeat6ix/aurorlinux)](https://github.com/uandmeat6ix/aurorlinux/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-informational)

![AurorLinux demo](docs/demo.gif)

<sub>Demo with sample data from a fictitious server (`aurorlinux demo --esp`, Spanish output); it does not audit the machine it runs on.</sub>

### One-line install

```bash
curl -fsSL https://raw.githubusercontent.com/uandmeat6ix/aurorlinux/main/install.sh | sudo sh
```

```bash
sudo aurorlinux audit system
```

The installer detects your OS and architecture (Linux/macOS, amd64/arm64), downloads the static binary from the latest release, **verifies its SHA256** before installing, and places it in `/usr/local/bin`, where both your user and `sudo` find it. It never calls `sudo` on its own. Without `sudo` (`… | sh`) it installs to `~/.local/bin` for your user only: `sudo` will not find it there (sudo uses its own `secure_path`), so run it as `sudo ~/.local/bin/aurorlinux`. To pin a version: `AURORLINUX_VERSION=v1.1.0`.

Security auditing for **Linux and macOS** that combines **Lynis** (is it configured well?) and **linPEAS** (how do I get root?) in a single pass: hardening, **privilege-escalation enumeration**, chained **attack paths** and **compliance** (ISO/IEC 27001:2022, NIST SP 800-53, NIST CSF 2.0), in one dependency-free binary.

## Lynis + linPEAS in one tool

| | Lynis | linPEAS | AurorLinux |
|---|---|---|---|
| Focus | Hardening / auditor | Escalation / attacker | **Both, in one pass** |
| Perspective | Root | Current user | **Automatic lens**: without root → "how does *this* user get root?"; as root → "what can *other* users abuse?" |
| Output | Suggestions | Colors + long dump | **Chains**: `cron /etc/cron.d/backup runs as root: /opt/backup.sh writable by user bob ⇒ code execution as root` |
| Credentials | — | Prints them | **Redacted**: path, line, type and length; never the value |
| CVEs | — | External suggester | Built in, with per-stable-branch ranges + preconditions (user namespaces, SUID pkexec, sudoedit rules) |
| Remediation | Text | — | Recommendation + script + verified references per finding |
| Compliance | Paid | — | ISO 27001 / NIST 800-53 / NIST CSF + MITRE ATT&CK |
| Execution | Sequential shell | Shell | Static Go binary, parallel, checks in YAML |
| Reports | `.dat` | Terminal | Console, plain-text `-report`, JSON + `show`, HTML, drift |
| Language | English | English | English or Spanish (`--esp`) |

**AurorLinux only enumerates: it never runs exploits or changes the system.**

## Coverage

139 declarative checks (126 on Linux, 49 on macOS), grouped in Lynis-style sections:

| Area | What is checked |
|---|---|
| Boot and services | GRUB password and `grub.cfg` permissions, authenticated rescue mode |
| Users, groups and authentication | Password aging and hashing (`login.defs`), PAM password quality and lockout (pwquality/faillock), umask, idle `TMOUT`, `su` restricted to an admin group, UID 0 and duplicate UIDs, service accounts with shells, empty passwords, sudoers |
| File systems and storage | `nodev`/`nosuid`/`noexec` on `/tmp`, `/var/tmp`, `/dev/shm`, `/home`; world-writable dirs without sticky bit; unowned files; USB mass storage |
| File permissions and home directories | `passwd`/`shadow`/`group`/`gshadow`/`sudoers` modes, world-writable files in `/etc`, home directories open to others, `.rhosts`/`hosts.equiv` |
| Networking | Cleartext legacy services, exposed databases, Docker API, host firewall, IPv4 hardening sysctls (redirects, source routing, rp_filter, martians, broadcasts, SYN cookies) |
| SSH | 17 `sshd` options, evaluated only when sshd is reachable from the network |
| Packages | Pending security updates (apt/dnf/yum), unsigned repositories, pending reboot, legacy insecure server packages, automatic updates |
| Logging, time and integrity | Persistent logging, remote forwarding, log file permissions, auditd status and rules, logrotate, NTP, AIDE/IDS, malware scanners |
| Security frameworks | SELinux enforcing / AppArmor (Linux), SIP, Gatekeeper, FileVault, firewall (macOS) |
| Applications | nginx and Apache (version disclosure, directory listing, obsolete TLS), PostgreSQL `trust`, Redis protected mode and auth, MongoDB authorization, PHP (`expose_php`, `allow_url_include`, `display_errors`), SNMP default communities, login banners |
| Kernel hardening | ASLR, kptr/dmesg restrictions, ptrace scope, unprivileged BPF, symlink/hardlink/FIFO/regular-file protection, `suid_dumpable` |
| Privilege escalation and credentials | See the linPEAS section below |

Lynis still has more breadth in some areas (BSD/AIX/Solaris, plugins, `custom.prf` profiles, mail/DNS/LDAP/Squid servers); AurorLinux goes further on privilege escalation, the attack graph and compliance mapping.

## Attack graph: a "BloodHound for Linux"

Every probe does more than report a finding: it emits an **edge** of the form *who → whom → how* (`user:bob → root via cron /opt/backup.sh`). AurorLinux joins those edges with group memberships and uses Dijkstra to compute **the shortest path from every user to root** (or to the host, when running inside a container):

```
[+] Attack graph (paths to root)
------------------------------------
  - www-data ⇒ root (2 steps)                                 [ CHECK NEEDED ]
      www-data
        └─▶ reuses a password found in files of bob (possible) [PE-CRED-002]
      bob
        └─  member of group docker
      group docker
        └─▶ root-equivalent: docker run -v /:/mnt --rm -it alpine chroot /mnt sh [PE-GRP-001]
      ★ root
```

- **Direct** steps (weight 1) vs **possible** ones (weight 3: version-based CVEs, password reuse, hash cracking, PATH, symlinks on files a root service writes): the most reliable path always wins. A path whose steps are all direct is **exposed** (`[ EXPOSED ]`, `possible=false` in JSON and the log); a path with at least one conditional step is **conditional** (`[ CHECK NEEDED ]`, `possible=true`). The console, log (`Attack paths : N (exposed X, conditional Y)`), `.dat` (`attack_paths_*`), JSON (`attack_graph_summary`) and `aurorlinux-ai.md` all show the same counts. Attack paths never affect the hardening index.
- If *any local user* can reach root (e.g. SUID `find`), a single path is shown; users sharing the same chain (all docker members) are grouped.
- Without root, the graph starts from the current user; as root, from **all** local accounts (including service accounts such as `www-data`).
- Available in the console, summarized in Results, via `aurorlinux show graph`, in HTML (cards), JSON (`graph`), and as `attack_graph[]=` in the `.dat` file and the log.

## Privilege escalation (the linPEAS side)

| Check | What it looks for |
|---|---|
| PE-SUDO-001 | `sudo -l` / sudoers: GTFOBins, writable commands or scripts, wildcards, relative commands without `secure_path`, `SETENV`, `env_keep` LD_PRELOAD |
| PE-CAP-001 | Dangerous file capabilities (cap_setuid, cap_dac_read_search, cap_sys_admin…) read from the xattr, without relying on `getcap` |
| FS-001 / PE-SUID-002 | GTFOBins SUID binaries and SUID/SGID files in unusual locations (home, tmp, web, /opt) |
| PE-CRON-001 | Crontabs, scripts, run-parts directories, cron PATH and wildcards in tar/chown/rsync |
| PE-SYSD-001 / PE-LD-001 | systemd units, drop-ins and the executables (or interpreted scripts) of root services, and LaunchDaemons (macOS), when modifiable ⇒ code execution as root. Units are resolved with `systemctl show` (masks, precedence, drop-ins); masked and disabled-inactive units are ignored |
| PE-SYSD-002 | Other files a root service uses (arguments, logs, `sh -c` redirections) in directories writable by others ⇒ file overwrite via symlink. Medium, or low when only system accounts without login can write there (e.g. `/var/log` as `root:syslog 0775`) |
| PE-PROC-001 | Root processes running modifiable binaries/scripts |
| PE-PATH-001 | Writable directories in root's PATH / `secure_path` |
| PE-FILE-001 | Writable or readable passwd/shadow/sudoers/ld.so.preload/PAM/profile/root SSH files |
| PE-GRP-001 / PE-SOCK-001 | docker, lxd, disk, libvirt, shadow, adm… groups and writable container runtime sockets |
| PE-NFS-001 | Exports with `no_root_squash` |
| PE-CVE-001 | Dirty COW, Dirty Pipe, nf_tables (CVE-2024-1086), PwnKit, Baron Samedit, sudoedit, sudo runas -1, Looney Tunables |
| PE-CTR-001 | Inside containers: privileged mode, capabilities, mounted runtime socket, host disks, cgroup/core_pattern, Kubernetes token, no seccomp |
| PE-CRED-001…004 | Secrets in shell histories, configs (.env, wp-config, .netrc, .git-credentials, kube/docker/aws), other users' private keys and sensitive backups |

Notes:
- Without root, sudo rules are only visible if `sudo -n -l` does not ask for a password; with `sudo`, every sudoers file is analyzed.
- `sudo -n -l` is recorded in the authentication log, just like with linPEAS.
- CVE matches are **version-based**: distributions backport fixes without changing the upstream version, so each finding shows the installed package so you can confirm it against the vendor advisory.
- The credential search walks home, web, /opt, /srv, /tmp, /etc and backups with a time limit (40 s) and skips dependencies, tests and documentation.

## Manual install

Every [release](https://github.com/uandmeat6ix/aurorlinux/releases) ships **static** binaries (no glibc or Go dependencies) for Linux and macOS, `amd64` and `arm64`, plus `SHA256SUMS`. They run on RHEL/CentOS/Rocky/Alma, Debian/Ubuntu, SUSE and similar, including old versions.

```bash
curl -fLO https://github.com/uandmeat6ix/aurorlinux/releases/latest/download/aurorlinux-linux-amd64
curl -fLO https://github.com/uandmeat6ix/aurorlinux/releases/latest/download/SHA256SUMS
grep aurorlinux-linux-amd64 SHA256SUMS | sha256sum -c - && install -m 0755 aurorlinux-linux-amd64 /usr/local/bin/aurorlinux
```

Server without internet access: download the binary on another machine and copy it with `scp`. From source: `go build -o aurorlinux ./cmd/aurorlinux` (Go 1.22+).

## Usage (just like Lynis)

Like Lynis, each test is printed **in order, as soon as it finishes** (tests run in parallel behind the scenes; heavy ones, such as the SUID search, show up as a pause on their line). The output mirrors Lynis 3.x: banner, `[+] Initializing program`, sections such as `[+] SSH Support` with each test aligned to `[ OK ]` / `[ WARNING ]` / `[ SUGGESTION ]`, the `-[ AurorLinux Results ]-` block with **Warnings** (`!`) and **Suggestions** (`*`) — each with Details, Solution and related resources —, *Follow-up*, *security scan details* (hardening index with a 20-cell `#` bar, modules, components) and files. The extra **Privilege escalation (linPEAS-style)** section shows the chains under each test.

```bash
sudo aurorlinux audit system                 # like `lynis audit system`
sudo aurorlinux audit system --esp           # everything in Spanish
aurorlinux audit system --pentest            # linPEAS focus: escalation + credentials
aurorlinux show details PE-SUDO-001          # like `lynis show details TEST-ID`
aurorlinux show graph                        # attack graph of the last audit
less /var/log/aurorlinux.log                 # debug log (root; $HOME otherwise)
grep '^warning\[\]' /var/log/aurorlinux-report.dat
```

| Option (Lynis) | Effect |
|---|---|
| `--quick` / `-Q` | No visual pacing: fast run (a few seconds) |
| `--wait` | Pause between sections (`[ Press [ENTER] to continue… ]`) |
| `--quiet` / `-q` | No console output; log and report are still written |
| `--no-colors` | No colors |
| `--cronjob` | No colors or alignment, for cron |
| `--warnings-only` | Only `[ WARNING ]` lines and the warnings block |
| `--pentest` | Only escalation, credentials and privileges |
| `--tests "ID ID"` | Only those tests |
| `--logfile F` / `--report-file F` / `--no-log` | Log and `.dat` paths |
| `--delay MS` | Pace between lines (default 180 ms on a terminal, like Lynis; 0 in pipes/cron) |
| `--modern` | Previous summary view (score + attack paths first) |

### Pentest mode

- Run it **without sudo** (e.g. from a `www-data` shell during an authorized test): it switches to `Pentest [✔] (running non-privileged)` and answers "how does *this* user become root?". Files go to that user's `$HOME`.
- `--pentest` limits the run to escalation, credentials, users and privileges (faster, closer to linPEAS). With `sudo`, it shows `Pentest [✔] (running privileged)` and starts the graph from every local account.

Files (like Lynis: `/var/log` as root, `$HOME` otherwise, mode 600): `aurorlinux.log` (`YYYY-MM-DD HH:MM:SS Performing test ID …`, `Warning: … [test:ID] [details:…] [solution:…]`), `aurorlinux-report.dat` (`key=value`, `warning[]=ID|message|details|solution|`, `suggestion[]=…`, `attack_path[]=…`, `attack_graph[]=…`, `hardening_index=`) and `aurorlinux-report.json` (used by `show`). If the audit ran with sudo, use `sudo aurorlinux show graph` to read the root-only report.

### More options

```bash
sudo aurorlinux -html report.html -json base.json
sudo aurorlinux -baseline base.json                  # what changed?
sudo aurorlinux -fix-script fix.sh                   # generate a script to review
aurorlinux list --all                                # check catalog
aurorlinux -category ssh,network -min-severity high
aurorlinux -json - | jq '.graph[].starts'            # CI integration
aurorlinux demo                                      # sample run on a fictitious server
```

### On Linux servers (no browser)

The HTML report is for desktops. On a server, everything can be reviewed from the terminal:

```bash
sudo aurorlinux -json base.json -report report.txt   # audit and save
aurorlinux show base.json                            # detailed view with a pager (less)
aurorlinux show base.json -status fail -min-severity high
aurorlinux show base.json -id SSH-001,FS-001         # details of specific checks
less report.txt                                      # full plain-text report
sudo aurorlinux -d                                   # detailed console output
```

`show` uses the language of the saved report. `-report` produces plain text without colors, handy for an email or a ticket.

### Get the fix commands from an AI

```bash
sudo aurorlinux audit system --esp       # audit (Spanish findings)
sudo aurorlinux show ai -anon            # writes ./aurorlinux-ai.md
```

`aurorlinux-ai.md` is a Markdown prompt to paste into or attach to any AI assistant (Claude, ChatGPT, Gemini, a local model…). It contains instructions for the AI, the system context (OS, kernel, architecture, container) and every failed finding with its evidence, suggested remediation and script, references, attack paths, and the list of checks that did not apply, so the AI does not "fix" things that are not installed. The AI is asked to give, per finding, the exact commands for that distribution, a verification command and a rollback, to never lock you out of SSH, to ask before touching services that may be in use, and to finish with a single low-risk script. Then re-run the audit to see the new hardening index.

### Hardening index

The index is the severity-weighted share of passed checks (critical 10, high 6, medium 3, low 1). **Any failed critical check caps it at 59 (grade F)**, because a critical finding is a direct route to compromise whatever the rest looks like. The cap is always explained: the console shows `Index cap : raw 87, capped at 59: failed critical check … — PE-SUDO-001`, and JSON carries `score_raw` and `score_cap` (`value`, `reason`, `findings`), also in the log, the `.dat` file (`hardening_index_raw`, `hardening_index_cap*`), HTML and `aurorlinux-ai.md`.

- Credentials are always redacted; `-anon` also replaces the hostname and user name with `HOST` / `USER`. Review the file before sending it outside your organization.
- When run with `sudo`, the file is handed to your user so you can open and upload it. Use `-o FILE` to change the path (`-o -` prints it), or `-ai FILE` during the audit.
- The language follows the saved report: run the audit with `--esp` for Spanish findings.

### Recommendations with references

Every failed finding comes with, in a single block: a **recommendation**, a **fix script** (when applicable) and **numbered references**:

1. The check's own documentation (written in the YAML): man pages (`sshd_config`, `sudoers`, `shadow`…), kernel docs, Apple, Docker and Redis/MongoDB guides, GTFOBins, CIS Benchmarks.
2. Automatically derived links: each **MITRE ATT&CK** technique (`attack.mitre.org`) and each **NIST SP 800-53 r5** / **NIST CSF 2.0** control (`csf.tools`). ISO 27001 has no public per-control pages, so only the control ID is shown.

The compact console view shows the check's own references; the detailed views (`-d`, `show`, `-report`, HTML) show all of them. The remediation script includes them as `# Ref:` comments. A test fails if any check lacks at least one titled `https` reference.

```yaml
  references:
    - {title: "sshd_config(5): PermitRootLogin", url: "https://man.openbsd.org/sshd_config#PermitRootLogin"}
```

### Preconditions (`when`)

A check with `when` is only evaluated if its condition holds; otherwise it is **SKIPPED** with the reason. For example, SSH checks only count if sshd is reachable from the network (`sshd_config` ports listening outside loopback). `-ignore-when` forces all of them to run (useful for preventive hardening).

```yaml
  when:
    source: {type: sshd_exposed}
    assert: {op: not_empty}
    reason: {en: sshd is not reachable from the network, es: sshd no es accesible desde la red}
```

Without `sudo` it works the same, but skips checks that need root (sudoers, shadow, firewall on Linux).

Exit codes: `0` no failures · `1` low/medium failures · `2` high/critical failures · `3` usage error.

Cross-compiling:

```bash
GOOS=linux GOARCH=amd64 go build -o aurorlinux-linux-amd64 ./cmd/aurorlinux
GOOS=linux GOARCH=arm64 go build -o aurorlinux-linux-arm64 ./cmd/aurorlinux
```

## Writing a check

Create a `.yaml` file (a list of checks) and load it with `-checks DIR`. A check with the same ID as a built-in one replaces it.

```yaml
- id: CUS-001
  title: {en: Telnet client installed, es: Cliente telnet instalado}
  check: {en: Checking telnet client, es: Buscando cliente telnet}
  platforms: [linux]
  severity: low
  category: custom
  source: {type: command, cmd: [sh, -c, "command -v telnet || true"]}
  assert: {op: empty}
  offensive: {lateral: true, mitre: [T1021]}
  compliance: {iso27001: [A.8.19], nist80053: [CM-7]}
  remediation:
    text: {en: Remove the telnet package, es: Desinstala el paquete telnet}
  references:
    - {title: "CIS Benchmarks", url: "https://www.cisecurity.org/cis-benchmarks"}
```

**Sources (`source.type`)**: `file` (path/paths glob + regex pattern), `file_stat` (mode/owner/group), `sysctl`, `sshd` (effective config, Include and defaults), `command` (+ pattern), `defaults` (macOS), `accounts` (uid0, empty_password), `group_members`, `suid` (gtfobins/all), `world_writable`, `listening` (`ALL:<port>`, `LOCAL:<port>`, `<ip>:<port>`), `sshd_exposed` (sshd sockets outside loopback), `probe` (built-in privilege-escalation probes).

**Operators (`assert.op`)**: `equals`, `not_equals`, `in`, `not_in`, `regex`, `not_regex`, `lte`, `gte` (accepts 30s/2m/1h), `mode_max`, `exists`, `not_exists`, `empty`, `not_empty`, `none_match`, `any_match`. `missing: pass|fail|skip` defines what happens when the value does not exist.

Helpers available in `remediation.script`: `set_sshd KEY VALUE`, `set_sysctl KEY VALUE`, `backup FILE`.

## Roadmap

- Package inventory cross-checked against OSV / CISA KEV (actively exploited CVEs)
- Agentless fleet scanning over SSH with a consolidated report
- Auditing Docker `daemon.json` and Kubernetes RBAC from the host
- More checks: PAM, password policies, kernel modules, TCC/MDM on macOS

## License

AurorLinux is distributed under the [Apache License 2.0](LICENSE): you may use, modify and redistribute it (including commercially) as long as you keep the copyright notice and the [NOTICE](NOTICE) file. It is provided "as is", without warranties.

Copyright 2026 [uandmeat6ix](https://github.com/uandmeat6ix). Use it only on systems you are authorized to audit.
