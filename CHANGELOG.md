# Changelog

## 1.3.0

### Fixed
- **PE-SYSD-001 false positives (critical).** Units were read directly from `/usr/lib/systemd/system`, so a unit masked in `/etc/systemd/system` was still analysed, and every absolute path of `ExecStart` (including arguments such as `--log /var/log/gpu-manager.log` and redirections inside `sh -c`) was treated as an executable. Units are now resolved by systemd itself (`systemctl show`: `LoadState`, `UnitFileState`, `ActiveState`, `FragmentPath`, `DropInPaths`, `User`, `Exec*`). Without a running systemd, the same rules are applied to the unit files: precedence `/etc` > `/run` > `/usr/local/lib` > `/usr/lib`, masks, drop-ins, and `ExecStart=` resets. Masked, not-found and disabled-inactive units are skipped.
- **Inconsistent attack-path counts.** The log's `Attack paths` line counted failed offensive findings (11), while the console counted attack-graph paths (2). Both now report graph paths as `total (exposed X, conditional Y)`. The old number is kept in the log as `Offensive findings`.
- English and Spanish systemd messages now say the same thing.

### Changed
- **PE-SYSD-001** now covers only code execution as root: a modifiable unit file or drop-in, an `Exec*` executable, the script an interpreter runs, or the first command of `sh -c`.
- **New PE-SYSD-002** (medium) covers the other files a root service uses (arguments, logs, output files, redirections) when they sit in a directory writable by others. A symlink there lets an attacker make root overwrite a file; it does not give code execution. Severity drops to **low** when only system accounts without a login (UID < 1000, `nologin`/`false` shell) can write the location, as with Ubuntu's `/var/log` (`root:syslog 0775`). Low-risk findings create no attack-graph edge, and the others create a conditional edge. `fs.protected_symlinks` is not treated as a mitigation, because it only covers sticky, world-writable directories.
- Probes can now override a check's severity for a given result (`Result.Severity`). This is used only by PE-SYSD-002.

### Added
- **Explained hardening index.** The 59 cap whenever a critical check fails is intentional and unchanged, but it is now explicit:
  - JSON gains `score_raw` and `score_cap` (`value`, `reason`, `findings`). `score_cap` is present only when the cap lowered the score.
  - The console, log, `.dat` (`hardening_index_raw`, `hardening_index_cap`, `hardening_index_cap_findings`), HTML, text report and `aurorlinux-ai.md` show the raw score, the final score and the IDs that caused the cap.
  - Attack paths never trigger the cap.
- **Attack-path counts** are calculated in a single place (`Report.SetGraph`) and appear as:
  - JSON `attack_graph_summary` (`total`, `exposed`, `conditional`);
  - `.dat` `attack_paths_total`, `attack_paths_exposed`, `attack_paths_conditional`;
  - log `exposure=exposed|conditional` on each path.

  `possible=true` means at least one step is conditional (`[ CHECK NEEDED ]`); `possible=false` means every step is direct (`[ EXPOSED ]`). `aurorlinux-ai.md` includes this legend.
- Every log `Result:` line includes the test ID, e.g. `Result: PASS [KRN-011] (severity medium)`.
- Tests:
  - score with and without a failed critical check;
  - systemd fixtures: a `/var/log` output file, `--log=`, `sh -c 'dmesg > /var/log/dmesg'`, a writable `ExecStart`, an interpreted script, masked, disabled and non-root units, precedence and drop-ins, `systemctl show` parsing;
  - probe severity override;
  - a conditional path is never `EXPOSED`;
  - identical path counts in the log, `.dat`, console, JSON and `aurorlinux-ai.md`.

## 1.2.0
- `aurorlinux show ai` / `-ai FILE` / `-anon`: Markdown prompt to get fix commands from an AI assistant.
- Installer: `/usr/bin` symlink when sudo's `secure_path` lacks `/usr/local/bin`.

## 1.1.0
- 73 Lynis-coverage checks (boot, PAM, mounts, packages, logging, time, MAC frameworks, web servers, databases, PHP, SNMP, SSH).

## 1.0.0
- First public release.
