package report

import (
	"fmt"
	"os"
	"strings"
	"time"

	"aurorlinux/internal/engine"
	"aurorlinux/internal/i18n"
)

const fixHelpers = `set -u
[ "$(id -u)" -eq 0 ] || { echo "Run as root / Ejecutar como root"; exit 1; }
SSHD_CHANGED=0

backup() { [ -e "$1" ] && [ ! -e "$1.aurorlinux.bak" ] && cp -p "$1" "$1.aurorlinux.bak"; return 0; }

# set_sshd KEY VALUE — prepends to a 00- drop-in (first value wins in sshd)
set_sshd() {
  local key="$1"; shift; local val="$*"
  local main=/etc/ssh/sshd_config dropin=/etc/ssh/sshd_config.d/00-aurorlinux.conf
  backup "$main"
  if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d' "$main"; then
    mkdir -p /etc/ssh/sshd_config.d; touch "$dropin"; chmod 600 "$dropin"
    { grep -viE "^[[:space:]]*${key}[[:space:]]" "$dropin"; echo "${key} ${val}"; } > "$dropin.tmp" && mv "$dropin.tmp" "$dropin"
  else
    { echo "${key} ${val}"; grep -viE "^[[:space:]]*${key}[[:space:]]" "$main" || true; } > "$main.tmp" && cat "$main.tmp" > "$main" && rm -f "$main.tmp"
  fi
  SSHD_CHANGED=1
}

# set_sysctl KEY VALUE — applies now and persists in /etc/sysctl.d
set_sysctl() {
  local key="$1" val="$2" f=/etc/sysctl.d/99-aurorlinux.conf
  sysctl -w "${key}=${val}" >/dev/null
  touch "$f"; { grep -v "^${key}[[:space:]]*=" "$f" || true; echo "${key} = ${val}"; } > "$f.tmp" && mv "$f.tmp" "$f"
}
`

const fixFooter = `
if [ "$SSHD_CHANGED" -eq 1 ]; then
  if sshd -t; then
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload 2>/dev/null \
      || launchctl kickstart -k system/com.openssh.sshd 2>/dev/null || true
  else
    echo "sshd -t failed: restore /etc/ssh/sshd_config.aurorlinux.bak and remove /etc/ssh/sshd_config.d/00-aurorlinux.conf"
  fi
fi
`

// WriteFixScript writes a reviewed-by-human remediation script. It is never executed by AurorLinux.
func WriteFixScript(r *Report, path string) (int, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "#!/usr/bin/env bash\n# %s — %s — %s\n# %s\n# %s\n\n",
		i18n.T("fix_h1"), r.Host.Hostname, time.Now().Format(time.RFC3339), i18n.T("fix_h2"), i18n.T("fix_h3"))
	b.WriteString(fixHelpers)
	n := 0
	for _, f := range r.Findings {
		if f.Status != engine.Fail || strings.TrimSpace(f.Script) == "" {
			continue
		}
		n++
		fmt.Fprintf(&b, "\n# ── %s [%s] %s\n", f.ID, strings.ToUpper(f.Severity), f.Title)
		if f.Remediation != "" {
			fmt.Fprintf(&b, "# %s\n", strings.ReplaceAll(f.Remediation, "\n", "\n# "))
		}
		for _, r := range f.References {
			if r.Kind == "doc" {
				fmt.Fprintf(&b, "# Ref: %s — %s\n", r.Label(), r.URL)
			}
		}
		b.WriteString(strings.TrimSpace(f.Script) + "\n")
	}
	b.WriteString(fixFooter)
	return n, os.WriteFile(path, []byte(b.String()), 0o700)
}
