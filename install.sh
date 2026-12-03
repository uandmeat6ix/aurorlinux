#!/bin/sh
# AurorLinux installer
#
#   curl -fsSL https://raw.githubusercontent.com/uandmeat6ix/aurorlinux/main/install.sh | sudo sh   # system-wide (recommended)
#   curl -fsSL https://raw.githubusercontent.com/uandmeat6ix/aurorlinux/main/install.sh | sh        # current user only
#
# Environment:
#   AURORLINUX_VERSION  release tag to install (default: latest), e.g. v1.0.0
#   AURORLINUX_BINDIR   install directory (default: /usr/local/bin if writable, else ~/.local/bin)
#
# Downloads a static binary from GitHub Releases and verifies its SHA256
# against the release's SHA256SUMS before installing. Never calls sudo itself.
set -eu

REPO="uandmeat6ix/aurorlinux"
VERSION="${AURORLINUX_VERSION:-latest}"
BINDIR="${AURORLINUX_BINDIR:-}"

say() { printf '%s\n' "$*"; }
fail() { printf 'aurorlinux-install: %s\n' "$*" >&2; exit 1; }

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin) ;;
  *) fail "unsupported OS: $os (Linux and macOS only)" ;;
esac

case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

asset="aurorlinux-${os}-${arch}"
if [ "$VERSION" = "latest" ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  base="https://github.com/${REPO}/releases/download/${VERSION}"
fi

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "curl or wget is required"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "sha256sum or shasum is required to verify the download"
  fi
}

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t aurorlinux)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "AurorLinux installer — ${asset} (${VERSION})"
download "${base}/${asset}" "${tmp}/${asset}" || fail "download failed: ${base}/${asset}"
download "${base}/SHA256SUMS" "${tmp}/SHA256SUMS" || fail "download failed: ${base}/SHA256SUMS"

expected=$(awk -v f="$asset" '$2 == f {print $1}' "${tmp}/SHA256SUMS")
[ -n "$expected" ] || fail "${asset} is not listed in SHA256SUMS"
actual=$(sha256 "${tmp}/${asset}")
[ "$expected" = "$actual" ] || fail "checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
say "  checksum OK (${actual})"

if [ -z "$BINDIR" ]; then
  if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
    BINDIR=/usr/local/bin
  else
    BINDIR="${HOME}/.local/bin"
  fi
fi
mkdir -p "$BINDIR"
chmod 0755 "${tmp}/${asset}"
mv "${tmp}/${asset}" "${BINDIR}/aurorlinux" || fail "cannot write to ${BINDIR} (try: curl -fsSL … | sudo sh)"

say "  installed: ${BINDIR}/aurorlinux ($("${BINDIR}/aurorlinux" version))"

# Some distros (RHEL, CentOS, Rocky, Alma, Fedora, Amazon Linux) ship a sudo
# secure_path without /usr/local/bin. When installing as root there, add a
# /usr/bin symlink so `sudo aurorlinux` works. Never overwrites a real file.
secure_path() {
  p=$(sudo -V 2>/dev/null | sed -n "s/^Value to override user's \$PATH with: //p" | head -n1)
  if [ -z "$p" ]; then
    p=$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null \
      | sed -n 's/^[[:space:]]*Defaults[[:space:]].*secure_path[[:space:]]*=[[:space:]]*"\{0,1\}\([^"[:space:]]*\).*/\1/p' | tail -n1)
  fi
  printf '%s' "$p"
}
if [ "$(id -u)" -eq 0 ] && [ "$BINDIR" = /usr/local/bin ]; then
  sp=$(secure_path)
  if [ -n "$sp" ]; then
    case ":${sp}:" in
      *":/usr/local/bin:"*) ;;
      *)
        if [ ! -e /usr/bin/aurorlinux ] || [ -L /usr/bin/aurorlinux ]; then
          ln -sf /usr/local/bin/aurorlinux /usr/bin/aurorlinux
          say "  linked:    /usr/bin/aurorlinux -> /usr/local/bin/aurorlinux (sudo secure_path lacks /usr/local/bin)"
        fi
        ;;
    esac
  fi
fi

# sudo resets PATH to its secure_path (/usr/local/sbin:/usr/local/bin:/usr/sbin:...),
# so only a system directory is reachable as plain `sudo aurorlinux`.
cmd=aurorlinux
case "$BINDIR" in
  /usr/local/bin|/usr/bin|/usr/local/sbin|/usr/sbin|/bin|/sbin) ;;
  *)
    cmd="${BINDIR}/aurorlinux"
    say ""
    say "  ! Installed for this user only. 'sudo aurorlinux' will not find it"
    say "    (sudo uses its own secure_path). For a system-wide install run:"
    say "      curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | sudo sh"
    case ":${PATH}:" in
      *":${BINDIR}:"*) ;;
      *) say "    To run it without the full path, add to ~/.profile:"
         say "      export PATH=\"${BINDIR}:\$PATH\"" ;;
    esac
    ;;
esac
say ""
say "Run:   sudo ${cmd} audit system --esp"
say "Graph: sudo ${cmd} show graph"
