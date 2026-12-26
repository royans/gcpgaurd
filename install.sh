#!/bin/sh
set -eu

REPO="royans/gcpgaurd"
INSTALL_DIR="${GCPGUARD_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${GCPGUARD_VERSION:-latest}"

detect_platform() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)  os_tag="linux" ;;
    Darwin) os_tag="darwin" ;;
    *)
      echo "Unsupported OS: $os" >&2
      exit 1
      ;;
  esac

  case "$arch" in
    x86_64|amd64)  arch_tag="x86_64" ;;
    arm64|aarch64)
      if [ "$os_tag" = "darwin" ]; then
        arch_tag="arm64"
      else
        arch_tag="aarch64"
      fi
      ;;
    *)
      echo "Unsupported architecture: $arch" >&2
      exit 1
      ;;
  esac

  ARTIFACT="gcpguard-${os_tag}-${arch_tag}"
}

verify_sha256() {
  file="$1"
  sums_file="$2"
  expected="$(awk -v name="$ARTIFACT" '$2 == name { print $1 }' "$sums_file")"
  if [ -z "$expected" ]; then
    echo "Error: $ARTIFACT not found in SHA256SUMS.txt; aborting unverified install." >&2
    exit 1
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{ print $1 }')"
  else
    echo "Error: neither sha256sum nor shasum found to verify download." >&2
    exit 1
  fi

  if [ "$actual" != "$expected" ]; then
    echo "Checksum mismatch for $ARTIFACT! Expected $expected, got $actual" >&2
    exit 1
  fi
}

main() {
  detect_platform

  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT

  echo "Downloading ${ARTIFACT}..."
  curl -fsSL "${BASE_URL}/${ARTIFACT}" -o "${tmpdir}/${ARTIFACT}"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"

  verify_sha256 "${tmpdir}/${ARTIFACT}" "${tmpdir}/SHA256SUMS.txt"

  mkdir -p "$INSTALL_DIR"
  chmod +x "${tmpdir}/${ARTIFACT}"
  mv "${tmpdir}/${ARTIFACT}" "${INSTALL_DIR}/gcpguard"

  echo "Installed gcpguard to ${INSTALL_DIR}/gcpguard"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      echo "Note: add ${INSTALL_DIR} to your PATH:"
      echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

main "$@"
