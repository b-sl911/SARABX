#!/usr/bin/env bash
# ==============================================================================
# SARABX — One-Command Installer for Kali Linux & POSIX Systems (Python 3.12+)
# ==============================================================================
# Usage (from GitHub):
#   curl -fsSL https://raw.githubusercontent.com/b-sl911/SARABX/main/install.sh | bash
#
# Usage (from cloned repo):
#   bash install.sh
#
# Uninstall:
#   bash install.sh --uninstall
# ==============================================================================

set -euo pipefail

REPO_URL="${SARABX_REPO_URL:-https://github.com/b-sl911/SARABX.git}"
INSTALL_DIR="${SARABX_HOME:-${HOME}/.local/share/sarabx}"
BIN_DIR="${HOME}/.local/bin"
BIN_LINK="${BIN_DIR}/sarabx"

info()  { printf '\033[1;37m[SARABX]\033[0m %s\n' "$1"; }
warn()  { printf '\033[1;33m[WARN]\033[0m   %s\n' "$1"; }
error() { printf '\033[1;31m[ERROR]\033[0m  %s\n' "$1" >&2; exit 1; }

if [[ "${1:-}" == "--uninstall" ]]; then
    info "Uninstalling SARABX..."
    rm -f "${BIN_LINK}"
    rm -rf "${INSTALL_DIR}"
    info "SARABX removed cleanly."
    exit 0
fi

# 1. Verify Python 3.12+
PYTHON_BIN=""
for candidate in python3.13 python3.12 python3; do
    if command -v "${candidate}" >/dev/null 2>&1; then
        if "${candidate}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
            PYTHON_BIN="${candidate}"
            break
        fi
    fi
done

if [[ -z "${PYTHON_BIN}" ]]; then
    error "Python 3.12+ is required. On Kali Linux run: sudo apt update && sudo apt install -y python3 python3-venv"
fi

info "Using Python interpreter: $(${PYTHON_BIN} --version)"

# 2. Determine source directory (local checkout vs remote git clone)
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "${SCRIPT_DIR}" && -f "${SCRIPT_DIR}/pyproject.toml" && -d "${SCRIPT_DIR}/sarabx" ]]; then
    SOURCE_DIR="${SCRIPT_DIR}"
    info "Installing SARABX from local directory: ${SOURCE_DIR}"
else
    command -v git >/dev/null 2>&1 || error "git is required for remote installation. Run: sudo apt install -y git"
    mkdir -p "$(dirname "${INSTALL_DIR}")"
    if [[ -d "${INSTALL_DIR}/.git" ]]; then
        info "Updating existing SARABX checkout in ${INSTALL_DIR}..."
        git -C "${INSTALL_DIR}" pull --ff-only
    else
        info "Cloning SARABX into ${INSTALL_DIR}..."
        rm -rf "${INSTALL_DIR}"
        git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
    fi
    SOURCE_DIR="${INSTALL_DIR}"
fi

# 3. Create isolated virtual environment
VENV_DIR="${SOURCE_DIR}/.venv"
if [[ ! -d "${VENV_DIR}" ]]; then
    info "Creating virtual environment at ${VENV_DIR}..."
    "${PYTHON_BIN}" -m venv "${VENV_DIR}" || error "Failed to create venv. On Kali Linux run: sudo apt install -y python3-venv"
fi

# 4. Install SARABX package
info "Installing SARABX dependencies..."
"${VENV_DIR}/bin/python" -m pip install --upgrade pip --quiet
"${VENV_DIR}/bin/python" -m pip install --editable "${SOURCE_DIR}" --quiet

# 5. Expose global `sarabx` symlink in ~/.local/bin
mkdir -p "${BIN_DIR}"
ln -sf "${VENV_DIR}/bin/sarabx" "${BIN_LINK}"
chmod +x "${BIN_LINK}"

info "Installation complete!"
"${BIN_LINK}" --version

if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    warn "${BIN_DIR} is not currently in your PATH."
    printf 'Add it to your shell profile (~/.zshrc or ~/.bashrc):\n'
    printf '  export PATH="$HOME/.local/bin:$PATH"\n'
fi

info "Run 'sarabx --help' to get started."
