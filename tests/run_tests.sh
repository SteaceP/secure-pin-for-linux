#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"

echo "=== Building Secure PIN for Linux ==="
if command -v cmake >/dev/null 2>&1; then
    if [ -f build/CMakeCache.txt ]; then
        if ! grep -q "CMAKE_CACHEFILE_DIR:INTERNAL=$DIR/build" build/CMakeCache.txt 2>/dev/null; then
            echo "Stale CMake cache detected, clearing build cache..."
            rm -rf build/CMakeCache.txt build/CMakeFiles
        fi
    fi
    cmake -B build -S . -DCMAKE_BUILD_TYPE=Debug -DBUILD_COSMIC_APPLET=OFF
    cmake --build build
elif command -v make >/dev/null 2>&1; then
    make -j"$(nproc 2>/dev/null || echo 2)"
else
    echo "Neither cmake nor make found" >&2
    exit 1
fi

echo ""
echo "=== Checking Python GTK4 / Libadwaita Settings App ==="
python3 -m py_compile gui/tpm-pin-settings
./gui/tpm-pin-settings --version
python3 - <<'PY'
import importlib.machinery
import importlib.util
import os
import tempfile

loader = importlib.machinery.SourceFileLoader("tpm_pin_settings_mod", "gui/tpm-pin-settings")
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

with tempfile.TemporaryDirectory() as tmp:
    sys_dir = os.path.join(tmp, "sys")
    usr_dir = os.path.join(tmp, "usr")
    sys_wings = os.path.join(sys_dir, "com.system76.CosmicPanel.Panel", "v1", "plugins_wings")
    os.makedirs(os.path.dirname(sys_wings), exist_ok=True)
    with open(sys_wings, "w", encoding="utf-8") as fh:
        fh.write('Some((["com.system76.CosmicPanelWorkspacesButton", "com.system76.CosmicPanelAppButton"],["com.system76.CosmicAppletStatusArea","com.system76.CosmicAppletPower"]))\n')

    assert not mod.is_cosmic_panel_applet_enabled(config_root=usr_dir)
    mod.toggle_cosmic_panel_applet(True, config_root=usr_dir, system_root=sys_dir)
    assert mod.is_cosmic_panel_applet_enabled(config_root=usr_dir)
    # Idempotency check
    mod.toggle_cosmic_panel_applet(True, config_root=usr_dir, system_root=sys_dir)
    usr_wings = os.path.join(usr_dir, "com.system76.CosmicPanel.Panel", "v1", "plugins_wings")
    with open(usr_wings, "r", encoding="utf-8") as fh:
        raw = fh.read()
    assert ",," not in raw, f"Double comma in wings RON: {raw!r}"
    expected_enabled = (
        'Some(([\n'
        '    "com.system76.CosmicPanelWorkspacesButton",\n'
        '    "com.system76.CosmicPanelAppButton",\n'
        '], [\n'
        '    "com.system76.CosmicAppletStatusArea",\n'
        f'    "{mod.COSMIC_APPLET_ID}",\n'
        '    "com.system76.CosmicAppletPower",\n'
        ']))\n'
    )
    assert raw == expected_enabled, f"Unexpected RON layout:\n{raw}\nvs\n{expected_enabled}"
    left, right = mod.parse_cosmic_plugins_wings(raw)
    assert left == [
        "com.system76.CosmicPanelWorkspacesButton",
        "com.system76.CosmicPanelAppButton",
    ]
    assert right == [
        "com.system76.CosmicAppletStatusArea",
        mod.COSMIC_APPLET_ID,
        "com.system76.CosmicAppletPower",
    ]
    center_ron = mod._format_cosmic_plugins_center(["a", "b"])
    assert ",," not in center_ron, f"Double comma in center RON: {center_ron!r}"
    assert center_ron == 'Some([\n    "a",\n    "b",\n])\n'
    mod.toggle_cosmic_panel_applet(False, config_root=usr_dir, system_root=sys_dir)
    assert not mod.is_cosmic_panel_applet_enabled(config_root=usr_dir)
    with open(usr_wings, "r", encoding="utf-8") as fh:
        left2, right2 = mod.parse_cosmic_plugins_wings(fh.read())
    assert left2 == [
        "com.system76.CosmicPanelWorkspacesButton",
        "com.system76.CosmicPanelAppButton",
    ]
    assert right2 == ["com.system76.CosmicAppletStatusArea", "com.system76.CosmicAppletPower"]
print("COSMIC panel config unit tests: PASSED")
PY
echo "Python syntax check: PASSED"

echo ""
echo "=== Checking Shell Completions ==="
bash -n packaging/completions/tpm-pin-ctl.bash
echo "Completion checks: PASSED"

echo ""
echo "=== Running Automated Tests ==="
if command -v cargo >/dev/null 2>&1 || [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH" cargo test --manifest-path cosmic-applet/Cargo.toml
fi
SWTPM_PID=""
SWTPM_DIR=""

# Prefer isolated swtpm if available to avoid burning hardware TPM DA tries during tests
if which swtpm >/dev/null 2>&1; then
    SWTPM_DIR=$(mktemp -d /tmp/swtpm_test.XXXXXX)
    echo "Starting isolated swtpm in $SWTPM_DIR ..."
    swtpm_setup --tpm2 --tpm-state "$SWTPM_DIR" --createek 2>/dev/null || true
    swtpm socket --tpm2 \
        --tpmstate dir="$SWTPM_DIR" \
        --ctrl type=tcp,port=2322 \
        --server type=tcp,port=2321 \
        --flags not-need-init,startup-clear &
    SWTPM_PID=$!
    sleep 0.8
    export TCTI="swtpm:host=127.0.0.1,port=2321"
    echo "swtpm running (PID $SWTPM_PID, TCTI=$TCTI)"
elif [ -r /dev/tpmrm0 ] && [ -w /dev/tpmrm0 ]; then
    echo "Using hardware TPM: /dev/tpmrm0"
fi

cleanup() {
    if [ -n "$SWTPM_PID" ]; then
        kill "$SWTPM_PID" 2>/dev/null || true
    fi
    if [ -n "$SWTPM_DIR" ] && [ -d "$SWTPM_DIR" ]; then
        rm -rf "$SWTPM_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT

./build/test_pam_harness

echo ""
echo "=== CLI Smoke Tests ==="
./build/tpm-pin-ctl --version
./build/tpm-pin-ctl status || true
echo ""
./build/tpm-pin-ctl status --json | python3 -m json.tool
./build/tpm-pin-ctl config list --json | python3 -m json.tool
./build/tpm-pin-ctl list --json | python3 -m json.tool
(./build/tpm-pin-ctl doctor --json || true) | python3 -m json.tool

echo ""
echo "=== All Tests Completed Successfully! ==="
