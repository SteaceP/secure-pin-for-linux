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
./gui/tpm-pin-settings --help >/dev/null
python3 - <<'PY'
import importlib.machinery
import importlib.util
import os
import re
import tempfile

def _slugify_github_heading(text):
    return re.sub(r'[^a-z0-9 _-]', '', text.strip().lower()).replace(' ', '-')

def _validate_wiki_target(key, wiki_path):
    assert isinstance(wiki_path, str) and wiki_path.strip(), f"Missing wiki_path for {key}"
    page, _, anchor = wiki_path.partition("#")
    md_path = os.path.join("docs", "wiki", f"{page}.md")
    assert os.path.isfile(md_path), f"Missing wiki page {md_path} referenced by {key}"
    if anchor:
        with open(md_path, "r", encoding="utf-8") as fh:
            headings = re.findall(r'^#{1,6}\s+(.+)$', fh.read(), re.MULTILINE)
        slugs = {_slugify_github_heading(h) for h in headings}
        assert anchor in slugs, f"Anchor '#{anchor}' (from {key}) not found in {md_path}; found {sorted(slugs)}"

loader = importlib.machinery.SourceFileLoader("tpm_pin_settings_mod", "gui/tpm-pin-settings")
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

expected_help_keys = {
    "grp_status", "row_tpm", "row_hw", "row_bus", "row_enroll",
    "grp_scopes", "sw_login", "sw_lock", "sw_sudo", "sw_polkit", "sw_keyring",
    "grp_pam", "sw_pam", "grp_cosmic", "sw_cosmic_applet",
    "grp_users", "row_users_ctrl",
    "grp_policy", "sw_digits", "sw_simple", "spin_min", "spin_max",
    "grp_tpm", "sw_pcr", "row_pcr7_boots", "row_da", "spin_da_tries", "spin_da_recovery", "spin_da_lockout", "row_da_apply",
    "grp_diag_ctrl",
    "dlg_owner_auth", "dlg_login_pwd", "dlg_new_pin", "dlg_lockout_auth",
}
missing_help = expected_help_keys - set(mod.HELP_TEXTS.keys())
assert not missing_help, f"Missing HELP_TEXTS keys: {missing_help}"
for key, val in mod.HELP_TEXTS.items():
    assert isinstance(val, tuple) and len(val) == 3, f"Bad HELP_TEXTS[{key}]"
    title, body, wiki_path = val
    assert isinstance(title, str) and len(title.strip()) >= 3, f"Short title for {key}"
    assert isinstance(body, str) and len(body.strip()) >= 40, f"Short body for {key}"
    _validate_wiki_target(key, wiki_path)

expected_diag_keys = {
    "tpm_device", "tpm_device_perms", "tpm_da_lockout", "config_integrity",
    "tpm_verify_helper", "pam_module", "pam_integration", "polkit_dropin",
    "data_dir_perms", "blob_integrity", "enrollment_sync", "secure_boot_pcr7",
    "tpm_hierarchy_auth", "keyring_pam", "cosmic_applet",
}
missing_diag = expected_diag_keys - set(mod.DIAG_HELP_TEXTS.keys())
assert not missing_diag, f"Missing DIAG_HELP_TEXTS keys: {missing_diag}"
for key, val in mod.DIAG_HELP_TEXTS.items():
    assert isinstance(val, tuple) and len(val) == 3, f"Bad DIAG_HELP_TEXTS[{key}]"
    title, body, wiki_path = val
    assert isinstance(title, str) and len(title.strip()) >= 3, f"Short diag title for {key}"
    assert isinstance(body, str) and len(body.strip()) >= 40, f"Short diag body for {key}"
    _validate_wiki_target(key, wiki_path)

if mod.Gtk.init_check() and mod.Gdk.Display.get_default() is not None:
    mod.Adw.init()
    for widget in (
        mod.Adw.ActionRow(),
        mod.Adw.ExpanderRow(),
        mod.Adw.SwitchRow(),
        mod.Adw.SpinRow.new_with_range(4, 64, 1),
        mod.Adw.PasswordEntryRow(),
    ):
        mod.attach_row_info(widget, "row_tpm")
    grp = mod.Adw.PreferencesGroup()
    mod.attach_group_info(grp, "grp_status")
    mod._make_action_button_row([mod.Gtk.Button(label="Test")])
    print("GUI widget smoke tests: PASSED")
else:
    print("GUI widget smoke tests: SKIPPED (no display available)")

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

assert mod._is_valid_sha256_hex("3ec42da9bca3b220f0332ab4e97caed0290c35bcc2909cb8e6bf49c70aa12862")
assert not mod._is_valid_sha256_hex("short")
assert not mod._is_valid_sha256_hex("g" * 64)
assert mod._short_digest("3ec42da9bca3b220f0332ab4e97caed0290c35bcc2909cb8e6bf49c70aa12862") == "3EC42DA9BCA3…0AA12862"
hint_digits = mod._format_pin_rules_hint({"min_length": 4, "max_length": 32, "digits_only": True, "disallow_simple_pins": True})
assert "4–32" in hint_digits and "numbers" in hint_digits and "123456" in hint_digits
hint_alpha = mod._format_pin_rules_hint({"min_length": 6, "max_length": 16, "digits_only": False, "disallow_simple_pins": False})
assert "6–16" in hint_alpha and "letters" in hint_alpha and "123456" not in hint_alpha
assert hasattr(mod, "Pcr7ProfilesDialog")
print("GUI help popovers & COSMIC panel unit tests: PASSED")
PY
./gui/tpm-pin-settings --help | grep -q -- "--pcr7"
echo "Python syntax check: PASSED"

echo ""
echo "=== Checking Shell Completions & Manpages ==="
bash -n packaging/completions/tpm-pin-ctl.bash
bash -n scripts/publish-wiki.sh
if command -v man >/dev/null 2>&1; then
    for mpage in docs/man/tpm-pin-ctl.1 docs/man/tpm-pin-settings.1 docs/man/pam_tpm_pin.8; do
        warn_out="$(LC_ALL=C.UTF-8 MANWIDTH=100 man --warnings -l "$mpage" 2>&1 >/dev/null || true)"
        LC_ALL=C.UTF-8 MANWIDTH=100 man --warnings -l "$mpage" >/dev/null 2>&1
        if [ -n "$warn_out" ]; then
            echo "Manpage warnings in $mpage:" >&2
            echo "$warn_out" >&2
            exit 1
        fi
    done
    echo "Manpage checks: PASSED"
fi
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
./build/tpm-pin-ctl --help | grep -q -- "--authorize-pcr7"
./build/tpm-pin-ctl status || true
echo ""
./build/tpm-pin-ctl status --json | python3 -m json.tool
./build/tpm-pin-ctl pcr7 list --json | python3 -m json.tool
./build/tpm-pin-ctl config list --json | python3 -m json.tool
./build/tpm-pin-ctl list --json | python3 -m json.tool
(./build/tpm-pin-ctl doctor --json || true) | python3 -m json.tool

echo ""
echo "=== All Tests Completed Successfully! ==="
