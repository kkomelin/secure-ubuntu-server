#!/usr/bin/env bash
#
# Regression checks for harden.sh. Runs as a regular user, needs no network and
# changes nothing outside a temporary directory.
#
# Usage: bash tests/run-tests.sh
#

set -uo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="${ROOT_DIR}/harden.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

TESTS=0
FAILURES=0

pass() {
    TESTS=$((TESTS + 1))
    printf 'ok   %s\n' "$1"
}

fail() {
    TESTS=$((TESTS + 1))
    FAILURES=$((FAILURES + 1))
    printf 'FAIL %s\n' "$1"
    if [[ -n ${2:-} ]]; then
        printf '     %s\n' "$2"
    fi
}

# check "description" command...: passes when the command succeeds.
check() {
    local description=$1
    shift
    if "$@"; then pass "$description"; else fail "$description"; fi
}

# check_not "description" command...: passes when the command fails.
check_not() {
    local description=$1
    shift
    if "$@"; then fail "$description"; else pass "$description"; fi
}

# check_eq "description" expected actual
check_eq() {
    if [[ $2 == "$3" ]]; then
        pass "$1"
    else
        fail "$1" "expected $(printf '%q' "$2"), got $(printf '%q' "$3")"
    fi
}

if ((EUID == 0)); then
    echo "Run these tests as a regular user: they execute truncated copies of harden.sh." >&2
    exit 1
fi

# shellcheck source-path=SCRIPTDIR source=../harden.sh
HARDEN_SOURCE_ONLY=1 source "$SCRIPT"

echo "# Static checks"
check "harden.sh parses" bash -n "$SCRIPT"
if command -v shellcheck >/dev/null 2>&1; then
    check "shellcheck passes" shellcheck -x "$SCRIPT" "${BASH_SOURCE[0]}"
else
    echo "skip shellcheck is not installed"
fi
check_eq "harden.sh ends with the main guard" "fi" "$(tail -n 1 "$SCRIPT")"

echo "# Truncated download"
total=$(wc -l <"$SCRIPT")
reached_main=0
for ((n = 1; n < total; n++)); do
    if head -n "$n" "$SCRIPT" | bash 2>&1 | grep -q 'Run this script as root'; then
        reached_main=$n
        break
    fi
done
check_eq "no truncated copy runs main" 0 "$reached_main"
check "the complete script runs main" bash -c "bash '${SCRIPT}' 2>&1 | grep -q 'Run this script as root'"

echo "# Input validation"
long_name=$(printf 'a%.0s' {1..39})
for name in octocat a a-b A1 "$long_name"; do
    check "accepts GitHub username '${name}'" validate_github_username "$name"
done
for name in "" -a "a b" a/b "a;rm" ../x "${long_name}a"; do
    check_not "rejects GitHub username '${name}'" validate_github_username "$name"
done
for port in 1 22 2222 20202 65535; do
    check "accepts SSH port '${port}'" validate_ssh_port "$port"
done
for port in "" 0 65536 80 443 "22 23" abc 020 -1 2e3 " 22"; do
    check_not "rejects SSH port '${port}'" validate_ssh_port "$port"
done

echo "# Port lists"
check_eq "adds a port" "22 20202" "$(port_list_add "22" "20202")"
check_eq "adds to an empty list" "22" "$(port_list_add "" "22")"
check_eq "removes a port" "22" "$(port_list_remove "22 20202" "20202")"
check_eq "removes the last port" "" "$(port_list_remove "22" "22")"
check_eq "normalizes order and duplicates" "22 2222" "$(port_list_normalize <<<"2222 22 22")"

echo "# Key download"
STUB_BIN="${TMP}/bin"
mkdir -p "$STUB_BIN"
cat >"${STUB_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
# Test stub for curl: writes STUB_CURL_BODY to the --output file and exits
# with STUB_CURL_EXIT.
out=""
while (($# > 0)); do
    if [[ $1 == --output ]]; then
        out=$2
        shift
    fi
    shift
done
if [[ ${STUB_CURL_EXIT:-0} != 0 ]]; then
    exit "$STUB_CURL_EXIT"
fi
printf '%s' "${STUB_CURL_BODY:-}" >"$out"
EOF
chmod +x "${STUB_BIN}/curl"

ssh-keygen -q -t ed25519 -N '' -C '' -f "${TMP}/key1"
ssh-keygen -q -t ed25519 -N '' -C '' -f "${TMP}/key2"
KEY1=$(awk '{ print $1 " " $2 }' "${TMP}/key1.pub")
KEY2=$(awk '{ print $1 " " $2 }' "${TMP}/key2.pub")

# run_fetch exit_code body: runs fetch_github_keys against the curl stub.
run_fetch() {
    (
        export STUB_CURL_EXIT=$1 STUB_CURL_BODY=$2 PATH="${STUB_BIN}:${PATH}"
        fetch_github_keys octocat "${TMP}/keys"
    ) 2>/dev/null
}

check_not "fails when the download fails" run_fetch 22 ""
check_not "fails on an empty key list" run_fetch 0 ""
check_not "fails on a non-key response" run_fetch 0 "<html>Not Found</html>"
check_not "fails when only DSA keys exist" run_fetch 0 "ssh-dss AAAAB3NzaC1kc3MAAACBAPfake"
check_not "fails when one line is not a key" run_fetch 0 "${KEY1}"$'\n'"garbage"
check "accepts valid keys" run_fetch 0 "${KEY1}"$'\n'"${KEY2}"$'\n'
check_eq "keeps every valid key" 2 "$(wc -l <"${TMP}/keys")"
check "accepts CRLF line endings" run_fetch 0 "${KEY1}"$'\r\n'
check_eq "strips carriage returns" "$KEY1" "$(cat "${TMP}/keys")"

echo "# authorized_keys merge"
printf '%s\n' "# personal note" "command=\"/usr/local/bin/backup\",no-pty ${KEY1} backup" \
    "$KEYS_BEGIN" "ssh-ed25519 AAAAstalekey" "$KEYS_END" >"${TMP}/ak.old"
printf '%s\n' "$KEY1" "$KEY2" "$KEY2" >"${TMP}/new"
merge_authorized_keys "${TMP}/ak.old" "${TMP}/new" >"${TMP}/ak.new"
expected=$(printf '%s\n' "# personal note" "command=\"/usr/local/bin/backup\",no-pty ${KEY1} backup" \
    "$KEYS_BEGIN" "$KEY2" "$KEYS_END")
check_eq "keeps other entries and restrictions, drops stale keys, adds new keys once" \
    "$expected" "$(cat "${TMP}/ak.new")"
merge_authorized_keys "${TMP}/ak.new" "${TMP}/new" >"${TMP}/ak.again"
check_eq "a rerun changes nothing" "$(cat "${TMP}/ak.new")" "$(cat "${TMP}/ak.again")"
: >"${TMP}/ak.empty"
check_eq "builds the block for a new account" "$(printf '%s\n' "$KEYS_BEGIN" "$KEY1" "$KEY2" "$KEYS_END")" \
    "$(merge_authorized_keys "${TMP}/ak.empty" "${TMP}/new")"
printf '%s\n' "$KEYS_BEGIN" "$KEY1" >"${TMP}/ak.broken"
check_not "refuses an unterminated block" merge_authorized_keys "${TMP}/ak.broken" "${TMP}/new" 2>/dev/null
check_eq "lists keys in the managed block" "$KEY2" "$(managed_block_keys "${TMP}/ak.new")"

echo "# Effective SSH settings"
restricted_ok=$'port 20202\npubkeyauthentication yes\npermitemptypasswords no\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\nauthenticationmethods any'
check_eq "accepts the finalized policy" "" "$(check_sshd_settings yes 20202 <<<"$restricted_ok")"
out=$(check_sshd_settings yes 20202 <<<"${restricted_ok/passwordauthentication no/passwordauthentication yes}")
check "reports password login enabled by another file" grep -q '^passwordauthentication' <<<"$out"
out=$(check_sshd_settings yes 20202 <<<"${restricted_ok/permitrootlogin no/permitrootlogin prohibit-password}")
check "reports root login left on" grep -q '^permitrootlogin' <<<"$out"
out=$(check_sshd_settings yes 20202 <<<"port 22"$'\n'"$restricted_ok")
check "reports an extra listening port" grep -q '^port' <<<"$out"
migrating=$'port 22\nport 20202\npubkeyauthentication yes\npermitemptypasswords no\npasswordauthentication yes\npermitrootlogin prohibit-password'
check_eq "phase one keeps the original access path" "" "$(check_sshd_settings no "20202 22" <<<"$migrating")"

echo "# SSH configuration conflicts"
printf '%s\n' "# Port 22" "Include /etc/ssh/sshd_config.d/*.conf" "ListenAddress ::1" "ListenAddress 0.0.0.0" \
    "Match User backup" "  X11Forwarding no" >"${TMP}/sshd_clean"
check_eq "accepts a configuration without conflicts" "" "$(find_sshd_conflicts "${TMP}/sshd_clean")"
printf '%s\n' "Port 22" >"${TMP}/sshd_port"
check "reports a Port line" grep -q 'Port 22 adds' <<<"$(find_sshd_conflicts "${TMP}/sshd_port")"
printf '%s\n' "port=2222" >"${TMP}/sshd_port_eq"
check "reports a Port=value line" grep -q 'adds a listening port' <<<"$(find_sshd_conflicts "${TMP}/sshd_port_eq")"
printf '%s\n' "ListenAddress 0.0.0.0:2222" "ListenAddress [::]:2222" >"${TMP}/sshd_listen"
check_eq "reports ListenAddress lines with ports" 2 "$(find_sshd_conflicts "${TMP}/sshd_listen" | wc -l)"
printf '%s\n' "Match Address 10.0.0.0/8" "    PasswordAuthentication yes" >"${TMP}/sshd_match"
check "reports authentication settings in Match blocks" \
    grep -q 'PasswordAuthentication inside a Match block' <<<"$(find_sshd_conflicts "${TMP}/sshd_match")"
printf '%s\n' "PasswordAuthentication yes" >"${TMP}/50-cloud-init.conf"
check_eq "leaves the cloud-init password snippet to the drop-in" "" "$(find_sshd_conflicts "${TMP}/50-cloud-init.conf")"
printf '%s\n' "Match User x" >"${TMP}/match_only"
check_eq "starts each file outside a Match block" "" \
    "$(find_sshd_conflicts "${TMP}/match_only" "${TMP}/50-cloud-init.conf")"

echo "# Rendered SSH drop-in"
rendered=$(render_sshd_dropin no 20202 22)
check "phase one opens both ports" grep -q $'^Port 20202$' <<<"$rendered"
check "phase one keeps the old port" grep -q $'^Port 22$' <<<"$rendered"
check_not "phase one leaves root login alone" grep -q 'PermitRootLogin' <<<"$rendered"
rendered=$(render_sshd_dropin yes 20202)
check "finalization disables root login" grep -q '^PermitRootLogin no$' <<<"$rendered"
check "finalization disables password login" grep -q '^PasswordAuthentication no$' <<<"$rendered"
check "finalization disables keyboard-interactive login" grep -q '^KbdInteractiveAuthentication no$' <<<"$rendered"

echo "# Shared memory"
printf '%s\n' "UUID=abc / ext4 defaults 0 1" >"${TMP}/fstab_absent"
check_eq "detects a missing entry" absent "$(shm_fstab_status "${TMP}/fstab_absent")"
printf '%s\n' "UUID=abc / ext4 defaults 0 1" "# comment" "tmpfs  /dev/shm  tmpfs  rw,nosuid,nodev,noexec,mode=1777  0  0" >"${TMP}/fstab_managed"
check_eq "detects the managed entry" managed "$(shm_fstab_status "${TMP}/fstab_managed")"
printf '%s\n' "tmpfs /run/shm tmpfs defaults,noexec,nosuid 0 0" >"${TMP}/fstab_legacy"
check_eq "detects the legacy /run/shm entry" legacy "$(shm_fstab_status "${TMP}/fstab_legacy")"
printf '%s\n' "tmpfs /dev/shm tmpfs defaults,size=1g 0 0" >"${TMP}/fstab_other"
check_eq "detects a different /dev/shm entry" other "$(shm_fstab_status "${TMP}/fstab_other")"

echo "# Servers set up by earlier versions"
mkdir -p "${TMP}/clean" "${TMP}/legacy"
printf '%s\n' "root ALL=(ALL:ALL) ALL" "@includedir /etc/sudoers.d" >"${TMP}/clean/sudoers"
printf '%s\n' "#vm.overcommit_memory = 1" >"${TMP}/clean/sysctl.conf"
cp "${TMP}/fstab_absent" "${TMP}/clean/fstab"
check_eq "accepts a fresh server" "" \
    "$(detect_legacy_setup "${TMP}/clean/sudoers" "${TMP}/clean/sysctl.conf" "${TMP}/clean/fstab" "${TMP}/clean/missing")"
printf '%s\n' "root ALL=(ALL:ALL) ALL" "app ALL=(ALL) NOPASSWD: ALL" >"${TMP}/legacy/sudoers"
printf '%s\n' "vm.overcommit_memory = 1" >"${TMP}/legacy/sysctl.conf"
cp "${TMP}/fstab_legacy" "${TMP}/legacy/fstab"
printf '%s\n' "[sshd]" "logpath = /var/log/auth.log" >"${TMP}/legacy/jail.local"
check_eq "reports every leftover" 4 \
    "$(detect_legacy_setup "${TMP}/legacy/sudoers" "${TMP}/legacy/sysctl.conf" "${TMP}/legacy/fstab" "${TMP}/legacy/jail.local" | wc -l)"

echo "# State file"
cat >"${TMP}/state" <<EOF
# Written by harden.sh
GITHUB_USERNAME=octocat
SSH_PORT=20202
OLD_SSH_PORTS=22
RESTRICTED=no
UNKNOWN=value
EOF
load_state "${TMP}/state"
check_eq "loads the GitHub user" octocat "$STATE_GITHUB_USERNAME"
check_eq "loads the SSH port" 20202 "$STATE_SSH_PORT"
check_eq "loads old ports" 22 "$OLD_SSH_PORTS"
check_eq "loads the restriction flag" no "$RESTRICTED"
cat >"${TMP}/state_bad" <<EOF
GITHUB_USERNAME=\$(touch ${TMP}/pwned)
SSH_PORT=80
OLD_SSH_PORTS=22;reboot
RESTRICTED=\$(reboot)
EOF
STATE_GITHUB_USERNAME="" STATE_SSH_PORT="" OLD_SSH_PORTS="" RESTRICTED="no"
load_state "${TMP}/state_bad"
check_eq "ignores an invalid GitHub user" "" "$STATE_GITHUB_USERNAME"
check_eq "ignores an invalid SSH port" "" "$STATE_SSH_PORT"
check_eq "ignores invalid old ports" "" "$OLD_SSH_PORTS"
check_eq "ignores an invalid restriction flag" no "$RESTRICTED"
check_not "never evaluates state values" test -e "${TMP}/pwned"

echo "# Managed file writes"
mkdir -p "${TMP}/write"
owner="$(id -u):$(id -g)"
check_eq "writes a new file" yes "$(write_managed_file "${TMP}/write/file" 0640 "$owner" <<<"one"; echo "$WRITE_CHANGED")"
check_eq "sets the mode" 640 "$(stat -c %a "${TMP}/write/file")"
check_eq "leaves identical content alone" no "$(write_managed_file "${TMP}/write/file" 0640 "$owner" <<<"one"; echo "$WRITE_CHANGED")"
(
    # shellcheck disable=SC2034 # read by write_managed_file
    BACKUP_DIR="${TMP}/backup"
    write_managed_file "${TMP}/write/file" 0640 "$owner" <<<"two"
)
check_eq "backs up the previous version" one "$(cat "${TMP}/backup${TMP}/write/file")"
check_eq "replaces the content" two "$(cat "${TMP}/write/file")"
ln -s "${TMP}/write/file" "${TMP}/write/link"
check_not "refuses to write through a symlink" \
    bash -c "HARDEN_SOURCE_ONLY=1 source '${SCRIPT}'; write_managed_file '${TMP}/write/link' 0644 '${owner}' <<<x" 2>/dev/null
check_eq "keeps the symlink target intact" two "$(cat "${TMP}/write/file")"

echo
if ((FAILURES > 0)); then
    echo "${FAILURES} of ${TESTS} checks failed."
    exit 1
fi
echo "All ${TESTS} checks passed."
