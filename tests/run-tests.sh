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

echo "# Effective SSH settings"
policy_ok=$'port 20202\npubkeyauthentication yes\npermitemptypasswords no\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\nauthenticationmethods any\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2'
check_eq "accepts the intended policy" "" "$(check_sshd_settings 20202 <<<"$policy_ok")"
out=$(check_sshd_settings 20202 <<<"${policy_ok/passwordauthentication no/passwordauthentication yes}")
check "reports password login enabled by another file" grep -q '^passwordauthentication' <<<"$out"
out=$(check_sshd_settings 20202 <<<"${policy_ok/permitrootlogin no/permitrootlogin prohibit-password}")
check "reports root login left on" grep -q '^permitrootlogin' <<<"$out"
out=$(check_sshd_settings 20202 <<<"port 22"$'\n'"$policy_ok")
check "reports an extra listening port" grep -q '^port' <<<"$out"
out=$(check_sshd_settings 20202 <<<"${policy_ok/authorizedkeysfile .ssh/authorizedkeysfile /etc/ssh/keys/%u}")
check "reports keys read from another file" grep -q '^authorizedkeysfile' <<<"$out"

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
printf '%s\n' "Match Address 10.0.0.0/8" "    Include /etc/ssh/provider-auth.conf" >"${TMP}/sshd_match_include"
check "reports an Include inside a Match block" \
    grep -q 'Include /etc/ssh/provider-auth.conf pulls in' <<<"$(find_sshd_conflicts "${TMP}/sshd_match_include")"
printf '%s\n' "Include /etc/ssh/extra.conf" >"${TMP}/sshd_include_other"
check "reports an Include of another file" \
    grep -q 'Include /etc/ssh/extra.conf pulls in' <<<"$(find_sshd_conflicts "${TMP}/sshd_include_other")"
printf '%s\n' "Include /etc/ssh/sshd_config.d/*.conf /etc/ssh/extra.conf" >"${TMP}/sshd_include_two"
check "reports an Include with an extra path" \
    grep -q 'Include /etc/ssh/sshd_config.d/\*.conf /etc/ssh/extra.conf pulls in' <<<"$(find_sshd_conflicts "${TMP}/sshd_include_two")"
printf '%s\n' "Include /etc/ssh/sshd_config.d/*.conf  " >"${TMP}/sshd_include_trailing"
check_eq "accepts the standard Include with trailing spaces" "" "$(find_sshd_conflicts "${TMP}/sshd_include_trailing")"
printf '%s\n' "Match Address 10.0.0.0/8" "    AuthorizedKeysFile /etc/ssh/keys/%u" >"${TMP}/sshd_match_keys"
check "reports a key file inside a Match block" \
    grep -q 'AuthorizedKeysFile inside a Match block' <<<"$(find_sshd_conflicts "${TMP}/sshd_match_keys")"
printf '%s\n' "AllowUsers root" "DenyGroups nogroup" >"${TMP}/sshd_allow"
check_eq "reports user allow and deny lists" 2 "$(find_sshd_conflicts "${TMP}/sshd_allow" | grep -c 'restricts which users')"

echo "# Rendered SSH drop-in"
rendered=$(render_sshd_dropin 20202)
check "sets the SSH port" grep -q '^Port 20202$' <<<"$rendered"
check_eq "sets a single port" 1 "$(grep -c '^Port ' <<<"$rendered")"
check "disables root login" grep -q '^PermitRootLogin no$' <<<"$rendered"
check "disables password login" grep -q '^PasswordAuthentication no$' <<<"$rendered"
check "disables keyboard-interactive login" grep -q '^KbdInteractiveAuthentication no$' <<<"$rendered"

echo "# Shared memory"
printf '%s\n' "UUID=abc / ext4 defaults 0 1" "# tmpfs /dev/shm tmpfs defaults 0 0" >"${TMP}/fstab_absent"
check_eq "detects a missing entry" absent "$(shm_fstab_status "${TMP}/fstab_absent")"
printf '%s\n' "UUID=abc / ext4 defaults 0 1" "tmpfs /dev/shm tmpfs defaults,size=1g 0 0" >"${TMP}/fstab_dev"
check_eq "detects a /dev/shm entry" present "$(shm_fstab_status "${TMP}/fstab_dev")"
printf '%s\n' "tmpfs /run/shm tmpfs defaults,noexec,nosuid 0 0" >"${TMP}/fstab_run"
check_eq "detects a /run/shm entry" present "$(shm_fstab_status "${TMP}/fstab_run")"

echo "# Managed file writes"
mkdir -p "${TMP}/write"
owner="$(id -u):$(id -g)"
write_managed_file "${TMP}/write/file" 0640 "$owner" <<<"one"
check_eq "writes a new file" one "$(cat "${TMP}/write/file")"
check_eq "sets the mode" 640 "$(stat -c %a "${TMP}/write/file")"
(
    # shellcheck disable=SC2034 # read by backup_file
    BACKUP_DIR="${TMP}/backup/run"
    write_managed_file "${TMP}/write/file" 0640 "$owner" <<<"two"
)
check_eq "backs up the previous version" one "$(cat "${TMP}/backup/run${TMP}/write/file")"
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
