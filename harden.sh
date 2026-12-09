#!/usr/bin/env bash

#
# Applies common security measures for Ubuntu servers.
#
# Usage: ./harden.sh
#    or: GITHUB_USERNAME=your_username SSH_PORT=20202 ./harden.sh
#    or: FINALIZE=yes ./harden.sh
#
# Prompts for GITHUB_USERNAME and SSH_PORT if they are not provided via env
# vars or remembered from a previous run. Fetches the GitHub user's SSH public
# keys and adds them to the app user's authorized_keys.
#
# SSH access changes in two phases. Phase one opens the new SSH port next to
# the current one and keeps the original access path. Phase two, finalization,
# disables root and password login and closes the old port. It runs after you
# confirm a second login as 'app', or right away with FINALIZE=yes. Afterwards,
# you'll only be able to SSH into the server as 'app', e.g. app@1.2.3.4
#
# Everything below is defined in functions and main runs on the last line, so a
# truncated download piped into bash runs nothing.
#

readonly APP_USER="app"
readonly APP_HOME="/home/${APP_USER}"
readonly DEFAULT_SSH_PORT="20202"
readonly SUPPORTED_RELEASES="26.04"

readonly STATE_DIR="/var/lib/secure-ubuntu-server"
readonly STATE_FILE="${STATE_DIR}/state"
readonly SSHD_CONFIG="/etc/ssh/sshd_config"
readonly SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
readonly SSHD_DROPIN="${SSHD_DROPIN_DIR}/00-secure-ubuntu-server.conf"
readonly SUDOERS_FILE="/etc/sudoers.d/secure-ubuntu-server"
readonly SYSCTL_FILE="/etc/sysctl.d/90-secure-ubuntu-server.conf"
readonly FAIL2BAN_JAIL="/etc/fail2ban/jail.d/secure-ubuntu-server.local"
readonly NEEDRESTART_DIR="/etc/needrestart"
readonly NEEDRESTART_FILE="${NEEDRESTART_DIR}/conf.d/secure-ubuntu-server.conf"
readonly DOCKER_KEYRING="/etc/apt/keyrings/docker.asc"
readonly DOCKER_SOURCES="/etc/apt/sources.list.d/docker.sources"
readonly SHM_FSTAB_LINE="tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,mode=1777 0 0"
readonly KEYS_BEGIN="# BEGIN secure-ubuntu-server managed keys (rebuilt on every run)"
readonly KEYS_END="# END secure-ubuntu-server managed keys"
readonly UFW_MIGRATION_COMMENT="secure-ubuntu-server: SSH during migration"
readonly MANAGED_HEADER="# Managed by harden.sh (secure-ubuntu-server). Rerun harden.sh instead of editing."

# Run-time values. STATE_*, OLD_SSH_PORTS and RESTRICTED are loaded from
# STATE_FILE when an earlier run left one.
WORK_DIR=""
BACKUP_DIR=""
WRITE_CHANGED="no"
STATE_GITHUB_USERNAME=""
STATE_SSH_PORT=""
OLD_SSH_PORTS=""   # space-separated SSH ports kept open until finalization
RESTRICTED="no"    # "yes" once the SSH restrictions have been finalized
UNEXPECTED_UFW_RULES=()

# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

log() { printf '==> %s\n' "$*"; }

warn() { printf 'Warning: %s\n' "$*" >&2; }

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

on_error() {
    local status=$? line=$1 command=$2
    printf 'Error: "%s" failed with status %s on line %s.\n' "$command" "$status" "$line" >&2
}

cleanup() {
    if [[ -n $WORK_DIR && -d $WORK_DIR ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}

has_tty() { { : </dev/tty; } 2>/dev/null; }

# Downloads $1 to $2 over HTTPS with bounded timeouts.
download() {
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --connect-timeout 10 --max-time 60 --retry 3 --output "$2" "$1"
}

# Runs apt-get without prompts. dpkg asks about changed config files itself and
# ignores DEBIAN_FRONTEND, so confdef/confold keep local versions without asking.
apt_get() {
    apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" </dev/null
}

os_release_value() {
    # shellcheck source=/dev/null
    (. /etc/os-release && printf '%s' "${!1:-}")
}

os_codename() {
    local codename
    codename=$(os_release_value UBUNTU_CODENAME)
    printf '%s' "${codename:-$(os_release_value VERSION_CODENAME)}"
}

# Space-separated port lists. Output is sorted and free of duplicates.
port_list_normalize() { tr ' ' '\n' | awk 'NF' | sort -un | paste -sd' ' -; }
port_list_add() { printf '%s %s\n' "$1" "$2" | port_list_normalize; }
port_list_remove() { tr ' ' '\n' <<<"$1" | awk -v drop="$2" 'NF && $0 != drop' | sort -un | paste -sd' ' -; }

is_port_number() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }

is_port_list() {
    local port
    local -a ports
    read -ra ports <<<"$1"
    for port in "${ports[@]}"; do
        is_port_number "$port" || return 1
    done
}

validate_github_username() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]]; }

# A single decimal port that does not collide with the HTTP/HTTPS openings.
validate_ssh_port() { is_port_number "$1" && [[ $1 != 80 && $1 != 443 ]]; }

# Backs up $1 under BACKUP_DIR once per run, keeping its path.
backup_file() {
    local dest="${BACKUP_DIR}${1}"
    if [[ -z $BACKUP_DIR || -e $dest ]]; then
        return 0
    fi
    install -d -m 0700 "$(dirname "$dest")"
    cp -a "$1" "$dest"
}

# Atomically replaces $1 with stdin, using mode $2 and owner $3 (user:group).
# Sets WRITE_CHANGED to yes or no. A previous version that differs is backed up
# unless $4 is "nobackup". Refuses symlinks and directories.
write_managed_file() {
    local dest=$1 mode=$2 owner=$3 backup=${4:-backup} dir tmp
    dir=$(dirname "$dest")
    [[ -d $dir && ! -L $dir ]] || die "Refusing to write $dest: $dir is missing or is a symlink."
    [[ ! -L $dest ]] || die "Refusing to write $dest: it is a symlink."
    [[ ! -d $dest ]] || die "Refusing to write $dest: it is a directory."
    tmp=$(mktemp "${dir}/.${dest##*/}.XXXXXX")
    cat >"$tmp"
    chmod "$mode" "$tmp"
    chown "$owner" "$tmp"
    if [[ -f $dest ]] && cmp -s "$tmp" "$dest"; then
        rm -f "$tmp"
        chmod "$mode" "$dest"
        chown "$owner" "$dest"
        WRITE_CHANGED="no"
        return 0
    fi
    if [[ -f $dest && $backup == backup ]]; then
        backup_file "$dest"
    fi
    mv -f "$tmp" "$dest"
    WRITE_CHANGED="yes"
}

# Remembers the current version of $1 (or its absence) for restore_snapshot.
snapshot_file() {
    local snap="${WORK_DIR}/snapshot${1}"
    install -d "$(dirname "$snap")"
    rm -f "$snap" "${snap}.absent"
    if [[ -f $1 ]]; then
        cp -a "$1" "$snap"
    else
        : >"${snap}.absent"
    fi
}

restore_snapshot() {
    local snap="${WORK_DIR}/snapshot${1}"
    if [[ -f ${snap}.absent ]]; then
        rm -f "$1"
    else
        cp -a "$snap" "$1"
    fi
}

# ---------------------------------------------------------
# Checks that run before anything changes
# ---------------------------------------------------------

require_root() {
    ((EUID == 0)) || die "Run this script as root."
}

check_os() {
    local id version
    id=$(os_release_value ID)
    version=$(os_release_value VERSION_ID)
    [[ $id == ubuntu ]] || die "This script supports Ubuntu only (found '${id}')."
    [[ " ${SUPPORTED_RELEASES} " == *" ${version} "* ]] \
        || die "Ubuntu ${version} is not supported. Supported releases: ${SUPPORTED_RELEASES}."
}

check_tools() {
    local tool
    local -a missing=()
    for tool in "$@"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            missing+=("$tool")
        fi
    done
    ((${#missing[@]} == 0)) || die "Missing required tools: ${missing[*]}"
}

# Prints one line for every leftover of a setup made by an earlier version of
# this script. Those versions appended to shared system files, which this
# version does not try to undo.
detect_legacy_setup() {
    local sudoers=$1 sysctl_conf=$2 fstab=$3 jail_local=$4
    if [[ -f $sudoers ]] \
        && grep -Eq "^[[:space:]]*${APP_USER}[[:space:]]+ALL=\(ALL\)[[:space:]]+NOPASSWD:[[:space:]]*ALL" "$sudoers"; then
        echo "${sudoers}: '${APP_USER} ALL=(ALL) NOPASSWD: ALL' in the main sudoers file"
    fi
    if [[ -f $sysctl_conf ]] && grep -Eq '^[[:space:]]*vm\.overcommit_memory[[:space:]]*=' "$sysctl_conf"; then
        echo "${sysctl_conf}: vm.overcommit_memory in the main sysctl file"
    fi
    if [[ -f $fstab ]] && awk '$1 !~ /^#/ && $2 == "/run/shm" { found = 1 } END { exit !found }' "$fstab"; then
        echo "${fstab}: /run/shm mount entry"
    fi
    if [[ -f $jail_local ]] && grep -Eq '^[[:space:]]*logpath[[:space:]]*=[[:space:]]*/var/log/auth\.log' "$jail_local"; then
        echo "${jail_local}: Fail2ban jail reading /var/log/auth.log"
    fi
}

refuse_legacy_setup() {
    local findings
    findings=$(detect_legacy_setup /etc/sudoers /etc/sysctl.conf /etc/fstab /etc/fail2ban/jail.local)
    if [[ -n $findings ]]; then
        die "This server looks like it was set up by an earlier version of this script:"$'\n'"${findings}"$'\n'"Use a fresh server, or remove these entries by hand and rerun."
    fi
}

# Loads KEY=value lines written by save_state. Values are validated and never
# evaluated as shell code.
load_state() {
    local file=$1 key value
    [[ -f $file ]] || return 0
    while IFS='=' read -r key value || [[ -n $key ]]; do
        case $key in
            GITHUB_USERNAME)
                if validate_github_username "$value"; then STATE_GITHUB_USERNAME=$value; fi
                ;;
            SSH_PORT)
                if validate_ssh_port "$value"; then STATE_SSH_PORT=$value; fi
                ;;
            OLD_SSH_PORTS)
                if is_port_list "$value"; then OLD_SSH_PORTS=$(port_list_normalize <<<"$value"); fi
                ;;
            RESTRICTED)
                if [[ $value == yes ]]; then RESTRICTED="yes"; fi
                ;;
        esac
    done <"$file"
}

resolve_inputs() {
    GITHUB_USERNAME=${GITHUB_USERNAME:-$STATE_GITHUB_USERNAME}
    if [[ -z $GITHUB_USERNAME ]]; then
        has_tty || die "GITHUB_USERNAME is not set and there is no terminal to ask for it."
        read -rp "Enter your GitHub username: " GITHUB_USERNAME </dev/tty
    fi
    validate_github_username "$GITHUB_USERNAME" \
        || die "Invalid GitHub username '${GITHUB_USERNAME}'."

    SSH_PORT=${SSH_PORT:-$STATE_SSH_PORT}
    if [[ -z $SSH_PORT ]]; then
        if has_tty; then
            read -rp "SSH port [${DEFAULT_SSH_PORT}]: " SSH_PORT </dev/tty
        fi
        SSH_PORT=${SSH_PORT:-$DEFAULT_SSH_PORT}
    fi
    validate_ssh_port "$SSH_PORT" \
        || die "Invalid SSH port '${SSH_PORT}'. Use one number from 1 to 65535, other than 80 and 443."

    FINALIZE=${FINALIZE:-}
    [[ -z $FINALIZE || $FINALIZE == yes ]] || die "FINALIZE must be 'yes' or unset."
}

# The SSH port may already be in use only by sshd itself or by systemd's
# socket for ssh.socket.
check_ssh_port_available() {
    local port=$1 listeners
    listeners=$(ss -Hltnp "( sport = :${port} )")
    if [[ -n $listeners ]] && grep -Evq 'users:\(\("(sshd|systemd)"' <<<"$listeners"; then
        die "Port ${port} is already used by another service:"$'\n'"${listeners}"
    fi
}

# Downloads the GitHub user's public keys into $2 and checks each one with
# ssh-keygen. DSA keys are skipped because current OpenSSH rejects them.
fetch_github_keys() {
    local user=$1 out=$2 line type count=0 skipped=0
    if ! download "https://github.com/${user}.keys" "${out}.raw"; then
        echo "Could not download SSH keys for GitHub user '${user}'. Check the username and network access." >&2
        return 1
    fi
    : >"$out"
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        if [[ -z ${line//[[:space:]]/} ]]; then
            continue
        fi
        type=${line%% *}
        if [[ $type == ssh-dss ]]; then
            skipped=$((skipped + 1))
            continue
        fi
        printf '%s\n' "$line" >"${out}.one"
        if ! ssh-keygen -l -f "${out}.one" >/dev/null 2>&1; then
            echo "GitHub returned data that is not a valid SSH public key for '${user}'." >&2
            return 1
        fi
        printf '%s\n' "$line" >>"$out"
        count=$((count + 1))
    done <"${out}.raw"
    if ((skipped > 0)); then
        echo "Skipped ${skipped} DSA key(s): OpenSSH no longer accepts them." >&2
    fi
    if ((count == 0)); then
        echo "No usable SSH keys found for GitHub user '${user}'. Add one at https://github.com/settings/keys." >&2
        return 1
    fi
}

ensure_sshd_runtime_dir() {
    # sshd -t needs its privilege separation directory, which may not exist yet
    # while ssh.socket waits for the first connection.
    install -d -m 0755 /run/sshd
}

# Prints file:line entries in sshd configuration files that harden.sh cannot
# override: extra listening ports, which are cumulative, and authentication
# settings inside Match blocks, which apply on top of the global drop-in.
find_sshd_conflicts() {
    (($# > 0)) || return 0
    awk '
        FNR == 1 { in_match = 0 }
        {
            line = $0
            sub(/^[ \t]+/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next
            n = split(line, f, /[ \t]*=[ \t]*|[ \t]+/)
            key = tolower(f[1])
            value = (n > 1) ? f[2] : ""
        }
        key == "match" { in_match = 1; next }
        key == "port" { print FILENAME ":" FNR ": Port " value " adds a listening port"; next }
        key == "listenaddress" && (value ~ /^\[.*\]:[0-9]+$/ || value ~ /^[^:]+:[0-9]+$/) {
            print FILENAME ":" FNR ": ListenAddress " value " adds a listening port"
            next
        }
        in_match && key ~ /^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords|pubkeyauthentication|authenticationmethods)$/ {
            print FILENAME ":" FNR ": " f[1] " inside a Match block"
        }
    ' "$@"
}

check_sshd_preflight() {
    local file conflicts
    local -a files=("$SSHD_CONFIG")
    [[ -f $SSHD_CONFIG ]] || die "${SSHD_CONFIG} not found. Install openssh-server first."
    ensure_sshd_runtime_dir
    sshd -t || die "The current SSH server configuration is invalid. Fix it before running this script."
    for file in "$SSHD_DROPIN_DIR"/*.conf; do
        if [[ -f $file && $file != "$SSHD_DROPIN" ]]; then
            files+=("$file")
        fi
    done
    conflicts=$(find_sshd_conflicts "${files[@]}")
    if [[ -n $conflicts ]]; then
        die "SSH settings that harden.sh cannot override:"$'\n'"${conflicts}"$'\n'"Remove them and rerun."
    fi
}

current_sshd_ports() { sshd -T | awk '$1 == "port" { print $2 }' | port_list_normalize; }

# Works out which SSH ports stay open until finalization.
plan_migration() {
    if [[ -n $STATE_SSH_PORT ]]; then
        # An earlier run manages the SSH port. A port change starts a new
        # migration that keeps the previous port open until finalization.
        if [[ $STATE_SSH_PORT != "$SSH_PORT" ]]; then
            OLD_SSH_PORTS=$(port_list_add "$OLD_SSH_PORTS" "$STATE_SSH_PORT")
        fi
    else
        OLD_SSH_PORTS=$(current_sshd_ports)
    fi
    OLD_SSH_PORTS=$(port_list_remove "$OLD_SSH_PORTS" "$SSH_PORT")
}

pending_migration() { [[ $RESTRICTED != yes || -n $OLD_SSH_PORTS ]]; }

save_state() {
    install -d -m 0700 -o root -g root "$STATE_DIR"
    write_managed_file "$STATE_FILE" 0600 root:root nobackup <<EOF
# Written by harden.sh so that reruns can resume a pending SSH migration.
GITHUB_USERNAME=${GITHUB_USERNAME}
SSH_PORT=${SSH_PORT}
OLD_SSH_PORTS=${OLD_SSH_PORTS}
RESTRICTED=${RESTRICTED}
EOF
}

# ---------------------------------------------------------
# Step 1: Update and upgrade system packages
# ---------------------------------------------------------

install_base_packages() {
    log "Updating and upgrading system packages"
    apt_get update
    apt_get upgrade
    apt_get install vim nano mc curl htop jq ca-certificates ufw fail2ban python3-systemd
}

# Configure 'needrestart' for auto-restart of services after upgrades
configure_needrestart() {
    if [[ ! -d $NEEDRESTART_DIR ]]; then
        log "needrestart is not installed; skipping its configuration"
        return 0
    fi
    if ! grep -qs 'conf\.d' "${NEEDRESTART_DIR}/needrestart.conf"; then
        warn "needrestart.conf does not load conf.d snippets, so its restart mode stays at the default."
    fi
    install -d -m 0755 "${NEEDRESTART_DIR}/conf.d"
    write_managed_file "$NEEDRESTART_FILE" 0644 root:root <<EOF
${MANAGED_HEADER}
# Restart services automatically and print kernel hints without prompting.
\$nrconf{restart} = 'a';
\$nrconf{kernelhints} = -1;
EOF
}

# ---------------------------------------------------------
# Step 2: Create Non-Root User and Set Up SSH Access
# ---------------------------------------------------------

setup_app_user() {
    local entry uid home
    if entry=$(getent passwd "$APP_USER"); then
        IFS=: read -r _ _ uid _ _ home _ <<<"$entry"
        if ((uid < 1000)) || [[ $home != "$APP_HOME" ]]; then
            die "User '${APP_USER}' already exists with UID ${uid} and home ${home}. Expected a regular account with home ${APP_HOME}."
        fi
        log "Reusing existing user '${APP_USER}'"
    else
        log "Creating user '${APP_USER}'"
        # '*' means no usable password without locking the account, so key
        # login works even where sshd treats locked accounts as disabled.
        useradd --create-home --home-dir "$APP_HOME" --shell /bin/bash --user-group --password '*' "$APP_USER"
    fi
    [[ -d $APP_HOME && ! -L $APP_HOME ]] || die "${APP_HOME} is missing or is a symlink."
    [[ $(stat -c %U "$APP_HOME") == "$APP_USER" ]] || die "${APP_HOME} is not owned by ${APP_USER}."
}

setup_sudoers() {
    local candidate="${WORK_DIR}/sudoers"
    grep -Eq '^[[:space:]]*[@#]includedir[[:space:]]+/etc/sudoers\.d[[:space:]]*$' /etc/sudoers \
        || die "/etc/sudoers does not include /etc/sudoers.d."
    cat >"$candidate" <<EOF
${MANAGED_HEADER}
# Passwordless sudo makes ${APP_USER} a full administrator of this host.
${APP_USER} ALL=(ALL) NOPASSWD: ALL
EOF
    visudo -c -f "$candidate" >/dev/null || die "The generated sudoers policy is invalid."
    snapshot_file "$SUDOERS_FILE"
    write_managed_file "$SUDOERS_FILE" 0440 root:root <"$candidate"
    if ! visudo -c >/dev/null; then
        restore_snapshot "$SUDOERS_FILE"
        die "The complete sudo configuration is invalid with ${SUDOERS_FILE}. The previous state was restored."
    fi
    runuser -u "$APP_USER" -- sudo -n true || die "Passwordless sudo does not work for '${APP_USER}'."
}

# Prints the key lines inside the managed block of an authorized_keys file.
managed_block_keys() {
    awk -v b="$KEYS_BEGIN" -v e="$KEYS_END" '$0 == e { in_block = 0 } in_block && NF { print } $0 == b { in_block = 1 }' "$1"
}

# Succeeds when one of the lines after $1 contains the key blob $1 as a field.
lines_contain_blob() {
    local blob=$1 line word
    local -a words
    shift
    for line in "$@"; do
        [[ $line == *"$blob"* ]] || continue
        read -ra words <<<"$line"
        for word in "${words[@]}"; do
            if [[ $word == "$blob" ]]; then
                return 0
            fi
        done
    done
    return 1
}

# Prints new authorized_keys content. Lines outside the managed block are kept
# as they are and the block is rebuilt from the keys in $2, so keys deleted on
# GitHub disappear on rerun. A key that already appears outside the block,
# possibly with restrictions, is not added again: its options keep applying.
merge_authorized_keys() {
    local existing=$1 new_keys=$2 line blob in_block=no
    local -a kept=() managed=() fields
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == "$KEYS_BEGIN" ]]; then
            [[ $in_block == no ]] || { echo "Nested managed key block in authorized_keys." >&2; return 1; }
            in_block=yes
        elif [[ $line == "$KEYS_END" ]]; then
            [[ $in_block == yes ]] || { echo "Managed key block end without a start in authorized_keys." >&2; return 1; }
            in_block=no
        elif [[ $in_block == no ]]; then
            kept+=("$line")
        fi
    done <"$existing"
    [[ $in_block == no ]] || { echo "Unterminated managed key block in authorized_keys." >&2; return 1; }

    while IFS= read -r line || [[ -n $line ]]; do
        read -ra fields <<<"$line"
        ((${#fields[@]} >= 2)) || continue
        blob=${fields[1]}
        if lines_contain_blob "$blob" "${kept[@]}" || lines_contain_blob "$blob" "${managed[@]}"; then
            continue
        fi
        managed+=("$line")
    done <"$new_keys"

    if ((${#kept[@]} > 0)); then
        printf '%s\n' "${kept[@]}"
    fi
    if ((${#managed[@]} > 0)); then
        printf '%s\n' "$KEYS_BEGIN" "${managed[@]}" "$KEYS_END"
    fi
}

print_fingerprints() {
    local line
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        printf '%s\n' "$line" >"${WORK_DIR}/fingerprint.pub"
        printf '    %s\n' "$(ssh-keygen -l -f "${WORK_DIR}/fingerprint.pub")"
    done <"$1"
}

report_key_changes() {
    local old_keys="${WORK_DIR}/managed.old" new_keys="${WORK_DIR}/managed.new"
    managed_block_keys "$1" | sort -u >"$old_keys"
    managed_block_keys "$2" | sort -u >"$new_keys"
    comm -13 "$old_keys" "$new_keys" >"${WORK_DIR}/keys.added"
    comm -23 "$old_keys" "$new_keys" >"${WORK_DIR}/keys.removed"
    if [[ -s ${WORK_DIR}/keys.added ]]; then
        log "Adding SSH keys for ${APP_USER}:"
        print_fingerprints "${WORK_DIR}/keys.added"
    fi
    if [[ -s ${WORK_DIR}/keys.removed ]]; then
        log "Removing SSH keys no longer listed on GitHub:"
        print_fingerprints "${WORK_DIR}/keys.removed"
    fi
}

install_authorized_keys() {
    local ssh_dir="${APP_HOME}/.ssh"
    local auth="${ssh_dir}/authorized_keys" existing="${WORK_DIR}/authorized_keys.old" merged="${WORK_DIR}/authorized_keys.new"
    [[ ! -L $ssh_dir ]] || die "Refusing to use ${ssh_dir}: it is a symlink."
    install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$ssh_dir"
    [[ ! -L $auth ]] || die "Refusing to use ${auth}: it is a symlink."
    if [[ -f $auth ]]; then
        cp "$auth" "$existing"
    else
        : >"$existing"
    fi
    merge_authorized_keys "$existing" "${WORK_DIR}/keys" >"$merged" || die "Could not update ${auth}."
    grep -q . "$merged" || die "No SSH keys would be authorized for ${APP_USER}."
    report_key_changes "$existing" "$merged"
    write_managed_file "$auth" 0600 "${APP_USER}:${APP_USER}" <"$merged"
}

# ---------------------------------------------------------
# Step 3: Install Docker and Docker Compose
# ---------------------------------------------------------

# Prints apt source files other than ours that point at Docker's repository.
find_other_docker_sources() {
    local file
    for file in /etc/apt/sources.list /etc/apt/sources.list.d/*; do
        if [[ -f $file && $file != "$DOCKER_SOURCES" ]] && grep -Eq '^[^#]*download\.docker\.com' "$file"; then
            printf '%s\n' "$file"
        fi
    done
}

install_docker() {
    local codename arch others candidate
    codename=$(os_codename)
    arch=$(dpkg --print-architecture)
    others=$(find_other_docker_sources)
    log "Installing Docker"
    if [[ -n $others ]]; then
        warn "Using the existing Docker apt source in: ${others//$'\n'/, }"
    else
        install -d -m 0755 /etc/apt/keyrings
        download https://download.docker.com/linux/ubuntu/gpg "${WORK_DIR}/docker.asc" \
            || die "Could not download Docker's signing key."
        grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "${WORK_DIR}/docker.asc" \
            || die "Docker's signing key download is not a PGP public key."
        write_managed_file "$DOCKER_KEYRING" 0644 root:root <"${WORK_DIR}/docker.asc"
        write_managed_file "$DOCKER_SOURCES" 0644 root:root <<EOF
${MANAGED_HEADER}
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${codename}
Components: stable
Architectures: ${arch}
Signed-By: ${DOCKER_KEYRING}
EOF
    fi
    apt_get update
    candidate=$(apt-cache policy docker-ce | awk '/Candidate:/ { print $2 }')
    [[ -n $candidate && $candidate != "(none)" ]] \
        || die "Docker packages are not available for Ubuntu ${codename} (${arch})."
    apt_get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    # Add app user to Docker group
    usermod -aG docker "$APP_USER"
}

# ---------------------------------------------------------
# Step 4: Configure Virtual Memory Overcommit
# ---------------------------------------------------------

configure_sysctl() {
    write_managed_file "$SYSCTL_FILE" 0644 root:root <<EOF
${MANAGED_HEADER}
# Workload tuning, not a security setting: lets memory-heavy services such as
# Redis fork reliably. Kept for compatibility with earlier versions.
vm.overcommit_memory = 1
EOF
    sysctl -q -p "$SYSCTL_FILE"
}

# ---------------------------------------------------------
# Step 5: Secure Shared Memory
# ---------------------------------------------------------

# Prints absent, managed, legacy or other for the shared memory entries in $1.
shm_fstab_status() {
    awk -v managed="$SHM_FSTAB_LINE" '
        NF == 0 || $1 ~ /^#/ { next }
        { line = $1 " " $2 " " $3 " " $4 " " $5 " " $6 }
        $2 == "/run/shm" { legacy = 1 }
        $2 == "/dev/shm" { if (line == managed) found = 1; else other = 1 }
        END {
            if (legacy) print "legacy"
            else if (other) print "other"
            else if (found) print "managed"
            else print "absent"
        }
    ' "$1"
}

configure_shm() {
    local status option options
    status=$(shm_fstab_status /etc/fstab)
    case $status in
        absent)
            log "Mounting /dev/shm without exec, suid or device files"
            {
                cat /etc/fstab
                if [[ -s /etc/fstab && -n $(tail -c 1 /etc/fstab) ]]; then
                    echo
                fi
                echo "# Managed by harden.sh (secure-ubuntu-server): no exec, suid or device files in shared memory."
                echo "$SHM_FSTAB_LINE"
            } >"${WORK_DIR}/fstab"
            write_managed_file /etc/fstab 0644 root:root <"${WORK_DIR}/fstab"
            systemctl daemon-reload
            ;;
        managed) ;;
        other)
            warn "/etc/fstab already has its own /dev/shm entry; leaving it unchanged."
            ;;
        *)
            die "Unexpected /dev/shm fstab state: ${status}"
            ;;
    esac
    if [[ $status != other ]]; then
        mount -o remount /dev/shm
    fi
    options=$(findmnt -no OPTIONS /dev/shm)
    for option in noexec nosuid nodev; do
        if [[ ",${options}," != *",${option},"* ]]; then
            warn "/dev/shm is mounted without ${option}."
        fi
    done
}

# ---------------------------------------------------------
# Step 6: Configure UFW Firewall
# ---------------------------------------------------------

ufw_rule_exists() { ufw show added | grep -Eq "^ufw allow ${1}(/tcp)?( |$)"; }

# Collects user rules that open something other than the intended ports.
collect_unexpected_ufw_rules() {
    local line expected=" ${SSH_PORT} 80 443 ${OLD_SSH_PORTS} "
    UNEXPECTED_UFW_RULES=()
    while IFS= read -r line; do
        [[ $line == "ufw "* ]] || continue
        if [[ $line =~ ^ufw\ allow\ ([0-9]+)/tcp( |$) ]]; then
            if [[ $expected == *" ${BASH_REMATCH[1]} "* ]]; then
                continue
            fi
        fi
        UNEXPECTED_UFW_RULES+=("$line")
    done < <(ufw show added)
}

configure_ufw() {
    local port
    local -a old_ports
    read -ra old_ports <<<"$OLD_SSH_PORTS"
    log "Configuring UFW"
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow "${SSH_PORT}/tcp" comment 'secure-ubuntu-server: SSH' >/dev/null
    for port in "${old_ports[@]}"; do
        # Only rules added here carry the migration comment, so finalization
        # never removes a rule that existed before.
        if ! ufw_rule_exists "$port"; then
            ufw allow "${port}/tcp" comment "$UFW_MIGRATION_COMMENT" >/dev/null
        fi
    done
    ufw allow 80/tcp comment 'secure-ubuntu-server: HTTP' >/dev/null
    ufw allow 443/tcp comment 'secure-ubuntu-server: HTTPS' >/dev/null
    ufw --force enable >/dev/null
    ufw status | grep -q '^Status: active' || die "UFW is not active."
    collect_unexpected_ufw_rules
}

delete_migration_ufw_rules() {
    local number
    # Rule numbers shift after each deletion, so delete the last match and
    # list the rules again.
    while number=$(ufw status numbered | awk -v tag="# ${UFW_MIGRATION_COMMENT}" '
            index($0, tag) && match($0, /^\[ *[0-9]+\]/) {
                n = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", n); last = n
            }
            END { if (last == "") exit 1; print last }'); do
        ufw --force delete "$number" >/dev/null
    done
}

# ---------------------------------------------------------
# Step 7: Secure SSH Configuration
# ---------------------------------------------------------

render_sshd_dropin() {
    local restricted=$1 port
    shift
    printf '%s\n' "$MANAGED_HEADER" \
        "# sshd keeps the first value it reads, so this file sorts first to take precedence."
    for port in "$@"; do
        printf 'Port %s\n' "$port"
    done
    printf '%s\n' "PubkeyAuthentication yes" "PermitEmptyPasswords no"
    if [[ $restricted == yes ]]; then
        printf '%s\n' "PasswordAuthentication no" "KbdInteractiveAuthentication no" "PermitRootLogin no"
    fi
}

# Reads `sshd -T` output on stdin and prints one line for every effective
# setting that differs from the intended policy. $1 is yes once restrictions
# apply, $2 the expected space-separated ports.
check_sshd_settings() {
    local restricted=$1 expected_ports effective actual_ports pair key want have
    local -a wanted=(pubkeyauthentication=yes permitemptypasswords=no)
    expected_ports=$(port_list_normalize <<<"$2")
    effective=$(cat)
    actual_ports=$(awk '$1 == "port" { print $2 }' <<<"$effective" | port_list_normalize)
    if [[ $actual_ports != "$expected_ports" ]]; then
        echo "port: expected '${expected_ports}', found '${actual_ports}'"
    fi
    if [[ $restricted == yes ]]; then
        wanted+=(passwordauthentication=no kbdinteractiveauthentication=no permitrootlogin=no authenticationmethods=any)
    fi
    for pair in "${wanted[@]}"; do
        key=${pair%%=*}
        want=${pair#*=}
        have=$(awk -v k="$key" '$1 == k { print $2; exit }' <<<"$effective")
        if [[ $have != "$want" ]]; then
            echo "${key}: expected '${want}', found '${have:-unset}'"
        fi
    done
}

activate_sshd() {
    if systemctl is-active --quiet ssh.socket; then
        # Socket activation: a generator turns the Port settings into the
        # socket's listeners, so reload units before restarting the socket.
        systemctl daemon-reload
        systemctl restart ssh.socket
        systemctl try-restart ssh.service
    else
        systemctl restart ssh.service
    fi
}

wait_for_listeners() {
    local port
    for port in "$@"; do
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            if ss -Hltn "( sport = :${port} )" | grep -q .; then
                continue 2
            fi
            sleep 1
        done
        echo "Nothing is listening on SSH port ${port}." >&2
        return 1
    done
}

# Writes the managed sshd drop-in for restriction mode $1 and ports $2...,
# checks syntax and effective settings before activation, then verifies the
# listeners. Any failure restores the previous drop-in.
apply_sshd_config() {
    local restricted=$1 user effective out problems=""
    shift
    local -a ports=("$@")
    snapshot_file "$SSHD_DROPIN"
    write_managed_file "$SSHD_DROPIN" 0644 root:root < <(render_sshd_dropin "$restricted" "${ports[@]}")
    if ! sshd -t; then
        restore_snapshot "$SSHD_DROPIN"
        die "The new SSH configuration is invalid. The previous one was restored."
    fi
    for user in "$APP_USER" root; do
        if ! effective=$(sshd -T -C "user=${user},host=client.invalid,addr=192.0.2.10,laddr=192.0.2.1,lport=${ports[0]}"); then
            restore_snapshot "$SSHD_DROPIN"
            die "Could not read the effective SSH settings. The previous configuration was restored."
        fi
        out=$(check_sshd_settings "$restricted" "${ports[*]}" <<<"$effective")
        if [[ -n $out ]]; then
            problems+="  ${user}: ${out//$'\n'/$'\n'  ${user}: }"$'\n'
        fi
    done
    if [[ -n $problems ]]; then
        restore_snapshot "$SSHD_DROPIN"
        die "SSH settings would not take effect as intended:"$'\n'"${problems}The previous configuration was restored."
    fi
    if [[ $WRITE_CHANGED == yes ]]; then
        log "Activating SSH configuration on port(s): ${ports[*]}"
        activate_sshd
    fi
    if ! wait_for_listeners "${ports[@]}"; then
        restore_snapshot "$SSHD_DROPIN"
        activate_sshd
        die "SSH is not listening on every expected port. The previous configuration was restored."
    fi
}

# ---------------------------------------------------------
# Step 8: Install and Configure fail2ban
# ---------------------------------------------------------

configure_fail2ban() {
    local port_list=$1
    log "Configuring Fail2ban for SSH port(s): ${port_list}"
    write_managed_file "$FAIL2BAN_JAIL" 0644 root:root <<EOF
${MANAGED_HEADER}
[sshd]
enabled = true
port = ${port_list}
filter = sshd
backend = systemd
# Ubuntu runs sshd as ssh.service, and OpenSSH 9.8 and later log
# authentication from sshd-session.
journalmatch = _SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session
maxretry = 5
findtime = 600
bantime = 600
ignoreip = 127.0.0.1/8 ::1
EOF
    fail2ban-client --test >/dev/null || die "The Fail2ban configuration is invalid."
    systemctl enable --quiet fail2ban
    if [[ $WRITE_CHANGED == yes ]] || ! systemctl is-active --quiet fail2ban; then
        systemctl restart fail2ban
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if fail2ban-client ping >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    fail2ban-client status sshd >/dev/null || die "The Fail2ban sshd jail is not running."
}

# ---------------------------------------------------------
# Step 9: Finalize SSH access
# ---------------------------------------------------------

finalize_access() {
    local port
    local -a old_ports
    read -ra old_ports <<<"$OLD_SSH_PORTS"
    log "Finalizing SSH access"
    apply_sshd_config yes "$SSH_PORT"
    configure_fail2ban "$SSH_PORT"
    delete_migration_ufw_rules
    for port in "${old_ports[@]}"; do
        if ufw_rule_exists "$port"; then
            warn "UFW still allows port ${port} through a rule this script did not add."
        fi
    done
    RESTRICTED="yes"
    OLD_SSH_PORTS=""
    save_state
    collect_unexpected_ufw_rules
}

server_address() {
    local address=""
    if [[ -n ${SSH_CONNECTION:-} ]]; then
        address=$(awk '{ print $3 }' <<<"$SSH_CONNECTION")
    fi
    printf '%s' "${address:-<server-ip>}"
}

maybe_finalize() {
    local answer=""
    if [[ $FINALIZE == yes ]]; then
        finalize_access
        return 0
    fi
    if ! has_tty; then
        log "No terminal is available to confirm the new SSH access, so it is not finalized."
        return 0
    fi
    cat <<EOF

Phase one is complete. Keep this session open.
In a NEW terminal, check that both of these work:
    ssh -p ${SSH_PORT} ${APP_USER}@$(server_address)
    sudo -n true && echo "sudo works"

EOF
    read -rp "Type 'yes' once both work to finalize SSH access (anything else stops here): " answer </dev/tty
    if [[ $answer == yes ]]; then
        finalize_access
    fi
}

print_summary() {
    local reboot="not required" rule
    if [[ -f /run/reboot-required ]]; then
        reboot="required"
        if [[ -f /run/reboot-required.pkgs ]]; then
            reboot+=" by $(sort -u /run/reboot-required.pkgs | paste -sd' ' -)"
        fi
    fi
    echo
    echo "Summary"
    echo "  Connect:  ssh -p ${SSH_PORT} ${APP_USER}@$(server_address)"
    if pending_migration; then
        echo "  SSH:      NOT FINALIZED. Root and password login keep their previous settings."
        if [[ -n $OLD_SSH_PORTS ]]; then
            echo "            Old SSH port(s) still open: ${OLD_SSH_PORTS}"
        fi
        echo "            Once access as ${APP_USER} works, rerun with FINALIZE=yes, e.g. FINALIZE=yes bash harden.sh"
    else
        echo "  SSH:      finalized. Key login as ${APP_USER} on port ${SSH_PORT} only."
    fi
    if ((${#UNEXPECTED_UFW_RULES[@]} > 0)); then
        echo "  Firewall: rules not added by this script are still active:"
        for rule in "${UNEXPECTED_UFW_RULES[@]}"; do
            echo "            ${rule}"
        done
    fi
    echo "  Docker:   published ports bypass UFW. Bind private services to 127.0.0.1."
    echo "  Cloud:    allow TCP port ${SSH_PORT} in your provider's firewall if it has one."
    echo "  Reboot:   ${reboot}. Reboot when convenient, after checking SSH access."
    if [[ -d $BACKUP_DIR ]]; then
        echo "  Backups:  ${BACKUP_DIR}"
    fi
}

main() {
    set -Eeuo pipefail
    shopt -s inherit_errexit
    trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR
    trap cleanup EXIT
    export DEBIAN_FRONTEND=noninteractive
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    umask 022

    # Checks first: nothing on the server changes until these pass.
    require_root
    check_os
    check_tools apt-get apt-cache dpkg curl ssh-keygen sshd systemctl ss getent useradd usermod \
        install mount findmnt visudo sudo runuser cmp comm stat
    WORK_DIR=$(mktemp -d)
    refuse_legacy_setup
    load_state "$STATE_FILE"
    resolve_inputs
    check_ssh_port_available "$SSH_PORT"
    check_sshd_preflight
    log "Fetching SSH keys from GitHub for user: ${GITHUB_USERNAME}"
    fetch_github_keys "$GITHUB_USERNAME" "${WORK_DIR}/keys" || die "Stopping before any change."
    plan_migration

    BACKUP_DIR="${STATE_DIR}/backups/$(date +%Y%m%d-%H%M%S)"
    save_state
    install_base_packages
    check_tools ufw fail2ban-client
    configure_needrestart
    setup_app_user
    setup_sudoers
    install_authorized_keys
    install_docker
    configure_sysctl
    configure_shm
    configure_ufw

    local -a old_ports
    read -ra old_ports <<<"$OLD_SSH_PORTS"
    apply_sshd_config "$RESTRICTED" "$SSH_PORT" "${old_ports[@]}"
    configure_fail2ban "$(port_list_add "$OLD_SSH_PORTS" "$SSH_PORT" | tr ' ' ',')"
    if pending_migration; then
        maybe_finalize
    fi
    print_summary
}

if [[ ${HARDEN_SOURCE_ONLY:-} != 1 ]]; then
    main "$@"
fi
