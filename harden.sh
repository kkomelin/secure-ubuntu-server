#!/usr/bin/env bash

#
# Applies common security measures for fresh Ubuntu servers.
#
# Usage: ./harden.sh
#    or: GITHUB_USERNAME=your_username SSH_PORT=20202 ./harden.sh
#
# Prompts for GITHUB_USERNAME and SSH_PORT if not provided via env vars.
# Fetches the GitHub user's SSH public keys and adds them to the app user's
# authorized_keys. Afterwards, you'll only be able to SSH into the server
# as 'app', e.g. app@1.2.3.4
#
# Run it once, on a fresh server. Keep your current SSH session open until a
# login as 'app' on the new port works: restarting sshd doesn't close it, so
# you can still fix things from there.
#
# Everything below is defined in functions and main runs on the last line, so a
# truncated download piped into bash runs nothing.
#

readonly APP_USER="app"
readonly APP_HOME="/home/${APP_USER}"
readonly DEFAULT_SSH_PORT="20202"
readonly SUPPORTED_RELEASES="26.04"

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
readonly BACKUP_ROOT="/var/backups/secure-ubuntu-server"
readonly SHM_FSTAB_LINE="tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,mode=1777 0 0"
readonly MANAGED_HEADER="# Managed by harden.sh (secure-ubuntu-server)."

WORK_DIR=""
BACKUP_DIR=""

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

is_port_number() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }

validate_github_username() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]]; }

# A single decimal port that does not collide with the HTTP/HTTPS openings.
validate_ssh_port() { is_port_number "$1" && [[ $1 != 80 && $1 != 443 ]]; }

# Copies $1 under BACKUP_DIR, keeping its path.
backup_file() {
    local dest="${BACKUP_DIR}${1}"
    if [[ -z $BACKUP_DIR || -e $dest ]]; then
        return 0
    fi
    install -d -m 0700 "${BACKUP_DIR%/*}" "$BACKUP_DIR"
    install -d "$(dirname "$dest")"
    cp -a "$1" "$dest"
}

# Atomically replaces $1 with stdin, using mode $2 and owner $3 (user:group),
# after backing up a previous version. Refuses symlinks and directories.
write_managed_file() {
    local dest=$1 mode=$2 owner=$3 dir tmp
    dir=$(dirname "$dest")
    [[ -d $dir && ! -L $dir ]] || die "Refusing to write $dest: $dir is missing or is a symlink."
    [[ ! -L $dest ]] || die "Refusing to write $dest: it is a symlink."
    [[ ! -d $dest ]] || die "Refusing to write $dest: it is a directory."
    tmp=$(mktemp "${dir}/.${dest##*/}.XXXXXX")
    cat >"$tmp"
    chmod "$mode" "$tmp"
    chown "$owner" "$tmp"
    if [[ -f $dest ]]; then
        backup_file "$dest"
    fi
    mv -f "$tmp" "$dest"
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

# Prints apt source files that point at Docker's repository. Only names apt
# reads count, so leftovers such as docker.list.save are ignored.
find_docker_sources() {
    local file
    for file in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
        if [[ -f $file ]] && grep -Eq '^[^#]*download\.docker\.com' "$file"; then
            printf '%s\n' "$file"
        fi
    done
}

# The script runs once, on a fresh server, and refuses anything that looks
# like an earlier run.
check_fresh_server() {
    if getent passwd "$APP_USER" >/dev/null; then
        die "User '${APP_USER}' already exists. This script runs once, on a fresh server."
    fi
    if [[ -e $SSHD_DROPIN ]]; then
        die "${SSHD_DROPIN} exists, so this script already ran here. It runs once, on a fresh server."
    fi
}

resolve_inputs() {
    if [[ -z ${GITHUB_USERNAME:-} ]]; then
        has_tty || die "GITHUB_USERNAME is not set and there is no terminal to ask for it."
        read -rp "Enter your GitHub username: " GITHUB_USERNAME </dev/tty
    fi
    validate_github_username "$GITHUB_USERNAME" \
        || die "Invalid GitHub username '${GITHUB_USERNAME}'."

    if [[ -z ${SSH_PORT:-} ]]; then
        if has_tty; then
            read -rp "SSH port [${DEFAULT_SSH_PORT}]: " SSH_PORT </dev/tty
        fi
        SSH_PORT=${SSH_PORT:-$DEFAULT_SSH_PORT}
    fi
    validate_ssh_port "$SSH_PORT" \
        || die "Invalid SSH port '${SSH_PORT}'. Use one number from 1 to 65535, other than 80 and 443."
}

ssh_socket_listens_on() {
    [[ $(systemctl show --property=Listen --value ssh.socket 2>/dev/null) == *":${1} (Stream)"* ]]
}

# The SSH port may already be in use only by sshd itself or by systemd on
# behalf of ssh.socket, not by another socket unit.
check_ssh_port_available() {
    local port=$1 listeners
    listeners=$(ss -Hltnp "( sport = :${port} )")
    [[ -n $listeners ]] || return 0
    if grep -Evq 'users:\(\("(sshd|systemd)"' <<<"$listeners" \
        || { grep -q 'users:(("systemd"' <<<"$listeners" && ! ssh_socket_listens_on "$port"; }; then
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
# override: extra listening ports, which are cumulative, authentication and
# key file settings inside Match blocks, which apply on top of the global
# drop-in, user allow and deny lists, which could shut out the app user, and
# any Include other than Ubuntu's standard one-path line, whose files are not
# checked.
find_sshd_conflicts() {
    (($# > 0)) || return 0
    awk -v std_include="${SSHD_DROPIN_DIR}/*.conf" '
        FNR == 1 { in_match = 0 }
        {
            line = $0
            sub(/^[ \t]+/, "", line)
            sub(/[ \t]+$/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next
            n = split(line, f, /[ \t]*=[ \t]*|[ \t]+/)
            key = tolower(f[1])
            value = (n > 1) ? f[2] : ""
            args = line
            sub(/^[^ \t=]+[ \t]*=?[ \t]*/, "", args)
        }
        key == "include" && (in_match || n != 2 || value != std_include) {
            print FILENAME ":" FNR ": Include " args " pulls in settings harden.sh does not check"
            next
        }
        key ~ /^(allowusers|allowgroups|denyusers|denygroups)$/ {
            print FILENAME ":" FNR ": " f[1] " restricts which users may log in"
            next
        }
        key == "match" { in_match = 1; next }
        key == "port" { print FILENAME ":" FNR ": Port " value " adds a listening port"; next }
        key == "listenaddress" && (value ~ /^\[.*\]:[0-9]+$/ || value ~ /^[^:]+:[0-9]+$/) {
            print FILENAME ":" FNR ": ListenAddress " value " adds a listening port"
            next
        }
        in_match && key ~ /^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords|pubkeyauthentication|authenticationmethods|authorizedkeysfile)$/ {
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
        if [[ -f $file ]]; then
            files+=("$file")
        fi
    done
    conflicts=$(find_sshd_conflicts "${files[@]}")
    if [[ -n $conflicts ]]; then
        die "SSH settings that harden.sh cannot override:"$'\n'"${conflicts}"$'\n'"Remove them and rerun."
    fi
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
    log "Creating user '${APP_USER}'"
    # '*' means no usable password without locking the account, so key
    # login works even where sshd treats locked accounts as disabled.
    useradd --create-home --home-dir "$APP_HOME" --shell /bin/bash --user-group --password '*' "$APP_USER"
    [[ -d $APP_HOME && ! -L $APP_HOME ]] || die "${APP_HOME} is missing or is a symlink."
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
    write_managed_file "$SUDOERS_FILE" 0440 root:root <"$candidate"
    if ! visudo -c >/dev/null; then
        rm -f "$SUDOERS_FILE"
        die "The complete sudo configuration is invalid with ${SUDOERS_FILE}, so it was removed."
    fi
    runuser -u "$APP_USER" -- sudo -n true || die "Passwordless sudo does not work for '${APP_USER}'."
}

print_fingerprints() {
    local line
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        printf '%s\n' "$line" >"${WORK_DIR}/fingerprint.pub"
        printf '    %s\n' "$(ssh-keygen -l -f "${WORK_DIR}/fingerprint.pub")"
    done <"$1"
}

install_authorized_keys() {
    local ssh_dir="${APP_HOME}/.ssh"
    install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$ssh_dir"
    write_managed_file "${ssh_dir}/authorized_keys" 0600 "${APP_USER}:${APP_USER}" <"${WORK_DIR}/keys"
    log "Authorized SSH keys for ${APP_USER}:"
    print_fingerprints "${WORK_DIR}/keys"
}

# ---------------------------------------------------------
# Step 3: Install Docker and Docker Compose
# ---------------------------------------------------------

install_docker() {
    local codename arch sources candidate
    codename=$(os_codename)
    arch=$(dpkg --print-architecture)
    log "Installing Docker"
    sources=$(find_docker_sources)
    if [[ -n $sources ]]; then
        # Docker images from some providers ship Docker's repository already.
        # A second source with a different key would break apt, so reuse it.
        warn "Using the Docker apt repository already configured in: ${sources//$'\n'/, }"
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

# Prints "present" when $1 already has a shared memory entry, else "absent".
shm_fstab_status() {
    awk '
        NF == 0 || $1 ~ /^#/ { next }
        $2 == "/dev/shm" || $2 == "/run/shm" { found = 1 }
        END { print (found ? "present" : "absent") }
    ' "$1"
}

configure_shm() {
    local option options
    if [[ $(shm_fstab_status /etc/fstab) == present ]]; then
        warn "/etc/fstab already has a shared memory entry; leaving it unchanged."
    else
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
# Step 6: Secure SSH Configuration
# ---------------------------------------------------------

render_sshd_dropin() {
    printf '%s\n' "$MANAGED_HEADER" \
        "# sshd keeps the first value it reads, so this file sorts first to take precedence." \
        "Port $1" \
        "PubkeyAuthentication yes" \
        "PasswordAuthentication no" \
        "KbdInteractiveAuthentication no" \
        "PermitEmptyPasswords no" \
        "PermitRootLogin no"
}

# Reads `sshd -T` output on stdin and prints one line for every effective
# setting that differs from the intended policy. $1 is the expected port.
check_sshd_settings() {
    local expected_port=$1 effective actual_ports pair key want have
    local -a wanted=(pubkeyauthentication=yes passwordauthentication=no kbdinteractiveauthentication=no
        permitemptypasswords=no permitrootlogin=no authenticationmethods=any
        authorizedkeysfile=.ssh/authorized_keys)
    effective=$(cat)
    actual_ports=$(awk '$1 == "port" { print $2 }' <<<"$effective" | sort -un | paste -sd' ' -)
    if [[ $actual_ports != "$expected_port" ]]; then
        echo "port: expected '${expected_port}', found '${actual_ports}'"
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

# Restarts SSH in mode $1 (socket or service). It runs inside conditions,
# where errexit is off, so every step returns its failure explicitly.
activate_sshd() {
    if [[ $1 == socket ]]; then
        # Socket activation: a generator turns the Port setting into the
        # socket's listeners, so reload units before restarting the socket.
        systemctl daemon-reload || return 1
        systemctl restart ssh.socket || return 1
        systemctl try-restart ssh.service || return 1
    else
        systemctl restart ssh.service || return 1
    fi
}

wait_for_listener() {
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [[ -n $(ss -Hltn "( sport = :${1} )") ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# Writes the managed sshd drop-in, checks syntax and effective settings before
# activation, then verifies the listener. Any failure removes the drop-in and
# restarts SSH with its previous settings. Open sessions survive the restart.
apply_sshd_config() {
    local port=$1 mode=service user effective out problems=""
    write_managed_file "$SSHD_DROPIN" 0644 root:root < <(render_sshd_dropin "$port")
    if ! sshd -t; then
        rm -f "$SSHD_DROPIN"
        die "The new SSH configuration is invalid, so it was removed. SSH is unchanged."
    fi
    for user in "$APP_USER" root; do
        if ! effective=$(sshd -T -C "user=${user},host=client.invalid,addr=192.0.2.10,laddr=192.0.2.1,lport=${port}"); then
            rm -f "$SSHD_DROPIN"
            die "Could not read the effective SSH settings, so the new configuration was removed. SSH is unchanged."
        fi
        out=$(check_sshd_settings "$port" <<<"$effective")
        if [[ -n $out ]]; then
            problems+="  ${user}: ${out//$'\n'/$'\n'  ${user}: }"$'\n'
        fi
    done
    if [[ -n $problems ]]; then
        rm -f "$SSHD_DROPIN"
        die "SSH settings would not take effect as intended:"$'\n'"${problems}The new configuration was removed. SSH is unchanged."
    fi
    # Remember the activation mode now: a failed restart changes what
    # systemctl reports, and the rollback must use the original mode.
    if systemctl is-active --quiet ssh.socket; then
        mode=socket
    fi
    log "Restarting SSH on port ${port}"
    if ! activate_sshd "$mode" || ! wait_for_listener "$port"; then
        rm -f "$SSHD_DROPIN"
        if activate_sshd "$mode"; then
            die "SSH did not start on port ${port}, so the new configuration was removed and SSH was restarted with its previous settings."
        fi
        die "SSH did not start on port ${port}, and restarting it with its previous settings failed too. Use your open session or your provider's console: systemctl status ssh.${mode}"
    fi
}

# ---------------------------------------------------------
# Step 7: Configure UFW Firewall
# ---------------------------------------------------------

configure_ufw() {
    log "Configuring UFW"
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow "${SSH_PORT}/tcp" comment 'secure-ubuntu-server: SSH' >/dev/null
    ufw allow 80/tcp comment 'secure-ubuntu-server: HTTP' >/dev/null
    ufw allow 443/tcp comment 'secure-ubuntu-server: HTTPS' >/dev/null
    ufw --force enable >/dev/null
    ufw status | grep -q '^Status: active' || die "UFW is not active."
}

# ---------------------------------------------------------
# Step 8: Install and Configure fail2ban
# ---------------------------------------------------------

configure_fail2ban() {
    log "Configuring Fail2ban for SSH port ${SSH_PORT}"
    write_managed_file "$FAIL2BAN_JAIL" 0644 root:root <<EOF
${MANAGED_HEADER}
[sshd]
enabled = true
port = ${SSH_PORT}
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
    systemctl restart fail2ban
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if fail2ban-client ping >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    fail2ban-client status sshd >/dev/null || die "The Fail2ban sshd jail is not running."
}

# ---------------------------------------------------------
# Step 9: Summary (the reboot is left to you)
# ---------------------------------------------------------

server_address() {
    local address=""
    if [[ -n ${SSH_CONNECTION:-} ]]; then
        address=$(awk '{ print $3 }' <<<"$SSH_CONNECTION")
    fi
    printf '%s' "${address:-<server-ip>}"
}

print_summary() {
    local reboot="not required"
    if [[ -f /run/reboot-required ]]; then
        reboot="required"
        if [[ -f /run/reboot-required.pkgs ]]; then
            reboot+=" by $(sort -u /run/reboot-required.pkgs | paste -sd' ' -)"
        fi
    fi
    echo
    echo "Summary"
    echo "  Connect:  ssh -p ${SSH_PORT} ${APP_USER}@$(server_address)"
    echo "            Keep this session open until that login works from another terminal."
    echo "            If it fails, fix it from this session or use your provider's console."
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
        install mount findmnt visudo sudo runuser
    check_fresh_server
    WORK_DIR=$(mktemp -d)
    resolve_inputs
    check_ssh_port_available "$SSH_PORT"
    check_sshd_preflight
    log "Fetching SSH keys from GitHub for user: ${GITHUB_USERNAME}"
    fetch_github_keys "$GITHUB_USERNAME" "${WORK_DIR}/keys" || die "Stopping before any change."

    BACKUP_DIR="${BACKUP_ROOT}/$(date +%Y%m%d-%H%M%S)"
    install_base_packages
    check_tools ufw fail2ban-client
    configure_needrestart
    setup_app_user
    setup_sudoers
    install_authorized_keys
    install_docker
    configure_sysctl
    configure_shm
    apply_sshd_config "$SSH_PORT"
    configure_ufw
    configure_fail2ban
    print_summary
}

if [[ ${HARDEN_SOURCE_ONLY:-} != 1 ]]; then
    main "$@"
fi
