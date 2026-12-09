# secure-ubuntu-server

One-liner security hardening for fresh Ubuntu servers.

Run this script once, first thing after creating your virtual server.

__Written for Ubuntu 26.04 LTS. Other releases, including 24.04, are refused.__

## What it does

- Check your input and download your SSH public keys from GitHub before changing anything
- Upgrade system packages non-interactively, preserving existing config files
- Create a non-root `app` user with passwordless sudo and install your GitHub SSH keys for it
- Install Docker and Docker Compose, add `app` to the Docker group
- Harden SSH (custom port, key login only; no root, password, keyboard-interactive or empty-password login), checking the settings before applying them
- Configure UFW firewall (SSH port, HTTP, HTTPS; other incoming traffic is denied)
- Install and configure fail2ban against brute-force attacks, reading the systemd journal
- Secure shared memory (`/dev/shm` without exec, suid or device files), unless `/etc/fstab` already defines it, in which case the entry is left alone with a warning
- Leave the reboot to you

## Usage

> Your GitHub account must have at least one [SSH key](https://github.com/settings/keys) added. The script checks your input and keys first and exits before making any change if something is wrong.

### 1. SSH into your fresh server as root

```bash
ssh root@your-server-ip
```

### 2. Optionally set environment variables

```bash
export GITHUB_USERNAME=your_username
export SSH_PORT=20202
```

If not set, the script will prompt for each interactively. `SSH_PORT` defaults to `20202` and can't be 80 or 443, which stay open for HTTP and HTTPS.

### 3. Run the hardening script

The safest way is to download a revision you have reviewed, then run it:

```bash
REV=main  # replace with a release tag or commit SHA you have reviewed
curl -fsSL -o harden.sh "https://raw.githubusercontent.com/kkomelin/secure-ubuntu-server/${REV}/harden.sh"
less harden.sh
bash harden.sh
```

Or use the one-liner:

```bash
curl -fsSL "https://raw.githubusercontent.com/kkomelin/secure-ubuntu-server/main/harden.sh?$(date +%s)" | bash
```

The script body runs only after it has been downloaded completely, so a broken connection can't run half of it.

### 4. Check your new login before closing the root session

__Keep the root session open.__ Restarting SSH doesn't close it, so if something is wrong you can still fix it from there. In a new terminal, check:

```bash
ssh -p 20202 app@your-server-ip
sudo -n true && echo "sudo works"
```

If the login fails, check that your SSH client has one of the keys from your GitHub account and that your provider's firewall allows the new port. If you have already lost the session, use your provider's web console or rebuild the server.

### 5. Reboot when convenient

The script prints whether package updates need a reboot. Reboot after you have confirmed access:

```bash
sudo reboot
```

## Things to know

### Fresh servers only, one run

The script refuses to run when the `app` user already exists or when it has already run. Provider images with Docker preinstalled are fine: the script reuses their Docker apt repository. If a run fails halfway, for example because of a network error, start again on a fresh server.

### `app` is a full administrator

Passwordless sudo and Docker group membership each give `app` full control of the host. Protect its SSH keys accordingly, and don't run untrusted workloads as `app`.

### Docker-published ports bypass UFW

Docker manages its own firewall rules, so a port published with `docker run -p 8080:80` or a Compose `ports:` entry is reachable from the internet even though UFW doesn't allow it. Bind private services to loopback:

```yaml
services:
  web:
    ports:
      - "127.0.0.1:8080:80"
```

Publish on all interfaces only what you intend to expose. See [Docker packet filtering and firewalls](https://docs.docker.com/engine/network/packet-filtering-firewalls/).

### Cloud firewalls

Many providers filter traffic before it reaches the server. Allow the new SSH port there too, and 80/443 if you serve HTTP, or you won't be able to connect.

### Updates after the first run

The package upgrade runs once. Ubuntu's unattended-upgrades keeps installing Ubuntu security updates by default, and the script leaves that policy unchanged. Packages from Docker's repository aren't part of the default policy; update them with `sudo apt update && sudo apt upgrade`.

### Changing things later

The script doesn't manage the server after its run. To add or remove SSH keys, edit `/home/app/.ssh/authorized_keys`. To change the SSH port, edit `/etc/ssh/sshd_config.d/00-secure-ubuntu-server.conf`, the UFW rules and `/etc/fail2ban/jail.d/secure-ubuntu-server.local`. Copies of files the script replaced are kept under `/var/backups/secure-ubuntu-server/`.

### Memory overcommit

The script sets `vm.overcommit_memory = 1` in `/etc/sysctl.d/90-secure-ubuntu-server.conf`. It's workload tuning for services like Redis, not a security setting, and is kept for compatibility with earlier versions.

## Development

```bash
bash tests/run-tests.sh
```

Runs shellcheck (if installed), syntax checks and regression tests as a regular user, without network access. Validate changes in a disposable Ubuntu 26.04 VM before a release.

## Credits

_Forked from [shiroyasha/secure-server](https://github.com/shiroyasha/secure-server) and is now maintained separately._
