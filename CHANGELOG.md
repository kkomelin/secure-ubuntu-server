# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Earlier versions were not tagged.

## [Unreleased]

## [2.0.0] - 2026-12-09

### Added

- A fresh-server guard: the script refuses to run when the `app` user already exists or when it has already run.
- Regression tests in `tests/run-tests.sh`, including shellcheck when it's installed.

### Changed

- **Breaking:** the script supports Ubuntu 26.04 LTS only. Ubuntu 24.04 and other releases are refused.
- Input and SSH keys are checked before anything changes. Keys come from `https://github.com/<user>.keys` and are validated with `ssh-keygen`, so jq is no longer needed for key parsing.
- The GitHub username and SSH port are validated; ports 80 and 443 and ports used by other services, including other systemd socket units, are rejected.
- SSH settings live in `/etc/ssh/sshd_config.d/00-secure-ubuntu-server.conf`, which takes precedence over later snippets such as cloud-init's `50-cloud-init.conf`. Effective settings, including where `app`'s keys are read from, are verified with `sshd -T` before SSH restarts. `Include` lines the script can't check, `AllowUsers`/`AllowGroups`/`DenyUsers`/`DenyGroups`, and authentication or key file settings inside `Match` blocks are refused, socket-activated SSH is handled, and a failed check or restart leaves SSH on its previous settings.
- SSH is hardened before UFW is enabled, so a failed SSH check never leaves the firewall blocking the old port.
- The sudo rule moved to `/etc/sudoers.d/secure-ubuntu-server` and is validated with `visudo`.
- Docker's repository uses the deb822 `docker.sources` format with the ASCII-armored `docker.asc` key, the native release suite, and a package availability check. A Docker repository that is already configured in a `.list` or `.sources` file, as on providers' Docker images, is reused.
- `vm.overcommit_memory` moved to `/etc/sysctl.d/90-secure-ubuntu-server.conf`.
- Shared memory hardening targets `/dev/shm` with a `nosuid,nodev,noexec,mode=1777` entry and is applied immediately. An existing shared memory entry in `/etc/fstab` is left unchanged, with a warning.
- Fail2ban uses its own jail file in `/etc/fail2ban/jail.d/`, reads the systemd journal, and is tested and restarted by the script.
- UFW is installed explicitly, sets the default incoming policy and labels its rules.
- needrestart is configured through a `conf.d` snippet, and skipped when it isn't installed.
- apt runs as `apt-get` with `--force-confdef --force-confold` and no standard input, so config file questions can't stall or break the run.
- Replaced files are backed up under `/var/backups/secure-ubuntu-server/`.
- The script body is wrapped in functions that run only after the whole file has been read.

### Removed

- The automatic reboot at the end. The summary says whether a reboot is needed and reminds you to check the new login while your session is still open.
- The deprecated `ChallengeResponseAuthentication` setting, replaced by `KbdInteractiveAuthentication`.
- The gnupg dependency for Docker's key.
- The claim that the script suits agent hosting.

### Fixed

- A failed key download is no longer mistaken for success.
- The README promise that the script exits before any change when keys are missing is now true.
- SSH hardening is no longer silently overridden by cloud-init's password setting.
- Fail2ban no longer depends on `/var/log/auth.log`.
- The sysctl setting persists on systems without the `/etc/sysctl.d/99-sysctl.conf` link.
- The shared memory entry targets the actual `/dev/shm` mount instead of the `/run/shm` alias, keeping `nodev`.

[Unreleased]: https://github.com/kkomelin/secure-ubuntu-server/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/kkomelin/secure-ubuntu-server/releases/tag/v2.0.0
