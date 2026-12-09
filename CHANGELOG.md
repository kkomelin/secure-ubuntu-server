# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Earlier versions were not tagged.

## [Unreleased]

### Added

- Two-phase SSH migration: the new port opens next to the current one, and root and password login are disabled only after you confirm a second login as `app`. `FINALIZE=yes` finalizes without asking, for unattended runs or a later rerun.
- Safe reruns. The script remembers its progress in `/var/lib/secure-ubuntu-server/state`, keeps backups of replaced files under `/var/lib/secure-ubuntu-server/backups/`, and reuses an existing `app` account after checking it.
- Managed block in `authorized_keys`: other entries and their restrictions are preserved, and keys deleted on GitHub are removed on rerun.
- Detection of servers set up by earlier versions, which are refused with a list of the leftover entries.
- Regression tests in `tests/run-tests.sh`, including shellcheck when it's installed.

### Changed

- **Breaking:** the script supports Ubuntu 26.04 LTS only. Ubuntu 24.04 and other releases are refused.
- Input and SSH keys are checked before anything changes. Keys come from `https://github.com/<user>.keys` and are validated with `ssh-keygen`, so jq is no longer needed for key parsing.
- The GitHub username and SSH port are validated; ports 80 and 443 and ports used by other services are rejected.
- SSH settings live in `/etc/ssh/sshd_config.d/00-secure-ubuntu-server.conf`, which takes precedence over later snippets such as cloud-init's `50-cloud-init.conf`. Effective settings are verified with `sshd -T` before activation, and socket-activated SSH is handled.
- The sudo rule moved to `/etc/sudoers.d/secure-ubuntu-server` and is validated with `visudo`.
- Docker's repository uses the deb822 `docker.sources` format with the ASCII-armored `docker.asc` key, the native release suite, and a package availability check. An existing Docker source is reused.
- `vm.overcommit_memory` moved to `/etc/sysctl.d/90-secure-ubuntu-server.conf`.
- Shared memory hardening targets `/dev/shm` with a checked `nosuid,nodev,noexec,mode=1777` entry and is applied immediately.
- Fail2ban uses its own jail file in `/etc/fail2ban/jail.d/`, reads the systemd journal, and is tested and restarted by the script.
- UFW is installed explicitly, sets the default incoming policy, labels its rules, and reports rules it didn't add.
- needrestart is configured through a `conf.d` snippet, and skipped when it isn't installed.
- apt runs as `apt-get` with `--force-confdef --force-confold` and no standard input, so config file questions can't stall or break the run.
- The script body is wrapped in functions that run only after the whole file has been read.

### Removed

- The automatic reboot at the end. The summary says whether a reboot is needed.
- The deprecated `ChallengeResponseAuthentication` setting, replaced by `KbdInteractiveAuthentication`.
- The gnupg dependency for Docker's key.
- The claim that the script suits agent hosting.

### Fixed

- A failed key download is no longer mistaken for success.
- The README promise that the script exits before any change when keys are missing is now true.
- SSH hardening is no longer silently overridden by cloud-init's password setting.
- Fail2ban no longer depends on `/var/log/auth.log`.
- The sysctl setting persists on systems without the `/etc/sysctl.d/99-sysctl.conf` link.
- Reruns no longer duplicate sudo, sysctl, fstab or Docker repository entries.
- The shared memory entry targets the actual `/dev/shm` mount instead of the `/run/shm` alias, keeping `nodev`.
