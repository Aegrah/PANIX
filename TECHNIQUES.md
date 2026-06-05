# PANIX — Complete Technique & Sub-Technique Reference

Organized by umbrella module (alphabetical). Sub-techniques are listed under their parent umbrella.

---

## 1. `--application` — Application Hook Persistence

### `--application --audit` — auditd Plugin Persistence
- `--default` — Default reverse shell on audit events
- `--custom` — Custom audit plugin

### `--application --fail2ban` — fail2ban Action Injection
- `--default` — Default reverse shell on any IP ban event
- `--custom` — Custom ban action payload
- Self-sustaining: internet bots constantly trigger bans

### `--application --gdb` — GDB `.gdbinit` Persistence
- `--default` — Default reverse shell on GDB startup
- `--custom` — Custom payload script
- Root: system-wide via `/etc/gdb/gdbinit.d/` (fires for all users)
- User: per-user via `~/.gdbinit` (no root needed)
- Developer-targeted: fires when anyone uses `gdb` for debugging

### `--application --less` — Less Pager Persistence
- `--lessfilter` — Persist via `~/.lessfilter` (user-level)
- `--lesspipe` — Persist via `/usr/bin/lesspipe.sh` (root, system-wide)

### `--application --python-pth` — Python .pth File Persistence
- `--pth` — Persist via `.pth` import hook
- `--sitecustomize` — Persist via `sitecustomize.py`
- `--usercustomize` — Persist via `usercustomize.py`

### `--application --tmux` — tmux/screen Config Persistence
- `--default` — Default reverse shell on session start
- `--custom` — Custom payload
  - `--tmux-only` — Only inject into tmux config
  - `--screen-only` — Only inject into screen config
  - _(default: both, if installed)_

### `--application --vim-plugin` — Vim Plugin Persistence
- `--default` — Default reverse shell on every `vim`/`vi` open
- `--custom` — Custom payload on Vim startup

---

## 2. `--auth` — Authentication/Authorization Persistence

### `--auth --pam` — Pluggable Authentication Module Persistence
- `--module` — Inject rogue PAM module (backdoor password)
  - `--password <password>` — Specify the backdoor password
- `--pam-exec` — Inject via pam_exec
  - `--log` — Log user passwords to `/var/log/spy.sh`
  - `--backdoor` — Reverse shell on every PAM authentication

### `--auth --polkit` — Polkit Persistence
- `--pkexec` — Allow `pkexec` execution as any user
- `--js` — JavaScript code execution via polkit rules
  - `--default` — Default reverse shell on every polkit authorization check
  - `--custom` — Custom payload
  - Uses `polkit.spawn()` in JavaScript rules engine
  - Fires on: pkexec, systemctl, GUI package managers, NetworkManager changes
  - Requires: polkit >= 0.106

### `--auth --sudoers` — Sudoers Persistence
- `--default` — Default sudoers backdoor
- `--custom` — Custom sudoers entry

### `--auth --sudo-plugin` — Sudo Audit Plugin Persistence
- `--default` — Default reverse shell on every `sudo` invocation
- `--custom` — Custom sudo audit plugin

---

## 3. `--boot` — Boot/Logon Initialization Persistence

### `--boot --initd` — SysV Init.d Persistence
- `--default` — Default reverse shell via init.d script
- `--custom` — Custom init.d service

### `--boot --motd` — Message of the Day Persistence
- `--default` — Default reverse shell via MOTD scripts
- `--custom` — Custom MOTD payload
- Not available on RHEL derivatives

### `--boot --rc-local` — RC Local Persistence
- `--default` — Default reverse shell via `/etc/rc.local`
- `--custom` — Custom command in rc.local

### `--boot --tmpfiles` — Tmpfiles.d Self-Healing Persistence
- `--default` — Default self-healing profile.d payload
- `--custom` — Custom tmpfiles.d entry

---

## 4. `--desktop` — Desktop/GUI Persistence

### `--desktop --dbus` — D-Bus Persistence
- `--system` — System bus persistence (root only, requires manual trigger)
- `--session` — Session bus persistence (user-level, auto-executes on login)

### `--desktop --graphical-session` — Graphical Session Persistence
- Auto-detects and deploys to all applicable hooks:
  - **Root (system-wide):** `/etc/X11/Xsession.d/`, GDM PostLogin, LightDM session-setup, SDDM Xsetup
  - **User-level:** `~/.xsessionrc`, `~/.xprofile`
- Wayland-aware (warns if user-level X11 hooks won't fire)

### `--desktop --xdg` — XDG Autostart Persistence
- `--default` — Default reverse shell via XDG autostart entry
- `--custom` — Custom XDG desktop entry

---

## 5. `--hardware` — Hardware Event Persistence

### `--hardware --acpi` — ACPI Event Handler Persistence
- `--default` — Default reverse shell on ACPI hardware events
- `--custom` — Custom payload
- Fires on power button press, lid close, any ACPI event
- Requires: `acpid` installed and running

### `--hardware --udev` — Udev (Driver) Rule Persistence
- `--sedexp` — Trigger via sed expression hack
- `--at` — Trigger payload via `at` scheduler
- `--cron` — Trigger payload via cron
- `--systemd` — Trigger payload via transient systemd unit

---

## 6. `--kernel` — Kernel-Level Persistence

### `--kernel --core-pattern` — `kernel.core_pattern` Pipe Handler Persistence
- `--default` — Default reverse shell on any process crash (core dump)
- `--custom` — Custom crash handler script

### `--kernel --ebpf` — eBPF Magic Packet Backdoor
- `--default` — Default magic packet backdoor via `tc` LOLBin
- `--custom` — Custom eBPF program

### `--kernel --grub` — GRUB Bootloader Persistence
- `--default` — Backdoor GRUB configuration
- `--custom` — Custom GRUB init command

### `--kernel --initramfs` — Initramfs Persistence
- `--dracut` — Dracut-based initramfs modification
- `--binwalk` — Binwalk-based initramfs modification
- Requires: `--username`, `--password`

### `--kernel --kernel-hook` — Kernel Install Hook Persistence
- `--default` — Default reverse shell on kernel package updates
- `--custom` — Custom kernel install hook

### `--kernel --lkm` — Loadable Kernel Module Persistence
- `--default` — Default LKM-based persistence
- `--custom` — Custom LKM

### `--kernel --modprobe` — modprobe.d Install Hook Persistence
- `--default` — Default reverse shell on kernel module load
- `--custom` — Custom modprobe install hook
  - `--module <module>` — Target specific kernel module (optional, auto-detected)

### `--kernel --modprobe-sysctl` — kernel.modprobe Sysctl Hijack
- `--default` — Default reverse shell on ANY kernel module auto-load
- `--custom` — Custom payload
- Hijacks `/proc/sys/kernel/modprobe` to point to a wrapper script
- Fires on ALL module loading (USB plug, network protocol, filesystem)
- Persists via `/etc/sysctl.d/`

### `--kernel --rootkit` — Diamorphine LKM Rootkit
- `--default` — Default Diamorphine rootkit installation
- `--custom` — Custom rootkit configuration

---

## 7. `--loader` — Dynamic Linker/Loader Persistence

### `--loader --hwcaps` — glibc-hwcaps Shared Library Hijacking
- `--default` — Default hwcaps library injection (no LD_PRELOAD, no config)
- `--custom` — Custom hwcaps shared library

### `--loader --ld-audit` — LD_AUDIT File-Hiding Rootkit
- `--default` — Educational LD_AUDIT rootkit demonstration
- `--custom` — Custom LD_AUDIT shared object

### `--loader --ld-preload` — LD_PRELOAD Backdoor Persistence
- Reverse shell triggered when specified binary is executed
- `--binary <binary>` — Target binary to monitor

### `--loader --nss` — NSS Module Persistence
- `--default` — Default reverse shell via NSS module (dlopen'd into sudo, su, sshd, id, etc.)
- `--custom` — Custom NSS module

---

## 8. `--mail` — Mail Persistence

### `--mail --alias` — `/etc/aliases` Mail Pipe
- `--default` / `--custom`
- `--alias-name <name>` — Alias to hijack (default: `root`)
- Triggers on: cron output, sendmail, system mail
- Root only

### `--mail --content-filter` — Postfix `always_bcc` Content Filter
- `--default` / `--custom`
- Fires on EVERY email passing through Postfix
- Root only (Postfix)

### `--mail --forward` — `~/.forward` Per-User Mail Pipe
- `--default` / `--custom`
- Triggers on: any mail to the user (cron MAILTO, fail2ban notifications)
- No root needed

### `--mail --procmailrc` — `~/.procmailrc` Mail Filter
- `--default` / `--custom`
- Carbon copy recipe — original mail still delivered
- No root needed (requires procmail)

---

## 9. `--network` — Network Persistence

### `--network --dhcp` — DHCP Client Hook Persistence
- `--default` — Default reverse shell on DHCP lease events
- `--custom` — Custom payload
- Auto-detects: `dhclient` or `dhcpcd`
- Warns if NetworkManager handles DHCP internally

### `--network --ifupdown` — ifupdown `if-up.d` Hook Persistence
- `--default` — Default reverse shell on interface up
- `--custom` — Custom if-up.d script

### `--network --inetd` — inetd/xinetd Super-Server Persistence
- `--default` — Default reverse shell per TCP connection
- `--custom` — Custom handler script (bind shell, etc.)
  - `--bind-port <port>` — Port to listen on (default: 9009)
- Auto-detects: xinetd (preferred) or inetd
- Covers legacy SysV systems (complements `--systemd --socket-unit`)

### `--network --network-manager` — NetworkManager Dispatcher Persistence
- `--default` — Default reverse shell on network events
- `--custom` — Custom dispatcher script

### `--network --tcp-wrappers` — TCP Wrappers `/etc/hosts.allow` Persistence
- `--default` — Default reverse shell via `spawn` directive
- `--custom` — Custom payload
- Fires on every incoming connection to a TCP-wrapped service (sshd, etc.)
- Root only

---

## 10. `--package-hooks` — Package Manager Hook Persistence

### `--package-hooks --dpkg-hooks` — dpkg/APT Post-Invoke Hooks
- `--default` — Default reverse shell on package operations
- `--custom` — Custom payload
- Fires on every `apt install/upgrade/remove` operation
- Debian/Ubuntu only

### `--package-hooks --malicious-package` — Malicious Package Persistence
- `--dpkg` — Build and install malicious DPKG package
- `--rpm` — Build and install malicious RPM package

### `--package-hooks --needrestart` — needrestart conf.d Perl Eval Hook
- `--default` — Default reverse shell on `apt` operations
- `--custom` — Custom Perl payload in needrestart config

### `--package-hooks --package-manager` — Package Manager Persistence
- `--apt` — APT hook persistence
- `--yum` — YUM hook persistence
- `--dnf` — DNF hook persistence

---

## 11. `--payload` — Shells & Implants

### `--payload --bind-shell` — Bind Shell
- `--shellcode` — Shellcode-based bind shell
  - `--architecture <x86|x64>`
- `--lolbin` — LOLBin-based bind shell
  - `--nc` — Netcat
  - `--node` — Node.js
  - `--socat` — Socat
  - `--socket` — Python socket
- `--custom` — Custom bind shell binary

### `--payload --malicious-container` — Docker Container with Host Escape
- `--default` — Default container escape
- `--custom` — Custom container configuration

### `--payload --reverse-shell` — Reverse Shell
- `--mechanism <mechanism>` — Choose LOLBin:
  - `awk`, `bash`, `busybox`, `gawk`, `ksh`, `lua`, `nawk`, `nc`, `node`, `openssl`, `perl`, `php`, `pip`, `python`, `python3`, `ruby`, `sh-udp`, `socat`, `telnet`

### `--payload --system-binary` — System Binary Backdoor
- `--default` — Default system binary wrapper
- `--custom` — Custom binary backdoor
  - `--binary <path>` — Target binary
  - `--command <cmd>` — Payload command
  - `--warning` — Show destructive warning

### `--payload --web-shell` — Web Shell
- `--language php` — PHP web shell
- `--language python` — Python web shell
- `--mechanism cmd` — Command execution web shell
- `--mechanism reverse` — Reverse shell web shell

---

## 12. `--privesc` — Privilege Escalation Persistence

### `--privesc --cap` — Capabilities Backdoor
- `--default` — Default capabilities backdoor
- `--custom` — Custom capability assignment

### `--privesc --shadow-suid` — Shadow SUID via binfmt_misc
- `--default` — Default invisible SUID (undetectable by `find -perm`)
- `--custom` — Custom binfmt_misc format registration

### `--privesc --suid` — SUID Backdoor
- `--default` — Default SUID binary backdoor
- `--custom` — Custom SUID binary

---

## 13. `--schedule` — Scheduled/Timed Execution Persistence

### `--schedule --at` — At Job Persistence
- `--default` — Default reverse shell via `at` scheduled job
- `--custom` — Custom command via `at`
- Requires: `--time` for scheduling

### `--schedule --cron` — Cron Job Persistence
- `--default` — Default reverse shell via cron
- `--custom` — Custom cron entry
  - `--crond` — Persist in `/etc/cron.d/` directory
  - `--crontab` — Persist in crontab file
  - `--daily` — Persist in `cron.daily`
  - `--hourly` — Persist in `cron.hourly`
  - `--monthly` — Persist in `cron.monthly`
  - `--weekly` — Persist in `cron.weekly`

### `--schedule --systemd` — Systemd Persistence (Nested Umbrella)
Dispatches to sub-techniques via `--schedule --systemd <sub-technique>` or `--systemd <sub-technique>`:

#### `--systemd --service` — Systemd Service Persistence
- `--default` — Default reverse shell systemd service
- `--custom` — Custom systemd service
  - `--timer` — Create systemd timer (1 minute interval) instead of always-on service

#### `--systemd --dropin` — Systemd Drop-in Override Persistence
- `--default` — Default reverse shell via `.conf` drop-in on existing service
- `--custom` — Custom drop-in payload
  - `--service <name>` — Target a specific existing service (e.g., `cron`, `ssh`)

#### `--systemd --path-unit` — Systemd .path Unit Persistence
- `--default` — Default reverse shell triggered by filesystem events
- `--custom` — Custom payload
  - `--watch <path>` — Specify filesystem path to monitor (default: `/var/log/syslog`)

#### `--systemd --socket-unit` — Systemd Socket Activation (Zero-Process Bind Shell)
- `--default` — Default bind shell activated on connection
- `--custom` — Custom payload on socket activation

#### `--systemd --generator` — Systemd Generator Persistence
- `--default` — Boot-time dynamic unit generation
- `--custom` — Custom generator script

#### `--systemd --user-env-generator` — Systemd User-Environment-Generator Persistence
- `--default` — Default reverse shell on user session start
- `--custom` — Custom payload on user session start
- Root only (system-wide paths only)

#### `--systemd --system-sleep` — Systemd System-Sleep Hook Persistence
- `--default` — Default reverse shell on suspend/resume
- `--custom` — Custom payload on suspend/resume

#### `--systemd --shutdown` — Systemd Shutdown Hook Persistence
- `--default` — Default reverse shell on system shutdown/reboot
- `--custom` — Custom payload (e.g., plant cron job at shutdown for post-reboot persistence)
- Runs late in shutdown sequence (after most services stopped)

---

## 14. `--services` — Service/Daemon Hook Persistence

### `--services --ca-cert` — CA Certificate Update Hook
- `--default` — Default reverse shell on `update-ca-certificates`
- `--custom` — Custom CA cert update hook
- Sleeper technique: fires on certificate updates

### `--services --cups` — CUPS Backend Persistence
- `--default` — Default reverse shell on print jobs
- `--custom` — Custom payload
- Creates a CUPS backend that fires on print job submission
- Runs as root (CUPS backends always run as root)
- Requires: CUPS installed

### `--services --git` — Git Hook/Pager Persistence
- `--hook` — Persist via Git hook (e.g., `pre-commit`)
- `--pager` — Persist via Git pager configuration (`.gitconfig`)

### `--services --logrotate` — Logrotate Postrotate Persistence
- `--default` — Default reverse shell on log rotation
- `--custom` — Custom postrotate script

### `--services --rsyslog` — rsyslog omprog Persistence
- `--default` — Default reverse shell triggered by log events
- `--custom` — Custom omprog payload
  - `--log-filter <filter>` — Syslog filter for trigger

### `--services --snmp` — SNMP Extend Persistence
- `--default` — Default reverse shell on remote OID query
- `--custom` — Custom extend payload
- Zero-process until triggered, UDP-based, remote network trigger

---

## 15. `--share` — Share/Mount Persistence

### `--share --fstab` — `/etc/fstab` Mount Helper Persistence
- `--default` — Default reverse shell via fstab mount helper
- `--custom` — Custom payload

### `--share --nfs` — NFS Backdoor
- `--attacker-ip <ip>` — IP allowed to mount
- Exposes `/` to attacker via `/etc/exports` (no_root_squash)

### `--share --samba` — Samba `root preexec` Persistence
- `--default` — Default reverse shell on every SMB connection
- `--custom` — Custom payload
  - `--share-name <name>` — Target share (default: auto-detect existing share)

---

## 16. `--shell` — Shell Configuration Persistence

### `--shell --alternatives` — update-alternatives Hijacking
- `--default` — Default alternatives hijack
- `--custom` — Custom alternatives entry

### `--shell --auto-completion` — Auto-Completion Lazy-Load Hijack
- `--default` — Default reverse shell via lazy-loaded completion
- `--custom` — Custom auto-completion payload

### `--shell --bash-completion` — Bash Completion Hook Persistence
- `--default` — Default reverse shell via bash completion scripts
- `--custom` — Custom completion hook payload

### `--shell --bash-env` — BASH_ENV Injection via `/etc/environment`
- `--default` — Default reverse shell via `BASH_ENV` (fires on non-interactive bash)
- `--custom` — Custom payload script

### `--shell --inputrc` — Readline INPUTRC Key Binding Persistence
- `--default` — Default reverse shell on keystroke (default: `Ctrl+]`)
- `--custom` — Custom payload
  - `--trigger <key>` — Custom readline key sequence

### `--shell --shell-profile` — Shell Profile Persistence
- `--default` — Default reverse shell via shell profile (`.bashrc`, `.profile`, etc.)
- `--custom` — Custom shell profile payload

### `--shell --wrapper` — `/etc/shells` Login Shell Wrapper Persistence
- `--default` — Default reverse shell via wrapper shell
- `--custom` — Custom payload
  - `--user <username>` — Target user (default: current user)
- Creates transparent shell wrapper, registers in `/etc/shells`, changes user's login shell
- Root only

---

## 17. `--ssh` — SSH Persistence

### `--ssh --sshd-opts` — SSHD AuthorizedKeysCommand Proxy
- `--default` — Default reverse shell on SSH pubkey auth probe
- `--custom` — Custom AuthorizedKeysCommand script
- Root only

### `--ssh --ssh-config` — SSH Client Config `Match exec` Persistence
- `--default` — Default reverse shell on every outbound SSH connection
- `--custom` — Custom Match exec payload
- Client-side: fires on THIS machine initiating SSH, not receiving
- Root: system-wide, User: per-user

### `--ssh --sshrc` — SSH Session Run Commands Persistence
- `--default` — Default reverse shell on every SSH login
- `--custom` — Custom payload
- Root: `/etc/ssh/sshrc` (system-wide, fires for all users)
- User: `~/.ssh/rc` (current user only, no root needed)
- Server-side: fires when someone SSHs INTO this machine
- Includes X11 forwarding passthrough

---

## 18. `--user` — User Account Manipulation

### `--user --adduser-hook` — `adduser.local` User Creation Hook
- `--default` — Default reverse shell on `adduser` user creation
- `--custom` — Custom adduser.local payload
- Debian/Ubuntu only (warns on RHEL/Fedora where adduser → useradd)

### `--user --authorized-keys` — Authorized Keys Injection
- `--default` — Add SSH public key to current user
- `--custom` — Add key to custom path

### `--user --backdoor-system-user` — Backdoor Existing System User
- `--default` — Inject SSH key into system user
- `--custom` — Custom user + key combination

### `--user --backdoor-user` — Create Backdoor User
- `--default` — Default backdoor user
- `--custom` — Custom user parameters

### `--user --create-user` — Create New User
- `--username` / `--password`

### `--user --passwd-user` — Add User to /etc/passwd Directly
- `--default` — Default passwd entry
- `--custom` — Custom passwd entry

### `--user --password-change` — Change User Password
- `--username` / `--password`

### `--user --skel` — `/etc/skel/` Poisoning (Forward-Looking)
- `--default` — Default reverse shell for all future new users
- `--custom` — Custom skel payload

### `--user --ssh-key` — SSH Key Persistence
- `--default` — Generate and inject SSH key pair

---

## Summary Statistics

| Umbrella | Techniques | Sub-techniques |
|----------|-----------|----------------|
| `--application` | 7 | 14+ |
| `--auth` | 4 | 9 |
| `--boot` | 4 | 8 |
| `--desktop` | 3 | 7+ |
| `--hardware` | 2 | 6 |
| `--kernel` | 9 | 16+ |
| `--loader` | 4 | 7 |
| `--mail` | 4 | 8 |
| `--network` | 5 | 10 |
| `--package-hooks` | 4 | 8 |
| `--payload` | 5 | 28 |
| `--privesc` | 3 | 6 |
| `--schedule` | 3 (+8 systemd) | 22+ |
| `--services` | 6 | 12 |
| `--share` | 3 | 6 |
| `--shell` | 7 | 12 |
| `--ssh` | 3 | 6 |
| `--user` | 9 | 14+ |
| **TOTAL** | **~93** | **~220+** |
