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
	echo "  --gdb                  GDB .gdbinit persistence (developer-targeted, fires on gdb use)"
	echo "  --less                 Less pager persistence (lessfilter)"
	echo "  --mail                 Mail persistence (forward/procmailrc — no root needed)"
	echo "  --malicious-container  Docker container with host escape (requires docker group permissions)"
	echo "  --python-pth           Python .pth file persistence (pth/sitecustomize/usercustomize)"
	echo "  --reverse-shell        Reverse shell persistence (supports multiple LOLBins)"
	echo "  --shell-profile        Shell profile persistence"
	echo "  --skel                 /etc/skel/ poisoning (forward-looking, new user persistence)"
	echo "  --ssh-key              SSH key persistence"
	echo "  --ssh-config           SSH client config persistence (fires on every outbound SSH)"
	echo "  --sshrc                SSH session run commands persistence (root/user)"
	echo "  --systemd              Systemd service persistence"
	echo "  --systemd-dropin       Systemd .conf drop-in override persistence"
	echo "  --tmux                 tmux/screen config persistence (fires on session start)"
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
	echo "  --adduser-hook         adduser.local hook persistence (fires on user creation, Debian/Ubuntu)"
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
	echo "  --fail2ban             fail2ban action persistence (attack-triggered, self-sustaining)"
	echo "  --fstab                fstab mount helper persistence (boot-time execution)"
	echo "  --generator            Generator persistence"
	echo "  --git                  Git hook/pager persistence"
	echo "  --gdb                  GDB .gdbinit persistence (developer-targeted, fires on gdb use)"
	echo "  --grub                 GRUB bootloader persistence"
	echo "  --hwcaps               glibc-hwcaps shared library hijacking (no LD_PRELOAD, no config)"
	echo "  --ifupdown             ifupdown if-up.d hook script persistence"
	echo "  --initd                SysV Init (init.d) persistence"
	echo "  --kernel-hook          Kernel install hook persistence (fires on kernel updates)"
	echo "  --inputrc              Readline INPUTRC key binding persistence (keystroke-triggered)"
	echo "  --initramfs            Initramfs persistence"
	echo "  --inetd                inetd/xinetd super-server persistence (legacy, per-connection handler)"
	echo "  --ld-audit             LD_AUDIT file-hiding rootkit (educational technique showcase)"
	echo "  --ld-preload           LD_PRELOAD backdoor persistence"
	echo "  --less                 Less pager persistence (lessfilter/lesspipe)"
	echo "  --lkm                  Loadable Kernel Module (LKM) persistence"
	echo "  --logrotate            Logrotate postrotate persistence"
	echo "  --mail                 Mail persistence (alias/forward/content-filter/procmailrc)"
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
	echo "  --share                Share/mount persistence (fstab/nfs/samba)"
	echo "  --shell-profile        Shell profile persistence"
	echo "  --skel                 /etc/skel/ poisoning (forward-looking, new user persistence)"
	echo "  --snmp                 SNMP extend persistence (remote network trigger, zero process)"
	echo "  --ssh-key              SSH key persistence"
	echo "  --ssh-config           SSH client config persistence (Match exec, lateral-movement trigger)"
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
	echo "  --tmux                 tmux/screen config persistence (fires on session start)"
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
		revert_adduser_hook
		revert_backdoor_user
		revert_backdoor_system_user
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
		revert_fail2ban
		revert_fstab
		revert_generator
		revert_gdb
		revert_git
		revert_grub
		revert_hwcaps
		revert_ifupdown
		revert_inetd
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
		revert_mail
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
		revert_share
		revert_shell_profile
		revert_skel
		revert_snmp
		revert_ssh_key
		revert_ssh_config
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
		revert_tmux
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

