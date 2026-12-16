# Only source modules dynamically if the script is executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
	MODULES_DIR="$(dirname "${BASH_SOURCE[0]}")/modules"
	for module in "$MODULES_DIR"/*.sh; do
		if [[ -f $module ]]; then
			# shellcheck source=/dev/null
			source "$module"
		fi
	done
	for module in "$MODULES_DIR"/revert/*.sh; do
		if [[ -f $module ]]; then
			# shellcheck source=/dev/null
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
			--adduser-hook )
				shift
				setup_adduser_hook "$@"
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
		--fail2ban )
			shift
			setup_fail2ban "$@"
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
			--gdb )
				shift
				setup_gdb "$@"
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
			--inetd )
				shift
				setup_inetd "$@"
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
			--mail )
				shift
				setup_mail "$@"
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
			--snmp )
				shift
				setup_snmp "$@"
				exit
				;;
			--shadow-suid )
				shift
				setup_shadow_suid "$@"
				exit
				;;
			--share )
				shift
				setup_share "$@"
				exit
				;;
			--ssh-key )
				shift
				setup_ssh_key "$@"
				exit
				;;
			--ssh-config )
				shift
				setup_ssh_config "$@"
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
		--tmux )
			shift
			setup_tmux "$@"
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
					echo "Modules: all, acpi, adduser-hook, alternatives, at, audit, auto-completion, authorized-keys, backdoor-system-user, backdoor-user, bash-completion, bash-env, bind-shell, ca-cert, cap, core-pattern, create-user, cron, cups, dbus, dhcp, dpkg-hooks, ebpf, fail2ban, fstab, generator, gdb, git, graphical-session, grub, hwcaps, ifupdown, initd, initramfs, inputrc, inetd, kernel-hook, ld-audit, ld-preload, less, lkm, logrotate, mail, malicious-container, malicious-package, modprobe, modprobe-sysctl, motd, needrestart, network-manager, nss, package-manager, pam, passwd-user, password-change, polkit, python-pth, rc-local, reverse-shell, rootkit, rsyslog, shadow-suid, share, shell-profile, skel, snmp, ssh-config, ssh-key, sshd-opts, sshrc, sudo-plugin, sudoers, suid, system-binary, system-sleep, systemd, systemd-dropin, systemd-path, systemd-shutdown, systemd-socket, tcp-wrappers, tmux, tmpfiles, udev, user-env-generator, vim-plugin, web-shell, xdg"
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
