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
