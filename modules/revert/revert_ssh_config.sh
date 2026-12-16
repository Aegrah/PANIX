revert_ssh_config() {
	usage_revert_ssh_config() {
		echo "Usage: ./panix.sh --revert ssh-config"
		echo "Reverts any changes made by the setup_ssh_config module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove /etc/ssh/ssh_config.d/ config file
	# ================================================================

	local conf_d_file="/etc/ssh/ssh_config.d/50-network-probe.conf"
	if [[ -f "$conf_d_file" ]] && grep -q "PANIX_SSH_CONFIG" "$conf_d_file" 2>/dev/null; then
		rm -f "$conf_d_file"
		echo "[+] Removed: $conf_d_file"
		found=1
	fi

	# ================================================================
	# Step 2: Clean /etc/ssh/ssh_config
	# ================================================================

	local sys_config="/etc/ssh/ssh_config"
	if [[ -f "$sys_config" ]] && grep -q "PANIX_SSH_CONFIG_START" "$sys_config" 2>/dev/null; then
		if [[ -f "${sys_config}.panix.bak" ]]; then
			mv "${sys_config}.panix.bak" "$sys_config"
			echo "[+] Restored $sys_config from backup"
		else
			sed -i '/# PANIX_SSH_CONFIG_START/,/# PANIX_SSH_CONFIG_END/d' "$sys_config"
			# Clean up blank lines at the start of file
			sed -i '/./,$!d' "$sys_config"
			echo "[+] Removed PANIX block from $sys_config"
		fi
		found=1
	fi

	# ================================================================
	# Step 3: Clean user ~/.ssh/config files
	# ================================================================

	for user_home in /home/* /root; do
		[[ -d "$user_home" ]] || continue
		local user_config="${user_home}/.ssh/config"

		if [[ -f "$user_config" ]] && grep -q "PANIX_SSH_CONFIG_START" "$user_config" 2>/dev/null; then
			if [[ -f "${user_config}.panix.bak" ]]; then
				mv "${user_config}.panix.bak" "$user_config"
				echo "[+] Restored $user_config from backup"
			else
				sed -i '/# PANIX_SSH_CONFIG_START/,/# PANIX_SSH_CONFIG_END/d' "$user_config"
				# Clean up blank lines at the start
				sed -i '/./,$!d' "$user_config"
				# If file is now empty, remove it
				if [[ ! -s "$user_config" ]]; then
					rm -f "$user_config"
					echo "[+] Removed empty $user_config"
				else
					echo "[+] Removed PANIX block from $user_config"
				fi
			fi
			found=1
		fi
	done

	# ================================================================
	# Step 4: Remove payload scripts
	# ================================================================

	for d in /usr/local/lib/.panix /home/*/.local/lib/.panix /root/.local/lib/.panix; do
		local ps="${d}/.ssh-config-payload"
		if [[ -f "$ps" ]]; then
			rm -f "$ps"
			echo "[+] Removed: $ps"
			found=1
		fi
	done

	# ================================================================
	# Step 5: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.ssh-probe-*.lock; do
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
		echo "[-] No PANIX SSH client config persistence artifacts found."
	else
		echo "[+] SSH client config persistence reverted."
	fi

	return 0
}
