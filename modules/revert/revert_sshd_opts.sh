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
