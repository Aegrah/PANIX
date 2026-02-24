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
