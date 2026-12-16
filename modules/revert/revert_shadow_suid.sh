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
