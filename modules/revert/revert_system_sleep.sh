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
