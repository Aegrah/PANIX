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
