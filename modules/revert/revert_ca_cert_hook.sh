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
