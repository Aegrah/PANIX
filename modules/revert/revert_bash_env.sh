revert_bash_env() {
	usage_revert_bash_env() {
		echo "Usage: ./panix.sh --revert bash-env"
		echo "Reverts any changes made by the setup_bash_env module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove BASH_ENV from /etc/environment
	# ================================================================

	local env_file="/etc/environment"

	if [[ -f "$env_file" ]]; then
		if grep -q '\.panix.*\.bash-env-helper' "$env_file" 2>/dev/null; then
			sed -i '/\.panix.*\.bash-env-helper/d' "$env_file"
			echo "[+] Removed BASH_ENV line from $env_file"
			found=1
		fi

		# Restore backup if it exists
		if [[ -f "${env_file}.panix.bak" ]]; then
			echo "[*] Backup available: ${env_file}.panix.bak"
			echo "    (BASH_ENV line has been removed; backup retained for reference)"
		fi
	fi

	# ================================================================
	# Step 2: Remove helper and payload scripts
	# ================================================================

	local panix_dir="/usr/local/lib/.panix"

	for f in "${panix_dir}/.bash-env-helper" "${panix_dir}/.bash-env-payload"; do
		if [[ -f "$f" ]]; then
			rm -f "$f"
			echo "[+] Removed: $f"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.benv_*.lock; do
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
		echo "[-] No PANIX BASH_ENV persistence artifacts found."
	else
		echo "[+] BASH_ENV persistence reverted."
		echo "[*] Note: existing sessions retain BASH_ENV in their environment"
		echo "    until they log out and back in."
	fi

	return 0
}
