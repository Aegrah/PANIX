revert_user_env_generator() {
	usage_revert_user_env_generator() {
		echo "Usage: ./panix.sh --revert user-env-generator"
		echo "Reverts any changes made by the setup_user_env_generator module."
	}

	local found=0
	local gen_name="90-systemd-environment-setup"

	# ================================================================
	# Step 1: Remove from system-wide directories
	# ================================================================
	#
	# User-environment-generators only live in system-wide paths:
	#   /usr/lib/systemd/user-environment-generators/
	#   /etc/systemd/user-environment-generators/
	#   /run/systemd/user-environment-generators/

	local gen_dirs=(
		"/usr/lib/systemd/user-environment-generators"
		"/etc/systemd/user-environment-generators"
		"/run/systemd/user-environment-generators"
	)

	for gen_dir in "${gen_dirs[@]}"; do
		if [[ ! -d "$gen_dir" ]]; then
			continue
		fi

		# Check for our specific generator
		local gen_file="${gen_dir}/${gen_name}"
		if [[ -f "$gen_file" ]]; then
			if grep -q "# PANIX" "$gen_file" 2>/dev/null; then
				rm -f "$gen_file"
				echo "[+] Removed generator: $gen_file"
				found=1
			fi
		fi

		# Scan for any other PANIX-marked generators
		for g in "$gen_dir"/*; do
			[[ -f "$g" ]] || continue
			if grep -q "# PANIX" "$g" 2>/dev/null; then
				rm -f "$g"
				echo "[+] Removed PANIX generator: $g"
				found=1
			fi
		done
	done

	# ================================================================
	# Step 2: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.env_gen_*.lock; do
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
		echo "[-] No PANIX user-environment-generator persistence artifacts found."
	else
		echo "[+] User-environment-generator persistence reverted."
	fi

	return 0
}
