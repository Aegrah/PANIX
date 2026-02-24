revert_inputrc() {
	usage_revert_inputrc() {
		echo "Usage: ./panix.sh --revert inputrc"
		echo "Reverts any changes made by the setup_inputrc module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove from system-wide bashrc files (root)
	# ================================================================

	if check_root; then
		for target_file in /etc/bash.bashrc /etc/bashrc; do
			if [[ -f "$target_file" ]] && grep -q "PANIX_INPUTRC" "$target_file" 2>/dev/null; then
				sed -i '/# PANIX_INPUTRC_START/,/# PANIX_INPUTRC_END/d' "$target_file"
				echo "[+] Removed readline injection from $target_file"
				found=1
			fi

			if [[ -f "${target_file}.panix.bak" ]]; then
				rm -f "${target_file}.panix.bak"
				echo "[+] Removed backup: ${target_file}.panix.bak"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove from user bashrc files
	# ================================================================

	local user_homes=()
	if check_root; then
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_bashrc="${user_home}/.bashrc"
		if [[ -f "$user_bashrc" ]] && grep -q "PANIX_INPUTRC" "$user_bashrc" 2>/dev/null; then
			sed -i '/# PANIX_INPUTRC_START/,/# PANIX_INPUTRC_END/d' "$user_bashrc"
			echo "[+] Removed readline injection from $user_bashrc"
			found=1
		fi

		if [[ -f "${user_bashrc}.panix.bak" ]]; then
			rm -f "${user_bashrc}.panix.bak"
			echo "[+] Removed backup: ${user_bashrc}.panix.bak"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.rl_hs.lock ]]; then
		rm -f /tmp/.rl_hs.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX readline/inputrc persistence artifacts found."
	else
		echo "[+] Readline INPUTRC key binding persistence reverted."
	fi

	return 0
}
