revert_tmux() {
	usage_revert_tmux() {
		echo "Usage: ./panix.sh --revert tmux"
		echo "Reverts any changes made by the setup_tmux module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove PANIX block from tmux configs
	# ================================================================

	local tmux_configs=("/etc/tmux.conf")
	local screen_configs=("/etc/screenrc")

	# Add user-level configs for all users
	while IFS=: read -r username _ uid _ _ homedir _; do
		# Skip system users (UID < 1000) except root
		if [[ $uid -ge 1000 || $uid -eq 0 ]]; then
			[[ -d "$homedir" ]] || continue
			tmux_configs+=("${homedir}/.tmux.conf")
			screen_configs+=("${homedir}/.screenrc")
		fi
	done < /etc/passwd 2>/dev/null

	# Revert tmux configs
	for conf in "${tmux_configs[@]}"; do
		if [[ -f "$conf" ]] && grep -q "PANIX_TMUX_START" "$conf" 2>/dev/null; then
			if [[ -f "${conf}.panix.bak" ]]; then
				mv "${conf}.panix.bak" "$conf"
				echo "[+] Restored $conf from backup"
			else
				sed -i '/# PANIX_TMUX_START/,/# PANIX_TMUX_END/d' "$conf"
				# Remove trailing empty lines
				sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$conf" 2>/dev/null
				echo "[+] Removed PANIX block from $conf"
			fi
			found=1
		fi
	done

	# Revert screen configs
	for conf in "${screen_configs[@]}"; do
		if [[ -f "$conf" ]] && grep -q "PANIX_SCREEN_START" "$conf" 2>/dev/null; then
			if [[ -f "${conf}.panix.bak" ]]; then
				mv "${conf}.panix.bak" "$conf"
				echo "[+] Restored $conf from backup"
			else
				sed -i '/# PANIX_SCREEN_START/,/# PANIX_SCREEN_END/d' "$conf"
				sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' "$conf" 2>/dev/null
				echo "[+] Removed PANIX block from $conf"
			fi
			found=1
		fi
	done

	# ================================================================
	# Step 2: Remove payload scripts
	# ================================================================

	# System-wide
	local payload_script="/usr/local/lib/.panix/.tmux-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# Per-user
	while IFS=: read -r username _ uid _ _ homedir _; do
		if [[ $uid -ge 1000 || $uid -eq 0 ]]; then
			local user_payload="${homedir}/.local/lib/.panix/.tmux-payload"
			if [[ -f "$user_payload" ]]; then
				rm -f "$user_payload"
				echo "[+] Removed: $user_payload"
				found=1
			fi
		fi
	done < /etc/passwd 2>/dev/null

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	for lf in /tmp/.tmux-init-*.lock; do
		if [[ -f "$lf" ]]; then
			rm -f "$lf"
			echo "[+] Removed lockfile: $lf"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX tmux/screen persistence artifacts found."
	else
		echo "[+] tmux/screen persistence reverted."
	fi

	return 0
}
