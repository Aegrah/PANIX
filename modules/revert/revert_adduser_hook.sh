revert_adduser_hook() {
	usage_revert_adduser_hook() {
		echo "Usage: ./panix.sh --revert adduser-hook"
		echo "Reverts any changes made by the setup_adduser_hook module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove PANIX block from adduser.local
	# ================================================================

	local hook_script="/usr/local/sbin/adduser.local"

	if [[ -f "$hook_script" ]] && grep -q "PANIX_ADDUSER_START" "$hook_script" 2>/dev/null; then
		if [[ -f "${hook_script}.panix.bak" ]]; then
			mv "${hook_script}.panix.bak" "$hook_script"
			echo "[+] Restored $hook_script from backup"
		else
			# Remove the injected block between markers
			sed -i '/# PANIX_ADDUSER_START/,/# PANIX_ADDUSER_END/d' "$hook_script"
			# Also remove the "Account provisioning" comment line before the block
			sed -i '/# Account provisioning subsystem/d' "$hook_script"

			# If file is now effectively empty (just shebang + exit 0), remove it
			local non_empty_lines
			non_empty_lines=$(grep -cvE '^\s*$|^\s*#|^exit' "$hook_script" 2>/dev/null) || non_empty_lines=0
			if [[ $non_empty_lines -eq 0 ]]; then
				rm -f "$hook_script"
				echo "[+] Removed empty $hook_script"
			else
				echo "[+] Removed PANIX block from $hook_script"
			fi
		fi
		found=1
	fi

	# ================================================================
	# Step 2: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.adduser-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.adduser-hook.lock" ]]; then
		rm -f "/tmp/.adduser-hook.lock"
		echo "[+] Removed lockfile: /tmp/.adduser-hook.lock"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX adduser hook persistence artifacts found."
	else
		echo "[+] adduser hook persistence reverted."
	fi

	return 0
}
