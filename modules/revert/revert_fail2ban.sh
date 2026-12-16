revert_fail2ban() {
	usage_revert_fail2ban() {
		echo "Usage: ./panix.sh --revert fail2ban"
		echo "Reverts any changes made by the setup_fail2ban module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Restore injected banaction files from backup
	# ================================================================

	for action_file in /etc/fail2ban/action.d/*.conf; do
		[[ -f "$action_file" ]] || continue

		if grep -q "# PANIX" "$action_file" 2>/dev/null; then
			if [[ -f "${action_file}.panix.bak" ]]; then
				mv "${action_file}.panix.bak" "$action_file"
				echo "[+] Restored $(basename "$action_file") from backup"
			else
				# Remove the PANIX-injected line
				sed -i '/# PANIX/d' "$action_file"
				echo "[+] Removed PANIX injection from $(basename "$action_file")"
			fi
			found=1
		fi
	done

	# ================================================================
	# Step 2: Remove legacy files (from older approach)
	# ================================================================

	# Remove custom action file (if it exists from older approach)
	local legacy_action="/etc/fail2ban/action.d/notify-security.conf"
	if [[ -f "$legacy_action" ]] && grep -q "PANIX" "$legacy_action" 2>/dev/null; then
		rm -f "$legacy_action"
		echo "[+] Removed legacy action: $legacy_action"
		found=1
	fi

	# Remove jail.d override (if it exists from older approach)
	local legacy_jail="/etc/fail2ban/jail.d/00-panix.conf"
	if [[ -f "$legacy_jail" ]]; then
		if grep -q "PANIX" "$legacy_jail" 2>/dev/null; then
			rm -f "$legacy_jail"
			echo "[+] Removed legacy jail: $legacy_jail"
			found=1
		fi
	fi

	# ================================================================
	# Step 3: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.f2b-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 4: Clean up lockfiles
	# ================================================================

	if [[ -f "/tmp/.f2b-notify.lock" ]]; then
		rm -f "/tmp/.f2b-notify.lock"
		echo "[+] Removed lockfile: /tmp/.f2b-notify.lock"
		found=1
	fi

	# ================================================================
	# Step 5: Reload fail2ban if running
	# ================================================================

	if [[ $found -gt 0 ]]; then
		if command -v fail2ban-client &>/dev/null && systemctl is-active fail2ban &>/dev/null; then
			fail2ban-client reload 2>/dev/null
			echo "[+] Reloaded fail2ban to apply changes."
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX fail2ban persistence artifacts found."
	else
		echo "[+] fail2ban action persistence reverted."
	fi

	return 0
}
