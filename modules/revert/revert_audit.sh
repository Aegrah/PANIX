revert_audit() {
	usage_revert_audit() {
		echo "Usage: ./panix.sh --revert audit"
		echo "Reverts any changes made by the setup_audit module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove audit plugin configuration
	# ================================================================

	local plugin_dirs=("/etc/audit/plugins.d" "/etc/audisp/plugins.d")

	for dir in "${plugin_dirs[@]}"; do
		local plugin_conf="${dir}/panix-af_unix.conf"
		if [[ -f "$plugin_conf" ]]; then
			rm -f "$plugin_conf"
			echo "[+] Removed plugin config: $plugin_conf"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Remove payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.audit-plugin"

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Remove AppArmor exception
	# ================================================================

	local apparmor_local="/etc/apparmor.d/local/usr.sbin.auditd"
	local apparmor_profile="/etc/apparmor.d/usr.sbin.auditd"

	if [[ -f "$apparmor_local" ]] && grep -q "# PANIX" "$apparmor_local" 2>/dev/null; then
		sed -i '/# PANIX/d' "$apparmor_local"
		echo "[+] Removed AppArmor exception from $apparmor_local"
		found=1

		# Reload AppArmor profile
		if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
			if apparmor_parser -r "$apparmor_profile" 2>/dev/null; then
				echo "[+] Reloaded auditd AppArmor profile."
			fi
		fi
	fi

	# ================================================================
	# Step 4: Remove lockfile
	# ================================================================

	if [[ -f "/tmp/.panix-audit.lock" ]]; then
		rm -f "/tmp/.panix-audit.lock"
		echo "[+] Removed lockfile: /tmp/.panix-audit.lock"
		found=1
	fi

	# ================================================================
	# Step 5: Restart auditd to unload plugin
	# ================================================================

	if [[ $found -gt 0 ]]; then
		if service auditd restart &>/dev/null 2>&1; then
			echo "[+] auditd restarted."
		elif systemctl restart auditd &>/dev/null 2>&1; then
			echo "[+] auditd restarted via systemctl."
		else
			local auditd_pid
			auditd_pid=$(pidof auditd 2>/dev/null)
			if [[ -n "$auditd_pid" ]]; then
				kill -HUP "$auditd_pid" 2>/dev/null
				echo "[+] Sent SIGHUP to auditd."
			fi
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX auditd plugin artifacts found."
	else
		echo "[+] auditd plugin persistence reverted."
	fi

	return 0
}
