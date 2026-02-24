revert_rsyslog() {
	usage_revert_rsyslog() {
		echo "Usage: ./panix.sh --revert rsyslog"
		echo "Reverts any changes made by the setup_rsyslog module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove rsyslog.d configuration
	# ================================================================

	local rsyslog_conf="/etc/rsyslog.d/00-panix.conf"

	if [[ -f "$rsyslog_conf" ]]; then
		if grep -q "# PANIX" "$rsyslog_conf" 2>/dev/null; then
			if [[ -f "${rsyslog_conf}.panix.bak" ]]; then
				mv "${rsyslog_conf}.panix.bak" "$rsyslog_conf"
				echo "[+] Restored rsyslog config from backup: $rsyslog_conf"
			else
				rm -f "$rsyslog_conf"
				echo "[+] Removed rsyslog config: $rsyslog_conf"
			fi
			found=1
		fi
	fi

	# Clean up orphaned backup
	if [[ -f "${rsyslog_conf}.panix.bak" ]]; then
		rm -f "${rsyslog_conf}.panix.bak"
		echo "[+] Removed orphaned backup: ${rsyslog_conf}.panix.bak"
		found=1
	fi

	# Also scan for any other rsyslog.d files with PANIX markers
	if [[ -d /etc/rsyslog.d ]]; then
		for conf in /etc/rsyslog.d/*.conf; do
			[[ -f "$conf" ]] || continue
			if grep -q "# PANIX" "$conf" 2>/dev/null; then
				if [[ -f "${conf}.panix.bak" ]]; then
					mv "${conf}.panix.bak" "$conf"
					echo "[+] Restored rsyslog config from backup: $conf"
				else
					rm -f "$conf"
					echo "[+] Removed PANIX rsyslog config: $conf"
				fi
				found=1
			fi
			if [[ -f "${conf}.panix.bak" ]]; then
				rm -f "${conf}.panix.bak"
				echo "[+] Removed orphaned backup: ${conf}.panix.bak"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove the payload script
	# ================================================================

	local payload_script="/usr/local/lib/.panix/.rsyslog-omprog"

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Step 3: Clean up AppArmor exception + systemd drop-in
	# ================================================================

	local apparmor_local="/etc/apparmor.d/local/usr.sbin.rsyslogd"
	local apparmor_profile="/etc/apparmor.d/usr.sbin.rsyslogd"

	if [[ -f "$apparmor_local" ]] && grep -q "# PANIX" "$apparmor_local" 2>/dev/null; then
		sed -i '/# PANIX/d' "$apparmor_local"
		echo "[+] Removed AppArmor exception from: $apparmor_local"
		found=1

		# Reload profile
		if [[ -f "$apparmor_profile" ]] && command -v apparmor_parser &>/dev/null; then
			apparmor_parser -r "$apparmor_profile" 2>/dev/null
			echo "[+] AppArmor profile reloaded."
		fi
	fi

	# Remove systemd drop-in for NoNewPrivileges
	local dropin="/etc/systemd/system/rsyslog.service.d/panix-override.conf"
	if [[ -f "$dropin" ]]; then
		rm -f "$dropin"
		# Remove directory if empty
		rmdir /etc/systemd/system/rsyslog.service.d 2>/dev/null
		systemctl daemon-reload
		echo "[+] Removed systemd drop-in: $dropin"
		found=1
	fi

	# ================================================================
	# Step 4: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-rsyslog.lock ]]; then
		rm -f /tmp/.panix-rsyslog.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Step 5: Restart rsyslog to apply changes
	# ================================================================

	if [[ $found -gt 0 ]]; then
		if systemctl restart rsyslog &>/dev/null; then
			echo "[+] rsyslog restarted."
		elif service rsyslog restart &>/dev/null; then
			echo "[+] rsyslog restarted (via service)."
		else
			echo "[!] Warning: Could not restart rsyslog. Restart manually."
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX rsyslog persistence artifacts found."
	else
		echo "[+] rsyslog omprog persistence reverted."
	fi

	return 0
}
