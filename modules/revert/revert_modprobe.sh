revert_modprobe() {
	usage_revert_modprobe() {
		echo "Usage: ./panix.sh --revert modprobe"
		echo "Reverts any changes made by the setup_modprobe module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove the modprobe.d configuration
	# ================================================================

	local modprobe_conf="/etc/modprobe.d/panix.conf"

	if [[ -f "$modprobe_conf" ]]; then
		if grep -q "# PANIX" "$modprobe_conf" 2>/dev/null; then
			if [[ -f "${modprobe_conf}.panix.bak" ]]; then
				mv "${modprobe_conf}.panix.bak" "$modprobe_conf"
				echo "[+] Restored modprobe config from backup: $modprobe_conf"
			else
				rm -f "$modprobe_conf"
				echo "[+] Removed modprobe config: $modprobe_conf"
			fi
			found=1
		fi
	fi

	if [[ -f "${modprobe_conf}.panix.bak" ]]; then
		rm -f "${modprobe_conf}.panix.bak"
		echo "[+] Removed orphaned backup: ${modprobe_conf}.panix.bak"
		found=1
	fi

	# Scan for any other modprobe.d files with PANIX markers
	if [[ -d /etc/modprobe.d ]]; then
		for conf in /etc/modprobe.d/*.conf; do
			[[ -f "$conf" ]] || continue
			if grep -q "# PANIX" "$conf" 2>/dev/null; then
				if [[ -f "${conf}.panix.bak" ]]; then
					mv "${conf}.panix.bak" "$conf"
					echo "[+] Restored modprobe config from backup: $conf"
				else
					rm -f "$conf"
					echo "[+] Removed PANIX modprobe config: $conf"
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
	# Step 2: Remove legacy artifacts (from earlier iterations)
	# ================================================================

	# modules-load.d config
	local modules_load_conf="/etc/modules-load.d/panix.conf"
	if [[ -f "$modules_load_conf" ]] && grep -q "# PANIX" "$modules_load_conf" 2>/dev/null; then
		rm -f "$modules_load_conf"
		echo "[+] Removed legacy modules-load config: $modules_load_conf"
		found=1
	fi

	# Boot trigger systemd services
	for service_file in /usr/local/lib/systemd/system/modprobe-init-*.service; do
		[[ -f "$service_file" ]] || continue
		local svc_name
		svc_name=$(basename "$service_file")
		systemctl stop "$svc_name" &>/dev/null
		systemctl disable "$svc_name" &>/dev/null
		rm -f "$service_file"
		echo "[+] Removed legacy boot trigger service: $service_file"
		found=1
	done

	if [[ $found -gt 0 ]] && command -v systemctl &>/dev/null; then
		systemctl daemon-reload &>/dev/null
	fi

	# ================================================================
	# Step 3: Remove payload scripts
	# ================================================================

	local hook_script="/usr/local/lib/.panix/.modprobe-hook"
	local payload_script="/usr/local/lib/.panix/.modprobe-payload"

	if [[ -f "$hook_script" ]]; then
		rm -f "$hook_script"
		echo "[+] Removed hook script: $hook_script"
		found=1
	fi

	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed payload script: $payload_script"
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX modprobe persistence artifacts found."
	else
		echo "[+] modprobe.d install hook persistence reverted."
	fi

	return 0
}
