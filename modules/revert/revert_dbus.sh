revert_dbus() {
	usage_revert_dbus() {
		echo "Usage: ./panix.sh --revert dbus"
		echo "Reverts any changes made by the setup_dbus module (system and session bus)."
	}

	local found=0

	# ================================================================
	# Revert system bus persistence (root only)
	# ================================================================
	revert_system_dbus() {
		if ! check_root; then
			return
		fi

		local service_file="/usr/share/dbus-1/system-services/org.panix.persistence.service"
		local payload_script="/usr/local/bin/dbus-panix.sh"
		local conf_file="/etc/dbus-1/system.d/org.panix.persistence.conf"
		local need_restart=0

		# Remove the D-Bus service file.
		if [[ -f "$service_file" ]]; then
			rm -f "$service_file"
			echo "[+] Removed D-Bus system service file: $service_file"
			found=1
			need_restart=1
		fi

		# Remove the payload script.
		if [[ -f "$payload_script" ]]; then
			rm -f "$payload_script"
			echo "[+] Removed payload script: $payload_script"
			found=1
		fi

		# Remove the D-Bus configuration file.
		if [[ -f "$conf_file" ]]; then
			rm -f "$conf_file"
			echo "[+] Removed D-Bus config file: $conf_file"
			found=1
			need_restart=1
		fi

		# Restart D-Bus only if we removed system bus artifacts.
		if [[ $need_restart -eq 1 ]]; then
			echo "[*] Restarting D-Bus..."
			systemctl restart dbus
			if [[ $? -eq 0 ]]; then
				echo "[+] D-Bus restarted successfully."
			else
				echo "[-] Failed to restart D-Bus. You may need to restart it manually."
			fi
		fi
	}

	# ================================================================
	# Revert session bus persistence for a single user
	# ================================================================
	revert_session_dbus() {
		local home_dir="$1"
		local user_services_dir="${home_dir}/.local/share/dbus-1/services"
		local wrapper_script="${home_dir}/.local/share/dbus-panix-session.sh"
		local user_systemd_dir="${home_dir}/.config/systemd/user"

		# Remove PANIX-marked D-Bus shadow service files
		if [[ -d "$user_services_dir" ]]; then
			for svc_file in "${user_services_dir}"/*.service; do
				if [[ -f "$svc_file" ]] && grep -q "# PANIX" "$svc_file" 2>/dev/null; then
					rm -f "$svc_file"
					echo "[+] Removed shadow D-Bus service: $svc_file"
					found=1
				fi
			done
		fi

		# Remove PANIX-marked systemd user unit overrides
		if [[ -d "$user_systemd_dir" ]]; then
			for unit_file in "${user_systemd_dir}"/*.service; do
				if [[ -f "$unit_file" ]] && grep -q "# PANIX" "$unit_file" 2>/dev/null; then
					rm -f "$unit_file"
					echo "[+] Removed shadow systemd unit: $unit_file"
					found=1
				fi
			done
		fi

		# Remove the wrapper script
		if [[ -f "$wrapper_script" ]] && grep -q "# PANIX" "$wrapper_script" 2>/dev/null; then
			rm -f "$wrapper_script"
			echo "[+] Removed wrapper script: $wrapper_script"
			found=1
		fi
	}

	echo "[*] Reverting D-Bus persistence module..."

	# Always revert system bus artifacts (if root)
	revert_system_dbus

	# Revert session bus artifacts
	if check_root; then
		# As root, clean up for all users
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_session_dbus "$user_home"
			fi
		done
	else
		# Non-root: clean up current user only
		revert_session_dbus "$HOME"
	fi

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX D-Bus persistence artifacts found."
	else
		echo "[+] D-Bus persistence reverted."
	fi

	return 0
}
