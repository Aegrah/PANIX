revert_systemd_path() {
	usage_revert_systemd_path() {
		echo "Usage: ./panix.sh --revert systemd-path"
		echo "Reverts any changes made by the setup_systemd_path module."
	}

	local found=0
	local unit_prefix="dbus-org.freedesktop.path-monitor"

	# ================================================================
	# Step 1: Revert system-wide units (root)
	# ================================================================

	if check_root; then
		local system_dirs=(
			"/usr/local/lib/systemd/system"
			"/etc/systemd/system"
		)

		for unit_dir in "${system_dirs[@]}"; do
			local path_file="${unit_dir}/${unit_prefix}.path"
			local service_file="${unit_dir}/${unit_prefix}.service"

			if [[ -f "$path_file" ]] || [[ -f "$service_file" ]]; then
				# Stop and disable the path unit
				systemctl stop "${unit_prefix}.path" &>/dev/null
				systemctl disable "${unit_prefix}.path" &>/dev/null
				echo "[+] Stopped and disabled ${unit_prefix}.path"

				# Remove unit files
				if [[ -f "$path_file" ]]; then
					rm -f "$path_file"
					echo "[+] Removed path unit: $path_file"
				fi
				if [[ -f "$service_file" ]]; then
					rm -f "$service_file"
					echo "[+] Removed service unit: $service_file"
				fi

				systemctl daemon-reload
				found=1
			fi
		done

		# Remove root payload script
		local payload_script="/usr/local/lib/.panix/.path-monitor"
		if [[ -f "$payload_script" ]]; then
			rm -f "$payload_script"
			echo "[+] Removed payload script: $payload_script"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Revert user-scope units (current user or all users)
	# ================================================================

	local user_homes=()
	if check_root; then
		# Root: clean up all user homes
		for user_home in /home/*; do
			[[ -d "$user_home" ]] && user_homes+=("$user_home")
		done
		# Also check root's own home
		user_homes+=("/root")
	else
		user_homes+=("$HOME")
	fi

	for user_home in "${user_homes[@]}"; do
		local user_unit_dir="${user_home}/.config/systemd/user"
		local path_file="${user_unit_dir}/${unit_prefix}.path"
		local service_file="${user_unit_dir}/${unit_prefix}.service"

		if [[ -f "$path_file" ]] || [[ -f "$service_file" ]]; then
			# Try to stop/disable (may fail if not the running user)
			if [[ "$user_home" == "$HOME" ]] || [[ "$user_home" == "/root" && $EUID -eq 0 ]]; then
				systemctl --user stop "${unit_prefix}.path" &>/dev/null
				systemctl --user disable "${unit_prefix}.path" &>/dev/null
				systemctl --user daemon-reload &>/dev/null
			fi

			if [[ -f "$path_file" ]]; then
				rm -f "$path_file"
				echo "[+] Removed user path unit: $path_file"
			fi
			if [[ -f "$service_file" ]]; then
				rm -f "$service_file"
				echo "[+] Removed user service unit: $service_file"
			fi
			found=1
		fi

		# Remove user payload script
		local user_payload="${user_home}/.local/lib/.panix/.path-monitor"
		if [[ -f "$user_payload" ]]; then
			rm -f "$user_payload"
			echo "[+] Removed user payload script: $user_payload"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-path-monitor.lock ]]; then
		rm -f /tmp/.panix-path-monitor.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd .path persistence artifacts found."
	else
		echo "[+] systemd .path unit persistence reverted."
	fi

	return 0
}
