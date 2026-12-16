revert_systemd_socket() {
	usage_revert_systemd_socket() {
		echo "Usage: ./panix.sh --revert systemd-socket"
		echo "Reverts any changes made by the setup_systemd_socket module."
	}

	local found=0
	local unit_prefix="dbus-org.freedesktop.network1-probe"

	# ================================================================
	# Step 1: Revert system-wide units (root)
	# ================================================================

	if check_root; then
		local system_dirs=(
			"/usr/local/lib/systemd/system"
			"/etc/systemd/system"
		)

		for unit_dir in "${system_dirs[@]}"; do
			local socket_file="${unit_dir}/${unit_prefix}.socket"
			local service_file="${unit_dir}/${unit_prefix}@.service"

			if [[ -f "$socket_file" ]] || [[ -f "$service_file" ]]; then
				# Stop and disable the socket unit
				systemctl stop "${unit_prefix}.socket" &>/dev/null
				systemctl disable "${unit_prefix}.socket" &>/dev/null
				echo "[+] Stopped and disabled ${unit_prefix}.socket"

				# Also stop any active service instances
				systemctl stop "${unit_prefix}@*.service" &>/dev/null 2>&1

				# Remove unit files
				if [[ -f "$socket_file" ]]; then
					rm -f "$socket_file"
					echo "[+] Removed socket unit: $socket_file"
				fi
				if [[ -f "$service_file" ]]; then
					rm -f "$service_file"
					echo "[+] Removed service template: $service_file"
				fi

				systemctl daemon-reload
				found=1
			fi
		done

		# Remove root handler script
		local handler_script="/usr/local/lib/.panix/.socket-handler"
		if [[ -f "$handler_script" ]]; then
			rm -f "$handler_script"
			echo "[+] Removed handler script: $handler_script"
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
		local socket_file="${user_unit_dir}/${unit_prefix}.socket"
		local service_file="${user_unit_dir}/${unit_prefix}@.service"

		if [[ -f "$socket_file" ]] || [[ -f "$service_file" ]]; then
			# Try to stop/disable (may fail if not the running user)
			if [[ "$user_home" == "$HOME" ]] || [[ "$user_home" == "/root" && $EUID -eq 0 ]]; then
				systemctl --user stop "${unit_prefix}.socket" &>/dev/null
				systemctl --user disable "${unit_prefix}.socket" &>/dev/null
				systemctl --user daemon-reload &>/dev/null
			fi

			if [[ -f "$socket_file" ]]; then
				rm -f "$socket_file"
				echo "[+] Removed user socket unit: $socket_file"
			fi
			if [[ -f "$service_file" ]]; then
				rm -f "$service_file"
				echo "[+] Removed user service template: $service_file"
			fi
			found=1
		fi

		# Remove user handler script
		local user_handler="${user_home}/.local/lib/.panix/.socket-handler"
		if [[ -f "$user_handler" ]]; then
			rm -f "$user_handler"
			echo "[+] Removed user handler script: $user_handler"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Clean up lockfile
	# ================================================================

	if [[ -f /tmp/.panix-socket.lock ]]; then
		rm -f /tmp/.panix-socket.lock
		echo "[+] Removed rate-limit lockfile."
		found=1
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd socket activation persistence artifacts found."
	else
		echo "[+] systemd socket activation persistence reverted."
	fi

	return 0
}
