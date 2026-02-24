revert_systemd_dropin() {
	usage_revert_systemd_dropin() {
		echo "Usage: ./panix.sh --revert systemd-dropin"
		echo "Reverts any changes made by the setup_systemd_dropin module."
	}

	local found=0

	# ================================================================
	# Step 1: Remove PANIX drop-in overrides from system services
	# ================================================================
	# System drop-ins live in /etc/systemd/system/<service>.service.d/
	# We look for .conf files containing "# PANIX".

	if check_root; then
		local system_dropin_base="/etc/systemd/system"
		local system_daemon_reload=0

		for dropin_dir in "${system_dropin_base}"/*.service.d; do
			if [[ -d "$dropin_dir" ]]; then
				for conf_file in "${dropin_dir}"/*.conf; do
					if [[ -f "$conf_file" ]] && grep -q "# PANIX" "$conf_file" 2>/dev/null; then
						rm -f "$conf_file"
						echo "[+] Removed drop-in override: $conf_file"
						found=1
						system_daemon_reload=1

						# Remove the .service.d directory if now empty
						if [[ -z "$(ls -A "$dropin_dir" 2>/dev/null)" ]]; then
							rmdir "$dropin_dir" 2>/dev/null
							echo "[+] Removed empty drop-in directory: $dropin_dir"
						fi
					fi
				done
			fi
		done

		# Remove system-level wrapper script
		local system_wrapper="/usr/local/lib/.panix-dropin.sh"
		if [[ -f "$system_wrapper" ]] && grep -q "# PANIX" "$system_wrapper" 2>/dev/null; then
			rm -f "$system_wrapper"
			echo "[+] Removed wrapper script: $system_wrapper"
			found=1
		fi

		if [[ $system_daemon_reload -eq 1 ]]; then
			systemctl daemon-reload
			echo "[+] Reloaded systemd daemon."
		fi
	fi

	# ================================================================
	# Step 2: Remove PANIX drop-in overrides from user services
	# ================================================================
	# User drop-ins live in ~/.config/systemd/user/<service>.service.d/

	revert_user_dropins() {
		local home_dir="$1"
		local user_dropin_base="${home_dir}/.config/systemd/user"
		local user_daemon_reload=0

		if [[ ! -d "$user_dropin_base" ]]; then
			# Still check for orphaned wrapper script
			local user_wrapper="${home_dir}/.local/lib/.panix-dropin.sh"
			if [[ -f "$user_wrapper" ]] && grep -q "# PANIX" "$user_wrapper" 2>/dev/null; then
				rm -f "$user_wrapper"
				echo "[+] Removed wrapper script: $user_wrapper"
				found=1
			fi
			return
		fi

		for dropin_dir in "${user_dropin_base}"/*.service.d; do
			if [[ -d "$dropin_dir" ]]; then
				for conf_file in "${dropin_dir}"/*.conf; do
					if [[ -f "$conf_file" ]] && grep -q "# PANIX" "$conf_file" 2>/dev/null; then
						rm -f "$conf_file"
						echo "[+] Removed drop-in override: $conf_file"
						found=1
						user_daemon_reload=1

						# Remove the .service.d directory if now empty
						if [[ -z "$(ls -A "$dropin_dir" 2>/dev/null)" ]]; then
							rmdir "$dropin_dir" 2>/dev/null
							echo "[+] Removed empty drop-in directory: $dropin_dir"
						fi
					fi
				done
			fi
		done

		# Remove user-level wrapper script
		local user_wrapper="${home_dir}/.local/lib/.panix-dropin.sh"
		if [[ -f "$user_wrapper" ]] && grep -q "# PANIX" "$user_wrapper" 2>/dev/null; then
			rm -f "$user_wrapper"
			echo "[+] Removed wrapper script: $user_wrapper"
			found=1
		fi

		if [[ $user_daemon_reload -eq 1 ]]; then
			# Try to reload the user daemon
			local username
			username=$(basename "$home_dir")
			if check_root; then
				# When running as root, use su to reload the user daemon
				su - "$username" -c "systemctl --user daemon-reload" 2>/dev/null
			else
				systemctl --user daemon-reload 2>/dev/null
			fi
			echo "[+] Reloaded user systemd daemon for: $home_dir"
		fi
	}

	if check_root; then
		for user_home in /home/*; do
			if [[ -d "$user_home" ]]; then
				revert_user_dropins "$user_home"
			fi
		done
		revert_user_dropins "/root"
	else
		revert_user_dropins "$HOME"
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd drop-in persistence artifacts found."
	else
		echo "[+] Systemd drop-in persistence reverted."
	fi

	return 0
}
