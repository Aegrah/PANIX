revert_cups() {
	# Revert CUPS persistence.
	#
	# Removes PANIX-deployed CUPS filter/backend scripts, deletes
	# the backdoor printer queue, and restarts cupsd.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove printer queue
	if command -v lpadmin &>/dev/null; then
		if lpstat -p panix-printer &>/dev/null 2>&1; then
			lpadmin -x panix-printer 2>/dev/null
			echo "[+] Removed printer queue: panix-printer"
			found=1
		fi
	fi

	# Remove backend from all known locations
	for backend_dir in /usr/lib/cups/backend /usr/libexec/cups/backend /usr/lib64/cups/backend; do
		local backend="${backend_dir}/panix-backend"
		if [[ -f "$backend" ]]; then
			rm -f "$backend"
			echo "[+] Removed backend: $backend"
			found=1
		fi
	done

	# Remove payload script
	local payload="/usr/local/lib/.panix/.cups-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.cups-backend.lock 2>/dev/null

	if [[ $found -gt 0 ]]; then
		if command -v systemctl &>/dev/null && systemctl is-active cups &>/dev/null 2>&1; then
			systemctl restart cups 2>/dev/null && echo "[+] Restarted cups"
		elif command -v service &>/dev/null; then
			service cups restart 2>/dev/null && echo "[+] Restarted cups via SysV init"
		fi
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX CUPS persistence artifacts found."
	else
		echo "[+] CUPS persistence reverted."
	fi

	return 0
}
