revert_acpi() {
	# Revert ACPI event handler persistence.
	#
	# Removes PANIX-deployed event definitions from /etc/acpi/events/,
	# handler scripts from /etc/acpi/, and payload scripts. Restarts
	# acpid to apply changes.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove event definitions
	for evt in /etc/acpi/events/panix-power /etc/acpi/events/panix-any; do
		if [[ -f "$evt" ]]; then
			rm -f "$evt"
			echo "[+] Removed event definition: $evt"
			found=1
		fi
	done

	# Remove handler script
	local handler="/etc/acpi/panix-handler.sh"
	if [[ -f "$handler" ]]; then
		rm -f "$handler"
		echo "[+] Removed handler: $handler"
		found=1
	fi

	# Remove payload script
	local payload="/usr/local/lib/.panix/.acpi-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.acpi-handler.lock 2>/dev/null

	# Restart acpid
	if [[ $found -gt 0 ]] && systemctl is-active acpid &>/dev/null 2>&1; then
		systemctl restart acpid 2>/dev/null
		echo "[+] Restarted acpid"
	fi


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX ACPI persistence artifacts found."
	else
		echo "[+] ACPI persistence reverted."
	fi

	return 0
}
