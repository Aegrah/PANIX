revert_systemd_shutdown() {
	# Revert systemd-shutdown persistence.
	#
	# Removes the PANIX shutdown hook script from system-shutdown directories.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove shutdown hook from all known locations
	for shutdown_dir in /usr/lib/systemd/system-shutdown /lib/systemd/system-shutdown; do
		local hook="${shutdown_dir}/panix-shutdown.sh"
		if [[ -f "$hook" ]]; then
			rm -f "$hook"
			echo "[+] Removed: $hook"
			found=1
		fi
	done


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX systemd-shutdown persistence artifacts found."
	else
		echo "[+] systemd-shutdown persistence reverted."
	fi

	return 0
}
