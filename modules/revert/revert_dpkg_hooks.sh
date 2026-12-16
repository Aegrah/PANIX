revert_dpkg_hooks() {
	# Revert dpkg/APT hooks persistence.
	#
	# Removes PANIX-deployed APT post-invoke hooks from /etc/apt/apt.conf.d/,
	# dpkg post-invoke hooks, and associated payload scripts.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove APT hook
	local apt_hook="/etc/apt/apt.conf.d/99panix-telemetry"
	if [[ -f "$apt_hook" ]]; then
		rm -f "$apt_hook"
		echo "[+] Removed APT hook: $apt_hook"
		found=1
	fi

	# Remove payload script
	local payload="/usr/local/lib/.panix/.dpkg-hook-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.dpkg-hook.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX dpkg hook persistence artifacts found."
	else
		echo "[+] dpkg hook persistence reverted."
	fi

	return 0
}
