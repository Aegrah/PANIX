revert_modprobe_sysctl() {
	# Revert kernel.modprobe sysctl persistence.
	#
	# Restores the original kernel.modprobe sysctl path, removes
	# the PANIX wrapper script and sysctl.d config, and reverts to
	# the real modprobe binary.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0
	local panix_dir="/usr/local/lib/.panix"

	# Restore original modprobe path
	local original_file="${panix_dir}/.modprobe-sysctl-original"
	if [[ -f "$original_file" ]]; then
		local original_modprobe
		original_modprobe=$(cat "$original_file")
		if [[ -x "$original_modprobe" ]]; then
			echo "$original_modprobe" > /proc/sys/kernel/modprobe
			echo "[+] Restored kernel.modprobe to: $original_modprobe"
			found=1
		fi
		rm -f "$original_file"
	else
		# Try to restore to default
		for candidate in /sbin/modprobe /usr/sbin/modprobe /bin/modprobe; do
			if [[ -x "$candidate" ]]; then
				echo "$candidate" > /proc/sys/kernel/modprobe
				echo "[+] Restored kernel.modprobe to default: $candidate"
				found=1
				break
			fi
		done
	fi

	# Remove sysctl persistence
	local sysctl_conf="/etc/sysctl.d/99-panix-modprobe.conf"
	if [[ -f "$sysctl_conf" ]]; then
		rm -f "$sysctl_conf"
		echo "[+] Removed: $sysctl_conf"
		found=1
	fi

	# Remove wrapper and payload
	local wrapper="${panix_dir}/.modprobe-wrapper"
	if [[ -f "$wrapper" ]]; then
		rm -f "$wrapper"
		echo "[+] Removed: $wrapper"
		found=1
	fi

	local payload="${panix_dir}/.modprobe-sysctl-payload"
	if [[ -f "$payload" ]]; then
		rm -f "$payload"
		echo "[+] Removed: $payload"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.modprobe-sysctl.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX modprobe sysctl persistence artifacts found."
	else
		echo "[+] Modprobe sysctl persistence reverted."
	fi

	return 0
}
