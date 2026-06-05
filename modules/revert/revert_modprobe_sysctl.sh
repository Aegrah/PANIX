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
	local restore_modprobe=""

	# Determine the real modprobe path before removing artifacts
	local original_file="${panix_dir}/.modprobe-sysctl-original"
	if [[ -f "$original_file" ]]; then
		local saved_modprobe
		saved_modprobe=$(tr -d '\r\n' < "$original_file")
		if [[ -n "$saved_modprobe" && -x "$saved_modprobe" ]]; then
			restore_modprobe="$saved_modprobe"
		fi
		rm -f "$original_file"
	fi

	if [[ -z "$restore_modprobe" ]]; then
		for candidate in /sbin/modprobe /usr/sbin/modprobe /bin/modprobe; do
			if [[ -x "$candidate" ]]; then
				restore_modprobe="$candidate"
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

	if [[ -n "$restore_modprobe" && -w /proc/sys/kernel/modprobe ]]; then
		echo "$restore_modprobe" > /proc/sys/kernel/modprobe
		echo "[+] Restored kernel.modprobe to: $restore_modprobe"
		found=1
	elif [[ -n "$restore_modprobe" ]]; then
		echo "[!] Warning: Could not write /proc/sys/kernel/modprobe; run: sysctl --system"
	fi

	if command -v sysctl &>/dev/null; then
		sysctl --system &>/dev/null || sysctl -p /etc/sysctl.d/*.conf &>/dev/null || true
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
