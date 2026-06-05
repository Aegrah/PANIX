revert_tcp_wrappers() {
	# Revert TCP wrappers persistence.
	#
	# Removes PANIX-injected spawn directives from /etc/hosts.allow
	# and kills spawned payload processes.

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	# ================================================================
	# Remove persistence artifacts
	# ================================================================

	local found=0

	# Remove spawn directive from /etc/hosts.allow
	local hosts_allow="/etc/hosts.allow"
	if [[ -f "$hosts_allow" ]] && grep -q "PANIX_TCP_WRAPPERS" "$hosts_allow" 2>/dev/null; then
		if [[ -f "${hosts_allow}.panix.bak" ]]; then
			mv "${hosts_allow}.panix.bak" "$hosts_allow"
			echo "[+] Restored $hosts_allow from backup"
		else
			sed -i '/# PANIX_TCP_WRAPPERS_START/,/# PANIX_TCP_WRAPPERS_END/d' "$hosts_allow"
			echo "[+] Removed PANIX block from $hosts_allow"
		fi
		found=1
	fi

	if [[ -f "${hosts_allow}.panix.bak" ]]; then
		rm -f "${hosts_allow}.panix.bak"
	fi

	# Remove payload script
	local payload_script="/usr/local/lib/.panix/.tcp-wrappers-payload"
	if [[ -f "$payload_script" ]]; then
		rm -f "$payload_script"
		echo "[+] Removed: $payload_script"
		found=1
	fi

	# Remove lockfile
	rm -f /tmp/.tcp-wrap.lock 2>/dev/null


	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX TCP wrappers persistence artifacts found."
	else
		echo "[+] TCP wrappers persistence reverted."
	fi

	return 0
}
