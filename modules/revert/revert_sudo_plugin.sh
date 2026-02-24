revert_sudo_plugin() {
	usage_revert_sudo_plugin() {
		echo "Usage: ./panix.sh --revert sudo-plugin"
		echo "Reverts any changes made by the setup_sudo_plugin module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove plugin registration from /etc/sudo.conf
	# ================================================================

	local sudo_conf="/etc/sudo.conf"

	if [[ -f "$sudo_conf" ]]; then
		if grep -q "panix_audit" "$sudo_conf" 2>/dev/null; then
			if [[ -f "${sudo_conf}.panix.bak" ]]; then
				mv "${sudo_conf}.panix.bak" "$sudo_conf"
				echo "[+] Restored $sudo_conf from backup."
			else
				sed -i '/panix_audit/d' "$sudo_conf"
				echo "[+] Removed plugin line from $sudo_conf"
			fi
			found=1
		fi

		# Remove backup if it still exists
		if [[ -f "${sudo_conf}.panix.bak" ]]; then
			rm -f "${sudo_conf}.panix.bak"
			echo "[+] Removed backup: ${sudo_conf}.panix.bak"
		fi
	fi

	# ================================================================
	# Step 2: Remove the plugin shared library
	# ================================================================

	for plugin_dir in /usr/libexec/sudo /usr/lib/sudo /usr/lib64/sudo /usr/local/libexec/sudo; do
		local plugin_so="${plugin_dir}/sudoers_audit.so"
		if [[ -f "$plugin_so" ]]; then
			rm -f "$plugin_so"
			echo "[+] Removed plugin: $plugin_so"
			found=1
		fi

		# Remove harvest log
		local harvest_log="${plugin_dir}/.audit.log"
		if [[ -f "$harvest_log" ]]; then
			rm -f "$harvest_log"
			echo "[+] Removed harvest log: $harvest_log"
			found=1
		fi
	done

	# ================================================================
	# Step 3: Remove SUID from common target binaries
	# ================================================================
	# We don't know which binary was targeted, so check the common ones.

	for bin in find dash env; do
		local bin_path
		bin_path=$(command -v "$bin" 2>/dev/null)
		if [[ -n "$bin_path" ]]; then
			bin_path=$(readlink -f "$bin_path")
			if [[ -u "$bin_path" ]]; then
				chmod u-s "$bin_path"
				echo "[+] Removed SUID from: $bin_path"
				found=1
			fi
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX sudo plugin persistence artifacts found."
	else
		echo "[+] Sudo plugin persistence reverted."
	fi

	return 0
}
