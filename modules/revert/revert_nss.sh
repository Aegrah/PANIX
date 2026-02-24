revert_nss() {
	usage_revert_nss() {
		echo "Usage: ./panix.sh --revert nss"
		echo "Reverts any changes made by the setup_nss module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local module_name="panix"
	local nsswitch="/etc/nsswitch.conf"

	# ================================================================
	# Step 1: Remove PANIX module from nsswitch.conf
	# ================================================================

	if [[ -f "$nsswitch" ]]; then
		if [[ -f "${nsswitch}.panix.bak" ]]; then
			mv "${nsswitch}.panix.bak" "$nsswitch"
			echo "[+] Restored nsswitch.conf from backup."
			found=1
		elif grep -qP "\b${module_name}\b" "$nsswitch" 2>/dev/null; then
			# Remove the module name and the PANIX marker
			sed -i "s/ ${module_name}//g; s/ # PANIX//g" "$nsswitch"
			echo "[+] Removed '${module_name}' from $nsswitch"
			found=1
		fi
	fi

	# ================================================================
	# Step 2: Remove the NSS shared library
	# ================================================================

	for lib_dir in /lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib; do
		local so_path="${lib_dir}/libnss_${module_name}.so.2"
		if [[ -f "$so_path" ]]; then
			rm -f "$so_path"
			echo "[+] Removed NSS module: $so_path"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX NSS persistence artifacts found."
	else
		echo "[+] NSS persistence reverted."
		echo "[*] Verify with: grep '^passwd:' /etc/nsswitch.conf"
	fi

	return 0
}
