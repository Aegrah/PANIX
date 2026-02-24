revert_ifupdown() {
	usage_revert_ifupdown() {
		echo "Usage: ./panix.sh --revert ifupdown"
		echo "Reverts any changes made by the setup_ifupdown module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local ifupd_dir="/etc/network/if-up.d"

	if [[ ! -d "$ifupd_dir" ]]; then
		echo "[-] $ifupd_dir does not exist. Nothing to revert."
		return 0
	fi

	# ================================================================
	# Step 1: Scan all scripts in if-up.d for PANIX artifacts
	# ================================================================

	for script in "$ifupd_dir"/*; do
		[[ -f "$script" ]] || continue

		if grep -q "# PANIX" "$script" 2>/dev/null; then
			local script_basename
			script_basename=$(basename "$script")

			# Check if a backup exists — this means we hijacked an existing script
			if [[ -f "${script}.panix.bak" ]]; then
				mv "${script}.panix.bak" "$script"
				echo "[+] Restored original script from backup: $script"
			else
				# No backup means we created this script — remove it entirely
				rm -f "$script"
				echo "[+] Removed PANIX-created script: $script"
			fi

			# Remove networkd-dispatcher symlink if it points to this script
			local routable_link="/etc/networkd-dispatcher/routable.d/${script_basename}"
			if [[ -L "$routable_link" ]]; then
				rm -f "$routable_link"
				echo "[+] Removed networkd-dispatcher symlink: $routable_link"
			fi

			found=1
		fi

		# Clean up orphaned backup files (edge case: marker was manually removed)
		if [[ -f "${script}.panix.bak" ]]; then
			rm -f "${script}.panix.bak"
			echo "[+] Removed orphaned backup: ${script}.panix.bak"
			found=1
		fi
	done

	# Also scan networkd-dispatcher routable.d for dangling symlinks to if-up.d
	local routable_dir="/etc/networkd-dispatcher/routable.d"
	if [[ -d "$routable_dir" ]]; then
		for link in "$routable_dir"/*; do
			if [[ -L "$link" ]]; then
				local link_target
				link_target=$(readlink -f "$link" 2>/dev/null)
				if [[ "$link_target" == "$ifupd_dir"/* ]] && [[ ! -e "$link_target" ]]; then
					rm -f "$link"
					echo "[+] Removed dangling networkd-dispatcher symlink: $link"
					found=1
				fi
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX ifupdown persistence artifacts found."
	else
		echo "[+] ifupdown if-up.d persistence reverted."
	fi

	return 0
}
