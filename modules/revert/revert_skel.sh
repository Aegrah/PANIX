revert_skel() {
	usage_revert_skel() {
		echo "Usage: ./panix.sh --revert skel"
		echo "Reverts any changes made by the setup_skel module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0
	local skel_dir="/etc/skel"
	local marker="PANIX_SKEL"
	local targets=(".bashrc" ".profile")

	# ================================================================
	# Step 1: Remove injected blocks from skel dotfiles
	# ================================================================

	for dotfile in "${targets[@]}"; do
		local target="${skel_dir}/${dotfile}"

		if [[ -f "$target" ]] && grep -q "$marker" "$target" 2>/dev/null; then
			# Remove the injected block between markers
			sed -i "/${marker}_START/,/${marker}_END/d" "$target"
			echo "[+] Removed payload from $target"
			found=1

			# If a backup exists and the file is now empty or only whitespace, restore it
			if [[ -f "${target}.panix.bak" ]]; then
				if [[ ! -s "$target" ]] || ! grep -qP '\S' "$target" 2>/dev/null; then
					mv "${target}.panix.bak" "$target"
					echo "[+] Restored $target from backup"
				else
					rm -f "${target}.panix.bak"
					echo "[+] Removed backup: ${target}.panix.bak"
				fi
			fi
		elif [[ -f "${target}.panix.bak" ]]; then
			rm -f "${target}.panix.bak"
			echo "[+] Removed orphaned backup: ${target}.panix.bak"
			found=1
		fi
	done

	# ================================================================
	# Step 2: Clean up lockfiles
	# ================================================================

	for lockfile in /tmp/.skel_init_*.lock; do
		if [[ -f "$lockfile" ]]; then
			rm -f "$lockfile"
			echo "[+] Removed lockfile: $lockfile"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX /etc/skel/ poisoning artifacts found."
	else
		echo "[+] /etc/skel/ poisoning persistence reverted."
	fi

	return 0
}
