revert_fstab() {
	usage_revert_fstab() {
		echo "Usage: ./panix.sh --revert fstab"
		echo "Reverts any changes made by the setup_fstab module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove the fstab entry
	# ================================================================

	if grep -q "# PANIX" /etc/fstab 2>/dev/null; then
		# Extract the filesystem type from the PANIX fstab line before removing
		local fs_type
		fs_type=$(grep "# PANIX" /etc/fstab | grep -v "^#" | awk '{print $3}' | head -1)

		if [[ -f /etc/fstab.panix.bak ]]; then
			mv /etc/fstab.panix.bak /etc/fstab
			echo "[+] Restored /etc/fstab from backup."
		else
			# Remove PANIX lines (both the comment and the entry)
			sed -i '/# PANIX/d' /etc/fstab
			# Remove any trailing blank lines we may have left
			sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' /etc/fstab
			echo "[+] Removed PANIX entries from /etc/fstab."
		fi
		found=1

		# Unmount the tmpfs if currently mounted
		if [[ -n "$fs_type" ]]; then
			local mountpoint="/var/cache/.mount-${fs_type}"
			if mountpoint -q "$mountpoint" 2>/dev/null; then
				umount "$mountpoint" 2>/dev/null
				echo "[+] Unmounted tmpfs at: $mountpoint"
			fi
			# Also check /proc/mounts for any mount with our type
			local proc_mp
			proc_mp=$(awk -v t="$fs_type" '$3 == t {print $2}' /proc/mounts 2>/dev/null | head -1)
			if [[ -n "$proc_mp" ]]; then
				umount "$proc_mp" 2>/dev/null
				echo "[+] Unmounted: $proc_mp"
			fi
		fi
	elif [[ -f /etc/fstab.panix.bak ]]; then
		# Orphaned backup
		rm -f /etc/fstab.panix.bak
		echo "[+] Removed orphaned fstab backup."
		found=1
	fi

	# ================================================================
	# Step 2: Remove mount helper(s)
	# ================================================================
	# Scan /sbin/ and /usr/sbin/ for mount helpers containing # PANIX

	local sbin_dirs=("/sbin" "/usr/sbin")
	for dir in "${sbin_dirs[@]}"; do
		if [[ ! -d "$dir" ]]; then
			continue
		fi
		for helper in "$dir"/mount.*; do
			[[ -f "$helper" ]] || continue
			if grep -q "# PANIX" "$helper" 2>/dev/null; then
				# Extract the fs type from the helper name
				local helper_fs_type="${helper##*/mount.}"
				rm -f "$helper"
				echo "[+] Removed mount helper: $helper"
				found=1

				# Unmount and remove the corresponding mountpoint directory
				local mountpoint="/var/cache/.mount-${helper_fs_type}"
				if mountpoint -q "$mountpoint" 2>/dev/null; then
					umount "$mountpoint" 2>/dev/null
					echo "[+] Unmounted: $mountpoint"
				fi
				if [[ -d "$mountpoint" ]]; then
					rmdir "$mountpoint" 2>/dev/null && \
						echo "[+] Removed mountpoint directory: $mountpoint"
				fi
			fi
		done
	done

	# ================================================================
	# Step 3: Clean up systemd mount unit (if cached)
	# ================================================================
	# systemd-fstab-generator may have created a .mount unit.
	# A daemon-reload will clear it now that the fstab entry is gone.

	if command -v systemctl &>/dev/null; then
		systemctl daemon-reload 2>/dev/null
		echo "[*] Ran systemctl daemon-reload to clear generated mount units."
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX fstab persistence artifacts found."
	else
		echo "[+] fstab mount helper persistence reverted."
	fi

	return 0
}
