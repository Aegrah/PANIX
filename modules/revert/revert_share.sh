revert_share() {
	echo "##################"
	echo "[+] Reverting share module..."
	echo "##################"
	echo ""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# FSTAB revert
	# ================================================================

	if grep -q "# PANIX" /etc/fstab 2>/dev/null; then
		local fs_type
		fs_type=$(grep "# PANIX" /etc/fstab | grep -v "^#" | awk '{print $3}' | head -1)

		if [[ -f /etc/fstab.panix.bak ]]; then
			mv /etc/fstab.panix.bak /etc/fstab
			echo "[+] Restored /etc/fstab from backup."
		else
			sed -i '/# PANIX/d' /etc/fstab
			sed -i -e :a -e '/^\n*$/{$d;N;ba' -e '}' /etc/fstab
			echo "[+] Removed PANIX entries from /etc/fstab."
		fi
		found=1

		if [[ -n "$fs_type" ]]; then
			local mountpoint="/var/cache/.mount-${fs_type}"
			if mountpoint -q "$mountpoint" 2>/dev/null; then
				umount "$mountpoint" 2>/dev/null
				echo "[+] Unmounted tmpfs at: $mountpoint"
			fi
			local proc_mp
			proc_mp=$(awk -v t="$fs_type" '$3 == t {print $2}' /proc/mounts 2>/dev/null | head -1)
			if [[ -n "$proc_mp" ]]; then
				umount "$proc_mp" 2>/dev/null
				echo "[+] Unmounted: $proc_mp"
			fi
		fi
	elif [[ -f /etc/fstab.panix.bak ]]; then
		rm -f /etc/fstab.panix.bak
		echo "[+] Removed orphaned fstab backup."
		found=1
	fi

	# Remove mount helpers
	local sbin_dirs=("/sbin" "/usr/sbin")
	for dir in "${sbin_dirs[@]}"; do
		[[ -d "$dir" ]] || continue
		for helper in "$dir"/mount.*; do
			[[ -f "$helper" ]] || continue
			if grep -q "# PANIX" "$helper" 2>/dev/null; then
				local helper_fs_type="${helper##*/mount.}"
				rm -f "$helper"
				echo "[+] Removed mount helper: $helper"
				found=1
				local mountpoint="/var/cache/.mount-${helper_fs_type}"
				if mountpoint -q "$mountpoint" 2>/dev/null; then
					umount "$mountpoint" 2>/dev/null
					echo "[+] Unmounted: $mountpoint"
				fi
				if [[ -d "$mountpoint" ]]; then
					rmdir "$mountpoint" 2>/dev/null && echo "[+] Removed mountpoint: $mountpoint"
				fi
			fi
		done
	done

	if command -v systemctl &>/dev/null; then
		systemctl daemon-reload 2>/dev/null
	fi

	# ================================================================
	# NFS revert
	# ================================================================

	local exports_file="/etc/exports"
	if grep -q "PANIX_NFS" "$exports_file" 2>/dev/null; then
		sed -i '/# PANIX_NFS_START/,/# PANIX_NFS_END/d' "$exports_file"
		echo "[+] Removed NFS backdoor export from $exports_file"

		if command -v exportfs &>/dev/null; then
			exportfs -ra 2>/dev/null
			echo "[+] Reloaded NFS exports."
		fi
		found=1
	fi

	if [[ -f "${exports_file}.panix.bak" ]]; then
		rm -f "${exports_file}.panix.bak"
	fi

	# ================================================================
	# SAMBA revert
	# ================================================================

	for smb_conf in /etc/samba/smb.conf /etc/smb.conf; do
		[[ -f "$smb_conf" ]] || continue

		if grep -q "PANIX_SAMBA" "$smb_conf" 2>/dev/null; then
			sed -i '/# PANIX_SAMBA_START/,/# PANIX_SAMBA_END/d' "$smb_conf"
			echo "[+] Removed Samba persistence from $smb_conf"

			# Reload Samba
			for svc in smbd smb samba; do
				if systemctl is-active "$svc" &>/dev/null 2>&1; then
					systemctl reload "$svc" 2>/dev/null || systemctl restart "$svc" 2>/dev/null
					echo "[+] Reloaded Samba service ($svc)."
					break
				fi
			done
			found=1
		fi

		if [[ -f "${smb_conf}.panix.bak" ]]; then
			rm -f "${smb_conf}.panix.bak"
		fi
	done

	# Remove Samba payload
	if [[ -f "/usr/local/lib/.panix/.samba-payload" ]]; then
		rm -f "/usr/local/lib/.panix/.samba-payload"
		echo "[+] Removed /usr/local/lib/.panix/.samba-payload"
		found=1
	fi

	rm -f /tmp/.samba-preexec.lock 2>/dev/null

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No share persistence artifacts found."
	else
		echo "[+] Share persistence reverted."
	fi

	echo ""
}
