revert_hwcaps() {
	usage_revert_hwcaps() {
		echo "Usage: ./panix.sh --revert hwcaps"
		echo "Reverts any changes made by the setup_hwcaps module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Find and remove PANIX hwcaps artifacts
	# ================================================================

	local lib_dirs=(/lib/x86_64-linux-gnu /lib/aarch64-linux-gnu /lib64 /usr/lib64 /usr/lib /lib)

	for lib_dir in "${lib_dirs[@]}"; do
		local hwcaps_base="${lib_dir}/glibc-hwcaps"
		if [[ ! -d "$hwcaps_base" ]]; then
			continue
		fi

		for hwcaps_dir in "${hwcaps_base}"/*/; do
			if [[ ! -d "$hwcaps_dir" ]]; then
				continue
			fi

			local marker="${hwcaps_dir}.panix_marker"
			if [[ -f "$marker" ]]; then
				local target_lib=""
				local payload_so=""
				local ld_path=""

				while IFS='=' read -r key value; do
					case "$key" in
						target_lib) target_lib="$value" ;;
						payload_so) payload_so="$value" ;;
						ld_path) ld_path="$value" ;;
					esac
				done < <(grep -v '^#' "$marker")

				# Remove the shadow library
				if [[ -n "$target_lib" && -f "${hwcaps_dir}${target_lib}" ]]; then
					rm -f "${hwcaps_dir}${target_lib}"
					echo "[+] Removed shadow library: ${hwcaps_dir}${target_lib}"
					found=1
				fi

				# Remove the marker
				rm -f "$marker"
				echo "[+] Removed marker: $marker"

				# Remove the payload shared library
				if [[ -n "$payload_so" && -f "$payload_so" ]]; then
					rm -f "$payload_so"
					echo "[+] Removed payload library: $payload_so"
					found=1
				fi

				# Remove SUID bit from the dynamic linker
				if [[ -n "$ld_path" && -f "$ld_path" && -u "$ld_path" ]]; then
					chmod u-s "$ld_path"
					echo "[+] Removed SUID bit from: $ld_path"
					found=1
				fi

				# Clean up empty hwcaps level directory
				if [[ -z "$(ls -A "$hwcaps_dir" 2>/dev/null)" ]]; then
					rmdir "$hwcaps_dir" 2>/dev/null
					echo "[+] Removed empty hwcaps directory: $hwcaps_dir"
				fi
			fi
		done

		# Clean up empty glibc-hwcaps directory
		if [[ -d "$hwcaps_base" && -z "$(ls -A "$hwcaps_base" 2>/dev/null)" ]]; then
			rmdir "$hwcaps_base" 2>/dev/null
			echo "[+] Removed empty glibc-hwcaps directory: $hwcaps_base"
		fi
	done

	# ================================================================
	# Step 2: Fallback — scan for known artifacts
	# ================================================================

	for lib_dir in "${lib_dirs[@]}"; do
		local fallback_so="${lib_dir}/libpanix_hwcaps.so"
		if [[ -f "$fallback_so" ]]; then
			rm -f "$fallback_so"
			echo "[+] Removed payload library (fallback): $fallback_so"
			found=1
		fi
	done

	# Fallback: check common dynamic linker paths for stale SUID
	for ld_candidate in /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib/ld-linux-x86-64.so.2; do
		local ld_resolved
		ld_resolved=$(readlink -f "$ld_candidate" 2>/dev/null)
		if [[ -n "$ld_resolved" && -f "$ld_resolved" && -u "$ld_resolved" ]]; then
			chmod u-s "$ld_resolved"
			echo "[+] Removed SUID bit (fallback): $ld_resolved"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX glibc-hwcaps persistence artifacts found."
	else
		echo "[*] Rebuilding dynamic linker cache..."
		ldconfig 2>/dev/null
		echo "[+] glibc-hwcaps persistence reverted."
	fi

	return 0
}
