revert_ld_audit() {
	usage_revert_ld_audit() {
		echo "Usage: ./panix.sh --revert ld-audit"
		echo "Reverts any changes made by the setup_ld_audit module."
	}

	local found=0
	local marker="# PANIX_LD_AUDIT"

	# ================================================================
	# Step 1: Remove LD_AUDIT from /etc/environment (root)
	# ================================================================

	if [[ -f /etc/environment ]]; then
		if grep -q 'LD_AUDIT=.*panix' /etc/environment 2>/dev/null; then
			sed -i '/^LD_AUDIT=.*panix/d' /etc/environment
			echo "[+] Removed LD_AUDIT from /etc/environment"
			found=1
		fi

		# Restore backup if it exists and current file is now empty/minimal
		if [[ -f /etc/environment.panix.bak ]]; then
			# Only restore if the backup is different
			if ! diff -q /etc/environment /etc/environment.panix.bak &>/dev/null; then
				echo "[*] Backup available at /etc/environment.panix.bak"
			fi
		fi
	fi

	# ================================================================
	# Step 2: Remove /etc/profile.d/panix_ld_audit.sh
	# ================================================================

	if [[ -f /etc/profile.d/panix_ld_audit.sh ]]; then
		rm -f /etc/profile.d/panix_ld_audit.sh
		echo "[+] Removed /etc/profile.d/panix_ld_audit.sh"
		found=1
	fi

	# ================================================================
	# Step 2b: Remove from /etc/bash.bashrc
	# ================================================================

	if [[ -f /etc/bash.bashrc ]] && grep -q "$marker" /etc/bash.bashrc 2>/dev/null; then
		sed -i "/${marker}/d" /etc/bash.bashrc
		echo "[+] Removed LD_AUDIT from /etc/bash.bashrc"
		found=1
	fi

	# ================================================================
	# Step 3: Remove LD_AUDIT from user shell profiles (non-root)
	# ================================================================

	# Clean up for all users in /home
	for user_home in /home/*; do
		if [[ ! -d "$user_home" ]]; then
			continue
		fi
		for profile in "${user_home}/.bashrc" "${user_home}/.profile" "${user_home}/.zshrc"; do
			if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
				sed -i "/${marker}/d" "$profile"
				echo "[+] Removed LD_AUDIT from $profile"
				found=1
			fi
		done
	done

	# Clean up for root
	for profile in /root/.bashrc /root/.profile /root/.zshrc; do
		if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
			sed -i "/${marker}/d" "$profile"
			echo "[+] Removed LD_AUDIT from $profile"
			found=1
		fi
	done

	# Clean up for current user (if running as non-root)
	if [[ -n "$HOME" ]]; then
		for profile in "${HOME}/.bashrc" "${HOME}/.profile" "${HOME}/.zshrc"; do
			if [[ -f "$profile" ]] && grep -q "$marker" "$profile" 2>/dev/null; then
				sed -i "/${marker}/d" "$profile"
				echo "[+] Removed LD_AUDIT from $profile"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 4: Remove the shared library
	# ================================================================

	local so_name="panix_ld_audit.so"
	local search_dirs=(/usr/local/lib /usr/lib /lib /usr/lib64 /lib64)

	# Also check user-local paths
	for user_home in /home/*; do
		if [[ -d "${user_home}/.local/lib" ]]; then
			search_dirs+=("${user_home}/.local/lib")
		fi
	done
	if [[ -d "$HOME/.local/lib" ]]; then
		search_dirs+=("$HOME/.local/lib")
	fi

	for dir in "${search_dirs[@]}"; do
		local so_path="${dir}/${so_name}"
		if [[ -f "$so_path" ]]; then
			rm -f "$so_path"
			echo "[+] Removed shared library: $so_path"
			found=1
		fi
	done

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX LD_AUDIT artifacts found."
	else
		echo "[+] LD_AUDIT file-hiding rootkit reverted."
	fi

	return 0
}
