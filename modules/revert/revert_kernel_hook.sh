revert_kernel_hook() {
	usage_revert_kernel_hook() {
		echo "Usage: ./panix.sh --revert kernel-hook"
		echo "Reverts any changes made by the setup_kernel_hook module."
	}

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# Step 1: Remove Debian-style postinst.d hooks
	# ================================================================

	local postinst_hook="/etc/kernel/postinst.d/zz-update-signatures"
	if [[ -f "$postinst_hook" ]]; then
		if grep -q "# PANIX" "$postinst_hook" 2>/dev/null; then
			rm -f "$postinst_hook"
			echo "[+] Removed Debian postinst hook: $postinst_hook"
			found=1
		fi
	fi

	# Also scan for any other PANIX-marked scripts in postinst.d
	if [[ -d /etc/kernel/postinst.d ]]; then
		for hook in /etc/kernel/postinst.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# Also check postrm.d (in case a future version adds removal hooks)
	if [[ -d /etc/kernel/postrm.d ]]; then
		for hook in /etc/kernel/postrm.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# ================================================================
	# Step 2: Remove RHEL-style install.d hooks
	# ================================================================

	local install_hook="/etc/kernel/install.d/99-signatures.install"
	if [[ -f "$install_hook" ]]; then
		if grep -q "# PANIX" "$install_hook" 2>/dev/null; then
			rm -f "$install_hook"
			echo "[+] Removed RHEL kernel-install hook: $install_hook"
			found=1
		fi
	fi

	# Also scan for any other PANIX-marked scripts in install.d
	if [[ -d /etc/kernel/install.d ]]; then
		for hook in /etc/kernel/install.d/*; do
			[[ -f "$hook" ]] || continue
			if grep -q "# PANIX" "$hook" 2>/dev/null; then
				rm -f "$hook"
				echo "[+] Removed PANIX kernel hook: $hook"
				found=1
			fi
		done
	fi

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No PANIX kernel hook persistence artifacts found."
	else
		echo "[+] Kernel install hook persistence reverted."
	fi

	return 0
}
