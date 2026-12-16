revert_gdb() {
	echo "##################"
	echo "[+] Reverting gdb module..."
	echo "##################"
	echo ""

	local found=0

	# ================================================================
	# System-wide gdbinit.d drop-in
	# ================================================================

	local gdbinit_dropin="/etc/gdb/gdbinit.d/panix-helpers.gdb"
	if [[ -f "$gdbinit_dropin" ]]; then
		rm -f "$gdbinit_dropin"
		echo "[+] Removed $gdbinit_dropin"
		found=1
	fi

	# ================================================================
	# System-wide /etc/gdb/gdbinit (append mode)
	# ================================================================

	local sys_gdbinit="/etc/gdb/gdbinit"
	if grep -q "PANIX_GDB_START" "$sys_gdbinit" 2>/dev/null; then
		sed -i '/# PANIX_GDB_START/,/# PANIX_GDB_END/d' "$sys_gdbinit"
		echo "[+] Removed PANIX block from $sys_gdbinit"
		found=1

		if [[ -f "${sys_gdbinit}.panix.bak" ]]; then
			rm -f "${sys_gdbinit}.panix.bak"
		fi
	fi

	# ================================================================
	# User-level ~/.gdbinit
	# ================================================================

	for user_home in /root /home/*; do
		[[ -d "$user_home" ]] || continue
		local gdbinit="${user_home}/.gdbinit"

		if grep -q "PANIX_GDB_START" "$gdbinit" 2>/dev/null; then
			sed -i '/# PANIX_GDB_START/,/# PANIX_GDB_END/d' "$gdbinit"
			echo "[+] Removed PANIX block from $gdbinit"

			# If file is now empty, remove it
			if [[ ! -s "$gdbinit" ]] || ! grep -qvE '^\s*$' "$gdbinit" 2>/dev/null; then
				rm -f "$gdbinit"
				echo "[+] Removed empty $gdbinit"
			fi

			found=1
		fi

		if [[ -f "${gdbinit}.panix.bak" ]]; then
			rm -f "${gdbinit}.panix.bak"
		fi
	done

	# ================================================================
	# Payload scripts
	# ================================================================

	if [[ -f "/usr/local/lib/.panix/.gdb-payload" ]]; then
		rm -f "/usr/local/lib/.panix/.gdb-payload"
		echo "[+] Removed /usr/local/lib/.panix/.gdb-payload"
		found=1
	fi

	for user_home in /root /home/*; do
		[[ -d "$user_home" ]] || continue
		local pl="${user_home}/.local/lib/.panix/.gdb-payload"
		if [[ -f "$pl" ]]; then
			rm -f "$pl"
			echo "[+] Removed $pl"
			found=1
		fi
	done

	rm -f /tmp/.gdb-init-*.lock 2>/dev/null

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No GDB persistence artifacts found."
	else
		echo "[+] GDB persistence reverted."
	fi

	echo ""
}
