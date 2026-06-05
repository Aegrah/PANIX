revert_inetd() {
	echo "##################"
	echo "[+] Reverting inetd module..."
	echo "##################"
	echo ""

	if ! check_root; then
		echo "Error: This function can only be run as root."
		return 1
	fi

	local found=0

	# ================================================================
	# xinetd revert
	# ================================================================

	local xinetd_conf="/etc/xinetd.d/panix-svc"
	if [[ -f "$xinetd_conf" ]]; then
		rm -f "$xinetd_conf"
		echo "[+] Removed $xinetd_conf"
		found=1

		# Restart xinetd
		if systemctl is-active xinetd &>/dev/null; then
			systemctl restart xinetd 2>/dev/null
			echo "[+] Restarted xinetd."
		elif service xinetd status &>/dev/null 2>&1; then
			service xinetd restart 2>/dev/null
		fi
	fi

	# ================================================================
	# inetd revert
	# ================================================================

	local inetd_conf="/etc/inetd.conf"
	if grep -q "PANIX_INETD" "$inetd_conf" 2>/dev/null; then
		sed -i '/# PANIX_INETD_START/,/# PANIX_INETD_END/d' "$inetd_conf"
		echo "[+] Removed PANIX entries from $inetd_conf"
		found=1

		# Restart inetd
		for svc in inetd openbsd-inetd; do
			if systemctl is-active "$svc" &>/dev/null; then
				systemctl restart "$svc" 2>/dev/null
				echo "[+] Restarted $svc."
				break
			fi
		done
	fi

	if [[ -f "${inetd_conf}.panix.bak" ]]; then
		rm -f "${inetd_conf}.panix.bak"
	fi

	# ================================================================
	# /etc/services cleanup
	# ================================================================

	if grep -q "# PANIX" /etc/services 2>/dev/null; then
		sed -i '/# PANIX/d' /etc/services
		echo "[+] Removed PANIX entry from /etc/services"
		found=1
	fi

	# ================================================================
	# Handler script
	# ================================================================

	if [[ -f "/usr/local/lib/.panix/.inetd-handler" ]]; then
		rm -f "/usr/local/lib/.panix/.inetd-handler"
		echo "[+] Removed /usr/local/lib/.panix/.inetd-handler"
		found=1
	fi

	rm -f /tmp/.inetd-handler.lock 2>/dev/null

	# ================================================================
	# Summary
	# ================================================================

	if [[ $found -eq 0 ]]; then
		echo "[-] No inetd/xinetd persistence artifacts found."
	else
		echo "[+] inetd/xinetd persistence reverted."
	fi

	echo ""
}
