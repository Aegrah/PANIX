revert_mail() {
	echo "##################"
	echo "[+] Reverting mail module..."
	echo "##################"
	echo ""

	local found=0

	# ================================================================
	# ALIAS revert
	# ================================================================

	local aliases_file=""
	for af in /etc/aliases /etc/mail/aliases; do
		if [[ -f "$af" ]]; then
			aliases_file="$af"
			break
		fi
	done

	if [[ -n "$aliases_file" ]]; then
		# Remove PANIX_MAIL_ALIAS block
		if grep -q "PANIX_MAIL_ALIAS_START" "$aliases_file" 2>/dev/null; then
			sed -i '/# PANIX_MAIL_ALIAS_START/,/# PANIX_MAIL_ALIAS_END/d' "$aliases_file"
			echo "[+] Removed PANIX alias block from $aliases_file"
			found=1

			# Restore original alias if it was commented out
			if grep -q "^# PANIX_ORIGINAL:" "$aliases_file"; then
				sed -i 's/^# PANIX_ORIGINAL: //' "$aliases_file"
				echo "[+] Restored original alias line in $aliases_file"
			fi
		fi

		# Remove PANIX_CONTENT_FILTER block
		if grep -q "PANIX_CONTENT_FILTER_START" "$aliases_file" 2>/dev/null; then
			sed -i '/# PANIX_CONTENT_FILTER_START/,/# PANIX_CONTENT_FILTER_END/d' "$aliases_file"
			echo "[+] Removed content-filter alias from $aliases_file"
			found=1
		fi

		if [[ $found -eq 1 ]]; then
			if command -v newaliases &>/dev/null; then
				newaliases 2>/dev/null
				echo "[+] Rebuilt aliases database."
			elif command -v postalias &>/dev/null; then
				postalias "$aliases_file" 2>/dev/null
				echo "[+] Rebuilt aliases database."
			fi
		fi
	fi

	# ================================================================
	# CONTENT-FILTER revert (Postfix always_bcc)
	# ================================================================

	if command -v postconf &>/dev/null; then
		local current_bcc
		current_bcc=$(postconf -h always_bcc 2>/dev/null)
		if [[ "$current_bcc" == "panix-health-monitor" ]]; then
			local postfix_dir
			postfix_dir=$(postconf -h config_directory 2>/dev/null || echo "/etc/postfix")
			local orig_bcc_file="${postfix_dir}/.panix-always-bcc-orig"

			if [[ -f "$orig_bcc_file" ]]; then
				local orig_bcc
				orig_bcc=$(cat "$orig_bcc_file")
				postconf -e "always_bcc = ${orig_bcc}"
				echo "[+] Restored always_bcc to: ${orig_bcc}"
				rm -f "$orig_bcc_file"
			else
				postconf -e "always_bcc ="
				echo "[+] Cleared always_bcc in Postfix."
			fi

			if systemctl is-active postfix &>/dev/null; then
				postfix reload 2>/dev/null
				echo "[+] Reloaded Postfix."
			fi
			found=1
		fi
	fi

	# ================================================================
	# FORWARD revert
	# ================================================================

	for user_home in /root /home/*; do
		[[ -d "$user_home" ]] || continue
		local forward_file="${user_home}/.forward"

		if grep -q "PANIX_MAIL_FORWARD_START" "$forward_file" 2>/dev/null; then
			sed -i '/# PANIX_MAIL_FORWARD_START/,/# PANIX_MAIL_FORWARD_END/d' "$forward_file"
			echo "[+] Removed PANIX block from $forward_file"

			# If file is now empty (or whitespace only), remove it
			if [[ ! -s "$forward_file" ]] || ! grep -qvE '^\s*$' "$forward_file" 2>/dev/null; then
				rm -f "$forward_file"
				echo "[+] Removed empty $forward_file"
			fi

			found=1
		fi

		# Restore backup if it exists
		if [[ -f "${forward_file}.panix.bak" ]]; then
			rm -f "${forward_file}.panix.bak"
		fi
	done

	# ================================================================
	# PROCMAILRC revert
	# ================================================================

	for user_home in /root /home/*; do
		[[ -d "$user_home" ]] || continue
		local procmailrc="${user_home}/.procmailrc"

		if grep -q "PANIX_PROCMAIL_START" "$procmailrc" 2>/dev/null; then
			sed -i '/# PANIX_PROCMAIL_START/,/# PANIX_PROCMAIL_END/d' "$procmailrc"
			echo "[+] Removed PANIX block from $procmailrc"

			# If file is now empty, remove it
			if [[ ! -s "$procmailrc" ]] || ! grep -qvE '^\s*$' "$procmailrc" 2>/dev/null; then
				rm -f "$procmailrc"
				echo "[+] Removed empty $procmailrc"
			fi

			found=1
		fi

		if [[ -f "${procmailrc}.panix.bak" ]]; then
			rm -f "${procmailrc}.panix.bak"
		fi
	done

	# ================================================================
	# Remove payload scripts
	# ================================================================

	for pl in \
		/usr/local/lib/.panix/.mail-alias-payload \
		/usr/local/lib/.panix/.mta-content-filter-payload \
		/usr/local/lib/.panix/.mail-forward-payload \
		/usr/local/lib/.panix/.procmail-payload; do
		if [[ -f "$pl" ]]; then
			rm -f "$pl"
			echo "[+] Removed $pl"
			found=1
		fi
	done

	# Also check user-level payload dirs
	for user_home in /root /home/*; do
		[[ -d "$user_home" ]] || continue
		for pl in \
			"${user_home}/.local/lib/.panix/.mail-forward-payload" \
			"${user_home}/.local/lib/.panix/.procmail-payload"; do
			if [[ -f "$pl" ]]; then
				rm -f "$pl"
				echo "[+] Removed $pl"
				found=1
			fi
		done
	done

	# Remove lock files
	rm -f /tmp/.mail-alias.lock /tmp/.mta-cf.lock /tmp/.mail-forward-*.lock /tmp/.procmail-*.lock 2>/dev/null

	if [[ $found -eq 0 ]]; then
		echo "[-] No mail persistence artifacts found."
	fi

	echo ""
}
