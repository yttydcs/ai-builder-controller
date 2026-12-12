UPDATE aib_cp_users u
SET is_site_admin = true
FROM aib_cp_bootstrap b
WHERE u.id = b.user_id AND NOT u.is_site_admin;
