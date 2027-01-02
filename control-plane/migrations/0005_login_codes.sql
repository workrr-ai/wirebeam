ALTER TABLE magic_links ADD COLUMN code_hash TEXT;
CREATE INDEX IF NOT EXISTS idx_magic_links_email_code ON magic_links(email, code_hash);
