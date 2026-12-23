-- Passwords used to be stored as plain text. Mark them for the delegating password encoder, at
-- startup WebGoat replaces every {noop} password with a bcrypt hash.
UPDATE CONTAINER.web_goat_user SET password = '{noop}' || password WHERE password IS NOT NULL;
