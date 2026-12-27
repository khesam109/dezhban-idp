-- Align the local mobile fixture with the dedicated banking audience before issuance.
UPDATE DEZHBAN.OAUTH_CLIENT SET RESOURCE_AUDIENCE = 'urn:dezhban:lab:banking' WHERE CLIENT_ID = 'mobile'
