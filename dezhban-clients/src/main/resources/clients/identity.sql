-- Historical resolution must work after retirement without fetching an obsolete verifier.
SELECT ID, CLIENT_ID, CLIENT_CATEGORY, STATUS, VERSION
FROM DEZHBAN.OAUTH_CLIENT WHERE ID COLLATE BINARY = :id
