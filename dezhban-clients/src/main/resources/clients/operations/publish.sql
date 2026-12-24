-- Take the parent row lock and check the reviewed revision before touching any child collection.
UPDATE DEZHBAN.OAUTH_CLIENT
SET STATUS = 'ACTIVE', MODIFIED_AT = SYSTIMESTAMP, VERSION = VERSION + 1,
    CLIENT_NAME = :name, SECRET_HASH = :verifier, SECRET_EXPIRES_AT = :expiry,
    REQUIRE_AUTHORIZATION_CONSENT = :consent, AUTHORIZATION_CODE_TTL_SECONDS = :codeSeconds,
    ACCESS_TOKEN_TTL_SECONDS = :tokenSeconds, ACCESS_TOKEN_FORMAT = :format
WHERE ID = :id AND VERSION = :version AND STATUS <> 'RETIRED'
  AND CLIENT_ID COLLATE BINARY = :clientId AND CLIENT_CATEGORY = :category
  AND ACCESS_MODE = :mode AND RESOURCE_AUDIENCE COLLATE BINARY = :audience AND CLIENT_AUTH_METHOD = :method
