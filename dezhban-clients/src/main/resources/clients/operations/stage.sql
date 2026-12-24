-- The default status is DISABLED. The first publication advances VERSION from zero to one.
INSERT INTO DEZHBAN.OAUTH_CLIENT
    (ID, CREATED_AT, CLIENT_ID, CLIENT_NAME, CLIENT_CATEGORY, ACCESS_MODE, RESOURCE_AUDIENCE,
     CLIENT_AUTH_METHOD, SECRET_HASH, SECRET_EXPIRES_AT, REQUIRE_AUTHORIZATION_CONSENT,
     AUTHORIZATION_CODE_TTL_SECONDS, ACCESS_TOKEN_TTL_SECONDS, ACCESS_TOKEN_FORMAT)
VALUES
    (:id, SYSTIMESTAMP, :clientId, :name, :category, :mode, :audience, :method, :verifier,
     :expiry, :consent, :codeSeconds, :tokenSeconds, :format)
