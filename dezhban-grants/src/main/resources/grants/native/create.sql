INSERT INTO DEZHBAN.NATIVE_OAUTH_FLOW
    (ID, CREATED_AT, EXPIRES_AT, PURPOSE, CLIENT_REGISTRATION_ID, CLIENT_VERSION,
     NONCE, REQUEST_DIGEST, PROFILE_ID, POLICY_VERSION)
VALUES (:flow, :created, :expires, :purpose, :registration, :revision, :nonce, :digest, :profile, :policy)
