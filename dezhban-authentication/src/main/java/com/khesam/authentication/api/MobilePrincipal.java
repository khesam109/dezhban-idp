package com.khesam.authentication.api;

/** Only these proofs are eligible for mobile account endpoints. */
public sealed interface MobilePrincipal extends BrowserPrincipal permits PasswordPrincipal, WebAuthnPrincipal {}
