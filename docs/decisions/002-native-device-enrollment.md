# Native device enrollment · approved direction

**Decision.** A fresh password sign-in on Dezhban's own page is sufficient account verification to enroll a second or subsequent device. Apply the same rule to the first device. The native app never handles the password. Do not require a separate OTP, a new Mofatesh identity check or an approval from another device. This also lets a customer who has lost their first phone enroll a replacement.

This is an architecture decision. Phase 10 supplies client registration only. Nothing here enables device enrollment or a token grant.

## Customer journey

1. Complete initial Mofatesh identification and password setup in the existing journey. After successful password sign-in through the system browser, return to the first-party app. Never store the password in the app.
2. On eligible hardware, offer biometric login with an option to defer. Offer the same flow from security settings. A second phone follows its own fresh password sign-in. A session restored through single sign-on, an API access token or an existing biometric login alone cannot authorize adding a key.
3. Dezhban must bind a short-lived, single-use enrollment authorization to that password event, account, first-party registration and initiating installation. The existing proposal allows five minutes of freshness and a two-minute challenge, bounded by the remaining authorization lifetime. The future protocol must prevent interception and substitution across the browser return. A public client ID alone cannot prove app identity.
4. The operating system creates a new hardware-backed, non-exportable signing key for this account and device. A biometric prompt authorizes proof of possession of the new key. This confirms usable key custody. It adds no second account verification step. Never transmit biometric templates, private keys or a device PIN to Dezhban.
5. Dezhban verifies the enrollment proof, platform evidence, account status and transaction binding before activating the credential. Record the event and make the credential visible in security settings. Each device has its own revocable registration. There is no key transfer or recovery from a cloud backup.
6. If hardware, biometric-only key usage or the required assurance cannot be established, leave native biometric login disabled. Keep browser password authentication available. Retain the separate [WebAuthn implementation](../phases/07-walkthrough.md). A device PIN must never silently satisfy this native credential policy.

## Risk accepted and controls to design

A stolen password may let someone register a key on a device they control. A valid biometric on that phone establishes local verification of its enrolled user. It cannot establish that the person is the account owner. Hardware attestation cannot close that gap. Recommend immediate enrollment notifications over an existing verified channel, rate limits, auditable device history and a direct route to report or revoke an unfamiliar credential. Notifications must not become an enrollment approval requirement.

Android and iOS provide different evidence. Before enabling a platform, document what the server verifies independently, what the app enforces locally, and how enrollment changes, backup, reinstallation and key invalidation behave. Never claim universal remote biometric assurance. A public key signature alone is insufficient to infer biometric use.

## Revocation and phase boundaries

| Phase | Responsibility |
|---|---|
| 10 | Only FIRST_PARTY_MOBILE is a candidate for this future feature. Keep the app public. Retain Authorization Code with S256 PKCE for browser sign-in. |
| 10A | Review the database design before adding DEVICE_BOUND to the [authenticator registry](../phases/04-authenticators.md). Cover fresh enrollment evidence, challenge consumption, authentication, and local, remote and account-wide revocation. Test isolation between devices. The trusted browser handoff depends on later protocol work. |
| 11–12 | Establish the authorization server and browser code flow. Prove the initiating app owns the return transaction. A successful authentication alone grants no scopes. |
| 12A | Evaluate secure browserless OAuth integration. A proprietary extension grant requires its own review. No such grant is approved for issuance by Phase 10. |
| Token lifecycle | Track grants by authentication evidence where applicable. Invalidate affected renewal credentials and outstanding artifacts. Enforce the selected access-token revocation policy at resource servers. |

Revoke centrally even if a phone is offline. Delete the local key where possible. Retain the original registration as revoked and generate a different key for any re-enrollment. Review the current account-wide cutoff semantics before implementing targeted revocation. Revoking a single device should preserve other independent devices unless account-wide compromise is suspected. An already issued JWT may still be accepted until expiry by a resource server that only validates it locally.
