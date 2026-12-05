# Firebase Authentication setup

This branch adds Firebase ID-token verification to the Voice DNA API. Every POST endpoint requires a valid Firebase ID token in the `Authorization: Bearer …` header. The root and health-check GET routes remain public and return only service status. Revoked tokens are rejected.

## Configure the Render service

Do this on the Render service that runs this API, not in the Android app:

1. Create or download a service-account JSON for the Firebase project used by the app. Grant only the Firebase Authentication permissions needed by the Admin SDK, including user lookup for revocation checks. Do not use a project-owner credential.
2. In Render, add the JSON as a **Secret File**. Do not commit it to GitHub or paste it into chat, Google AI Studio client-side code, or the Android app.
3. Add these environment variables to the Render service:
   - `FIREBASE_PROJECT_ID=gen-lang-client-0391617156`
   - `FIREBASE_SERVICE_ACCOUNT_FILE=/etc/secrets/firebase-admin.json` (replace the path with the exact path Render assigns to the Secret File)
4. Deploy this branch to a non-production/preview service first, if available. Confirm the protected POST routes return `401` without a token and work with a valid signed-in user's Firebase ID token. If server configuration is missing, the API fails closed with `503`.

The project ID and secret-file path are configuration, not credentials. The JSON file contents are the secret.

## Configure the app

The app should sign the user in with Firebase Authentication (Google sign-in is fine), retrieve that user's **Firebase ID token**, and attach it to each API request:

```text
Authorization: Bearer <Firebase ID token>
```

Do not send a Google OAuth access token in place of the Firebase ID token. Do not put a shared backend password or service-account key in the app. ID tokens are short-lived; request a current token from Firebase Auth when making a call, and do not log or persist it yourself.

If the app's generated code cannot safely attach this header, put the API call in a trusted server-side layer rather than embedding a reusable secret in the client. A public Render URL is not a secret.

## Secret placement

| Value | Where it belongs |
| --- | --- |
| Render API base URL, Firebase project ID, Android package ID | App configuration; these are public identifiers |
| Firebase service-account JSON | Render Secret File only |
| Gemini API key, if the backend calls Gemini | Backend secret storage (Render), never the shipped app |
| Firebase ID token | Retrieved for the signed-in user at runtime and sent over HTTPS in the Authorization header; never hard-coded |

## Important release notes

- Do not merge or deploy this branch to the live service until Render has the Firebase secret configured and the app sends Firebase ID tokens. Otherwise, authenticated API calls will fail with `503` (missing server configuration) or `401` (no/invalid token).
- This verifies the caller's Firebase identity. If the product later stores user data, add per-user authorization and data isolation; authentication alone does not provide tenant-level access control or usage limits.
- Add quotas/rate limits and monitoring before broad public launch to manage abuse and cost.

References: [Verify Firebase ID tokens](https://firebase.google.com/docs/auth/admin/verify-id-tokens), [Firebase Admin SDK setup](https://firebase.google.com/docs/admin/setup), [Firebase Google sign-in for Android](https://firebase.google.com/docs/auth/android/google-signin), [Render Secret Files](https://render.com/docs/configure-environment-variables).
