# Firebase Authentication, App Check, and Firestore access

The v3 API requires a **Firebase ID token** and **Firebase App Check token** on
every POST route. `/api/v3/health` is public. Tokens are verified server-side
with `check_revoked=True`; workspace ownership is checked against Firestore by
default. Missing credentials or failed verification deny the request.

## 1. Configure the Render service

Do this on the Render service that runs the API — never in the client app.

1. Create a service-account JSON for the Firebase project the app signs into.
   Grant only the permissions needed to verify Firebase ID tokens, verify App
   Check tokens, and read the backend's Firestore client grants and voice
   profiles. Do **not** use a project-owner credential.
2. Add it to Render as a **Secret File** (`/etc/secrets/firebase-admin.json`).
3. Set these environment variables on the Render service:

   | Variable | Value |
   | --- | --- |
   | `FIREBASE_PROJECT_ID` | e.g. `gen-lang-client-0391617156` |
   | `GOOGLE_APPLICATION_CREDENTIALS` | `/etc/secrets/firebase-admin.json` |
   | `FIRESTORE_DATABASE_ID` | Optional; defaults to the app database |

## 2. Deploy order matters

Authentication and Firestore ownership checks are enabled by default. Configure
the secret file and environment variables before testing authenticated routes.

```bash
# 1. push the branch, then open a pull request and wait for CI to pass
git push origin <branch>

# 2. set the env vars + Secret File in the Render dashboard

# 3. verify the deployed service
curl -s https://<service>.onrender.com/api/v3/health
#   -> status "ok" when the engine and schema are loaded

curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  https://<service>.onrender.com/api/v3/validate-profile \
  -H 'Content-Type: application/json' -d '{}'
#   -> 401   (no token)
```

Then repeat with a real user's ID token and confirm `200`.

## 3. Configure the app

Sign the user in with Firebase Authentication, then send **the Firebase ID
token** (not a Google OAuth access token) on each request:

```text
Authorization: Bearer <Firebase ID token>
```

ID tokens expire after an hour. Fetch a fresh one per call; never persist or log it.

## 4. Response codes

| Code | Meaning | What the client should do |
| --- | --- | --- |
| 401 | Missing, invalid, expired or revoked token | Refresh the token, re-authenticate |
| 503 | Server auth is misconfigured or Firebase is down | Retry later; **do not** discard the credential |
| 422 | Body failed validation (bad channel, oversized text, invalid profile) | Fix the request |

## 5. Firestore rules (staged)

`firestore.rules` is included but **not deployed**. The backend reads
server-managed grants and voice-profile records using the Admin SDK, which
bypasses Firestore Security Rules:

- every document carries `ownerUid`; reads are owner-only
- raw transcripts are never client-readable (they are un-scrubbed PII)
- profiles, drafts and audit entries are written by the Admin SDK only
- authentication is not authorization: a valid token does not grant access to
  another tenant's document

Before deploying rules, validate them with the Firebase emulator and confirm
they match the app's intended direct-client access.

## Explicitly out of scope

ID-token verification answers *who is calling*. It does **not** provide:

- per-user quotas or rate limiting (add before public launch)
- automated secret rotation
