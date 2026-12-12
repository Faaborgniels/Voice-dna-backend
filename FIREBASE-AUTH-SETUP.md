# Firebase Authentication + Firestore rules

This service requires a **Firebase ID token** on every POST route. Root and health
routes stay public. Tokens are verified server-side with `check_revoked=True` and
the dependency **fails closed**: no token, a bad token, or a misconfigured server
all deny access.

## 1. Configure the Render service

Do this on the Render service that runs the API — never in the client app.

1. Create a service-account JSON for the Firebase project the app signs into.
   Grant only the Firebase Authentication permissions required for user lookup
   (revocation checks). Do **not** use a project-owner credential.
2. Add it to Render as a **Secret File** (`/etc/secrets/firebase-admin.json`).
3. Set these environment variables on the Render service:

   | Variable | Value |
   | --- | --- |
   | `FIREBASE_PROJECT_ID` | e.g. `gen-lang-client-0391617156` |
   | `FIREBASE_SERVICE_ACCOUNT_FILE` | `/etc/secrets/firebase-admin.json` |
   | `VOICE_DNA_HMAC_KEY` | long random secret (see below) |

   Alternatively set `FIREBASE_SERVICE_ACCOUNT_JSON` to the full JSON string if
   your secret manager injects secrets inline instead of as a file.

4. `VOICE_DNA_HMAC_KEY` is what makes coreference pseudonyms unlinkable across
   documents. If it is unset, `CoreferencePIIScrubber` falls back to a key
   derived from *profile data*, which is not secret. Always set it in production.

## 2. Deploy order matters

Auth is hard-enforced, so a deploy before the secret exists returns **503** on
every POST. Configure Render first, then deploy.

```bash
# 1. push, then wait for CI to pass
git push origin <branch>

# 2. set the env vars + Secret File in the Render dashboard

# 3. verify the deployed service
curl -s https://<service>.onrender.com/health
#   -> {"status":"ok","engineVersion":"3.0.0","authRequired":true}

curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  https://<service>.onrender.com/api/v3/validate \
  -H 'Content-Type: application/json' -d '{"dna":{}}'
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

`firestore.rules` is included but **not deployed** — the backend does not use
Firestore yet. It is a deny-by-default scaffold encoding the contract the data
layer must follow when it is added:

- every document carries `ownerUid`; reads are owner-only
- raw transcripts are never client-readable (they are un-scrubbed PII)
- profiles, drafts and audit entries are written by the Admin SDK only
- authentication is not authorization: a valid token does not grant access to
  another tenant's document

Deploy with `firebase deploy --only firestore:rules` once a data layer exists,
and add tests with the Firebase emulator first.

## Explicitly out of scope

ID-token verification answers *who is calling*. It does **not** provide:

- per-user quotas or rate limiting (add before public launch)
- Firestore row-level isolation (see the staged rules)
- secret rotation tooling (`reset_firebase_app_cache()` is the hook)
