# Voice DNA API — Public Launch Readiness Checklist

This is a practical launch plan for the current **text-processing API**, not a claim of security certification or legal compliance. The repository contains the engine and API; it does **not** contain the user-facing frontend, audio transcription, an LLM integration, or a Firestore data layer.

**Current recommendation:** not ready for unrestricted public signup yet. A small invite-only beta is possible after the launch blockers below are closed, especially the real-token test, user access policy, frontend/CORS work, and abuse controls. Keep the beta small on the free hosting tier.

## Status known from this project

- [x] PR #1 merged: Firebase ID-token authentication is required on POST routes. [PR #1](https://github.com/Faaborgniels/Voice-dna-backend/pull/1)
- [x] PR #2 merged: deferred linter, provenance, and input-bound fixes. [PR #2](https://github.com/Faaborgniels/Voice-dna-backend/pull/2)
- [x] The regression/API suite passed in CI (65 tests at the time of PR #2).
- [x] Render reported a successful manual deployment of merge commit `e3a565e` (shown in the user-provided screenshot).
- [x] `GET /health` returned 200. This is a **liveness check only**; it does not prove Firebase is configured or that a signed-in request works.
- [x] The unauthenticated POST response showed “A valid Firebase sign-in is required.”
- [ ] Confirm the HTTP status for that POST was **401** (the response body alone does not show the status).
- [x] Firebase project/service-account/HMAC environment setup was reported as complete in Render. Never copy those secret values into this file, GitHub, or the frontend.
- [ ] Send a real Firebase ID token from the actual signed-in app and confirm a protected POST succeeds with 200.
- [ ] Identify and review the actual frontend source and its Netlify build settings. The backend repository has no frontend code; this review was deferred.
- [ ] Confirm the successful Render deployment was the **main production service**, and verify the dashboard’s branch/auto-deploy settings. The screenshot says this deployment was manually triggered.

### Confirmed gaps to resolve

- The API has no CORS middleware, which blocks browser calls from a separate Netlify origin until an origin allowlist is added.
- The verified Firebase user is currently accepted as `_user` but not used for per-user authorization; no request quotas or rate limiter are implemented.
- There is no whole-request-body limit. Text fields are capped at 100,000 characters, but JSON profiles and the complete request can still be large.
- Firestore rules are only a scaffold; the backend has no Firestore data layer. The actual frontend is outside this repository.

## P0 — Required before inviting real users

### 1. Authentication and who is allowed to use the API

- [ ] From the production app, sign in through Firebase Authentication and send a fresh **Firebase ID token** in `Authorization: Bearer <token>` to a protected POST route; confirm 200.
- [ ] Verify missing, invalid, expired, revoked, and wrong-project tokens are rejected with the documented status codes. Do not paste tokens into chat, URLs, logs, screenshots, or this repository.
- [ ] Decide who may create accounts. Authentication proves a caller has an account; it does not decide whether that caller is allowed to use the product.
- [ ] For an invite-only beta, enforce a server-side UID allowlist or role/custom-claim check before processing requests. For open signup, explicitly approve that policy and add usage quotas first. The current route handlers receive the verified user but do not apply per-user authorization or quotas.
- [ ] Keep the Firebase Admin service account and `VOICE_DNA_HMAC_KEY` only in Render secrets. Use least-privilege service-account permissions and document a rotation procedure.

### 2. Real frontend connection and browser security

- [ ] Find the GitHub repository and production URL for the actual frontend; record its Netlify base directory and build command. Do not guess based on a project name.
- [ ] Make the frontend sign users in with Firebase Auth, call the Firebase SDK for a fresh ID token, and attach it to **every** protected POST.
- [ ] Handle 401 (re-authenticate/refresh), 422 (fix the submitted data), 503 (temporary server/Firebase problem), and network/cold-start errors with clear user-facing messages.
- [ ] Add CORS middleware to the API with an allowlist of exact production frontend origins (and deliberate local-development origins). Allow the `Authorization` and `Content-Type` headers. Do not use `*` as a shortcut for an authenticated browser app.
- [ ] Confirm all browser/API traffic uses HTTPS. Never place Firebase service-account JSON or the server HMAC key in frontend code or Netlify public environment variables.
- [ ] Test the production frontend in a clean browser session: sign in, make one
  protected request, sign out, and confirm the frontend clears its session and
  does not send the token afterward. Client sign-out alone does not revoke an
  already-issued ID token; test server-side revocation separately.

### 3. Abuse, request size, and free-tier limits

- [ ] Add a maximum **whole HTTP request-body** size and limits on profile JSON depth/size. Text fields have a 100,000-character ceiling, but that alone does not cap the complete JSON body or a large profile.
- [ ] Add a conservative per-user request quota/rate limit and a concurrency/timeout policy. Avoid relying only on an in-memory counter; it resets on restarts and may not be shared across workers.
- [ ] Keep the first release invite-only until abuse controls are tested. A valid Firebase account currently reaches the POST routes; authentication by itself is not a rate limit.
- [ ] Test representative and maximum-sized valid requests on Render Free for latency and memory; stop if the service restarts, times out, or becomes unstable.
- [ ] Review current Render and Firebase free-tier quotas in their dashboards and set a usage-check routine. Expect cold starts and limited capacity; do not promise uptime or throughput the free plan cannot provide. Keep the launch small rather than switching to a paid tier.
- [ ] Add a post-deploy smoke check that verifies `/health` and that an unauthenticated POST is rejected. Treat this as a deployment check, not a substitute for the valid-token test.

## P1 — Required before broad public access

### 4. Privacy, consent, and product claims

- [ ] Publish a plain-language Privacy Notice and Terms before accepting public submissions. State what text is sent, why it is processed, where it goes, how long it is retained, and how users can request deletion.
- [ ] Verify the actual end-to-end data flow (including the frontend and any transcription/AI providers). The backend repository itself does not implement audio transcription, external LLM calls, or Firestore persistence; do not claim those behaviors without checking the deployed product.
- [ ] Explain that PII scrubbing and prompt-injection detection are heuristic and can miss cases. Do not promise that submitted text is fully anonymized or safe to share.
- [ ] Ask for consent before processing another person’s transcript. Start the beta with synthetic/non-sensitive examples; do not invite sensitive regulated data without a separate security and legal review.
- [ ] Describe the engine accurately: it processes text, and its style/forensic scores are experimental heuristics—not a validated identity/authorship finding, biometric voice identification, or reliable AI detector.
- [ ] Review request logs, error logs, analytics, and frontend storage to ensure they do not retain raw transcripts, ID tokens, or secrets unexpectedly. Define a deletion/support contact and incident-response steps.
- [ ] Decide whether `/docs` and `/openapi.json` should be public. They currently describe the API; they must not expose credentials or private data.

### 5. Data storage and tenant isolation

- [x] Current backend has no Firestore data layer; `firestore.rules` is a scaffold and is not deployed. Do not represent profiles or transcripts as saved in this backend.
- [ ] If persistence is added, enforce ownership on the server using verified `uid`, deploy owner-only Firestore rules, and test them with the Firebase Emulator before storing real user data.
- [ ] If the service remains stateless, confirm no proxy, frontend, analytics, or logging service is persisting data behind the scenes and document that behavior accurately.

### 6. Reliability and maintenance

- [ ] Keep CI required for pull requests and confirm the current `main` branch checks pass before release. The existing tests are valuable but do not include a live signed-in Firebase end-to-end test.
- [ ] Add tests for CORS, whole-body limits, the access policy/quota, and the response behavior for each public route.
- [ ] Add dependency/security review (for example, Dependabot and a free CI vulnerability scan); review and update dependencies deliberately rather than leaving vulnerable versions indefinitely.
- [ ] Check Render’s `main` branch and auto-deploy setting. The Blueprint specifies deploy after checks pass, but the latest deployment screenshot shows a manual trigger.
- [ ] Make a short rollback procedure: know how to redeploy the last good commit and disable signups if errors or abuse spike.
- [ ] Document support contact, known limitations, and how users report an error or request account/data deletion.

## Release sequence and go/no-go

1. **Internal test:** synthetic profiles only; close all P0 items and verify both unauthenticated 401 and valid-token 200 on the production service.
2. **Invite-only beta:** allowlisted users, conservative quotas, no sensitive data, monitor failures and free-tier usage. Pause if costs, abuse, or reliability are unclear.
3. **Broader public access:** proceed only after the frontend/CORS, privacy notice, access policy, request limits, quota controls, monitoring, and rollback steps are complete and tested.

**Do not treat a successful deploy or `/health` 200 as launch approval.** Those confirm that the service is up, not that identity, authorization, privacy, browser access, abuse protection, or capacity is ready for the public.
