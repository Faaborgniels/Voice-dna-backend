# Voximile — Ghostwriting Engine Progress & Launch Checklist

A living tracker for building Voximile into a useful, safe, free-tier-conscious ghostwriting product. Check items off as we complete them. This is a project plan, not a security certification or legal review.

## Product goal

**Target user flow (to confirm for v1):**

1. A user signs in and creates or imports a Voice DNA profile.
2. They provide a brief or transcript and choose a writing channel.
3. Voximile produces a draft in that voice.
4. The user reviews, edits and checks the draft, then copies or exports it.

**Important current gap:** this repository contains text preprocessing, profile validation, prompt compilation and draft linting, but **no user-facing app and no model call that generates a draft**. It is a backend foundation, not yet a complete ghostwriting product. It also does not transcribe audio or store profiles in Firestore.

### Progress snapshot

| Area | Status | What that means |
|---|---|---|
| Voice-DNA text engine | ✅ Foundation built | Validation, preprocessing, redaction heuristics, prompt compilation, linting and provenance tools are present. |
| Firebase authentication | 🟡 Gate deployed; end-to-end incomplete | POST routes require a Firebase ID token. A real signed-in request returning 200 has not yet been confirmed. |
| Render deployment | 🟡 Deployed manually | Render reported merge commit `e3a565e` deployed successfully; `/health` returns 200. Confirm this was the main service and check auto-deploy. |
| Ghostwriting generation | ⬜ Not built | There is no LLM/provider integration in this backend yet. |
| User-facing product | ⬜ Not in this repository | The actual frontend/Netlify source has not been identified or reviewed; that work is deferred. |
| Public-launch safeguards | ⬜ Incomplete | CORS, account-level access policy, quotas/rate limits, whole-body limits, and privacy/operations work remain. |
| Data persistence | ⬜ Decision needed | The backend is currently stateless; Firestore rules are only a scaffold. Decide whether v1 saves anything. |

**Overall:** backend foundation is in place; Voximile is **not ready for unrestricted public signup**. Keep any early test small and invitation-only until the P0 items below are complete.

## Completed so far

- [x] PR #1 merged: Firebase ID-token authentication required on POST routes. [PR #1](https://github.com/Faaborgniels/Voice-dna-backend/pull/1)
- [x] PR #2 merged: linter threshold, adjective-triplet detection, provenance validation and input-bound follow-ups. [PR #2](https://github.com/Faaborgniels/Voice-dna-backend/pull/2)
- [x] Regression/API suite passed in CI (65 tests at the time of PR #2).
- [x] Render reported a successful manual deployment of merge commit `e3a565e` (per the screenshot shared in chat).
- [x] `GET /health` returned 200. This only means the process is alive; it does not verify Firebase configuration or signed-in access.
- [x] The unauthenticated POST response showed “A valid Firebase sign-in is required.”
- [x] Render Firebase/HMAC environment settings and service-account Secret File were reported configured. Do not copy secret values into this checklist, GitHub, or frontend code.
- [ ] Confirm the unauthenticated POST's **HTTP status** was 401; the response body alone does not show the status.
- [ ] Send a real Firebase ID token from the actual signed-in app and confirm a protected POST returns 200.
- [ ] Confirm the successful Render deploy was the main production service. The screenshot says it was triggered manually.
- [ ] Review the actual frontend repository and Netlify build settings. Deferred for another day.

## Next steps in order

### Phase 1 — Decide the first useful Voximile release

- [ ] Pick the first target user and one clear v1 use case (for example, turn a transcript/brief into one LinkedIn post in the user's voice).
- [ ] Decide whether v1 accepts typed text/transcripts only or also needs audio transcription. The current backend accepts text; it does not transcribe audio.
- [ ] Decide whether the output should be generated inside Voximile or whether v1 only prepares a prompt for the user's chosen writing tool.
- [ ] Choose a generation strategy that genuinely fits the $0 budget. Verify provider limits, data-retention terms and whether a public free tier is allowed. Do not expose any provider key in browser code. If no sustainable free generation option exists, keep v1 as prompt preparation + user-supplied generation rather than promising in-app AI writing.
- [ ] Decide whether user profiles/drafts are saved or must be re-uploaded each session. The backend currently has no persistence.

### Phase 2 — Complete the core product flow

- [ ] Find or build the frontend and record its repository, production URL, Netlify base directory and build command.
- [ ] Build the basic screens: sign-in, create/import Voice DNA, provide brief/transcript, choose channel, generate or prepare prompt, review/edit, lint, copy/export.
- [ ] Connect Firebase Authentication in the frontend. Fetch fresh Firebase ID tokens and attach `Authorization: Bearer <token>` to every protected POST.
- [ ] Add clear user-facing handling for 401 (sign-in/refresh), 422 (fix input), 503 (retry later), network errors and Render cold starts.
- [ ] Add CORS middleware to the API for the exact production frontend origin and intentional local-dev origins. Allow `Authorization` and `Content-Type`; do not use `*` as a shortcut.
- [ ] Test the flow in a clean browser: sign in, make a protected request, sign out, and ensure the frontend clears its session. Client sign-out does not revoke an already-issued ID token; test server-side revocation separately.

### Phase 3 — Close the public-use safety gates (P0)

#### Authentication and access policy

- [ ] From the **main production service**, confirm a POST with no token returns HTTP 401.
- [ ] From the real signed-in frontend, confirm a valid ID token returns 200. Also test invalid, expired, revoked and wrong-project tokens.
- [ ] Decide who may create accounts. Authentication proves identity; it does not decide whether the account is authorized to use Voximile.
- [ ] For an invite-only beta, enforce a server-side UID allowlist or role/custom-claim check. For open signup, explicitly accept that policy and add quotas before opening access. Current route handlers receive the verified user but do not apply per-user authorization or quotas.
- [ ] Keep Firebase Admin credentials and `VOICE_DNA_HMAC_KEY` in Render secrets only. Use least privilege and document key rotation. Never send a Firebase ID token in a URL or log it.

#### Abuse, limits and free-tier capacity

- [ ] Add a maximum whole-request-body size and limits on profile JSON depth/size. Text fields are capped at 100,000 characters, but the complete JSON body/profile is not currently bounded.
- [ ] Add conservative per-user quotas/rate limits and a concurrency/timeout policy. An in-memory counter alone resets on restart and may not be shared across workers.
- [ ] Keep initial access invitation-only until the abuse controls are tested; a valid Firebase user can currently reach POST routes, and authentication is not a rate limit.
- [ ] Test typical and maximum-sized valid requests on Render Free for latency and memory. Expect cold starts and limited capacity; do not promise uptime/throughput the free plan cannot provide.
- [ ] Review current Render and Firebase free-tier quotas in their dashboards. Keep the launch small and pause if usage approaches limits; this plan assumes no paid upgrades.
- [ ] Add a post-deploy smoke check for `/health` and an unauthenticated POST rejection. This does not replace the real-token test.

### Phase 4 — Privacy, data and honest product claims (P1)

- [ ] Publish a plain-language Privacy Notice and Terms before accepting public submissions. Explain what is sent, why, where it goes, retention, deletion and support contact.
- [ ] Verify the whole product's data flow, including frontend, analytics and any transcription/AI provider. The backend itself does not call an external LLM, transcribe audio or store data in Firestore.
- [ ] Decide and document retention/deletion. Check Render logs, error logs, analytics and browser storage for raw transcripts, ID tokens or secrets.
- [ ] Ask for consent before processing another person's transcript. Start with synthetic/non-sensitive examples; do not invite regulated sensitive data without separate security and legal review.
- [ ] Explain that PII redaction and prompt-injection detection are heuristics that can miss cases; never promise complete anonymization.
- [ ] Describe the engine accurately: text-based experimental style/forensic scores are not validated identity/authorship findings, biometric voice identification or reliable AI detection.
- [ ] Decide whether `/docs` and `/openapi.json` should remain public; ensure they expose no secrets or private data.

### Phase 5 — Persistence, testing and operations (P1)

- [x] The backend has no Firestore data layer; `firestore.rules` is a scaffold and is not deployed. Do not claim this backend saves profiles/drafts.
- [ ] If persistence is added, enforce ownership using the verified UID, deploy owner-only Firestore rules, and test with the Firebase Emulator before storing user data.
- [ ] Add tests for CORS, whole-body limits, the access policy/quotas and response behavior for each route.
- [ ] Add dependency/security review (for example, Dependabot plus a free CI vulnerability scan) and review updates deliberately.
- [ ] Confirm Render's Git branch is `main` and auto-deploy is enabled after checks pass. The Blueprint specifies this, but the latest deployment screenshot shows a manual trigger.
- [ ] Write a rollback procedure: redeploy the last good commit and pause signups if errors, abuse or usage spike.
- [ ] Decide how to monitor failed requests and free-tier usage without logging tokens or raw transcripts.

## Release gates

1. **Internal test:** synthetic data only; complete the signed-in 200 and unauthenticated 401 checks.
2. **Invite-only beta:** only after account access is restricted, CORS works, and request/usage limits are in place; monitor reliability and free-tier usage.
3. **Broader public release:** only after the real frontend flow, generation strategy, privacy/retention terms, access policy, quotas, monitoring and rollback are tested.

**Do not treat a successful deploy or `/health` 200 as launch approval.** They confirm the process is up, not that the complete product can safely generate drafts for public users.
