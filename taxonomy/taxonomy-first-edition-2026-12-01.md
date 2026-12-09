# Authorization Failure Modes: A Taxonomy for Agent Authorization Systems

## 授权失效模式分类法 · 首版（First Edition）

**Version:** First Edition, 2026-12-01
**Project:** S-01 Authorization Verification Layer （授权验证层）
**Author:** Jiahui Miao (VERTCITY LLC)
**Status:** First edition for public deposit (Zenodo) and repository publication. This document names and defines failure modes; it is a review vocabulary, not a conformance suite.

---

## 1. Introduction

### 1.1 Purpose

Agent authorization systems fail in recurring, nameable ways. When a delegation is exercised beyond its grant, when an approval cannot be evidenced, when a revocation never reaches the verifier, the post-mortem usually describes the event in ad-hoc language, and the next design repeats it. This taxonomy fixes ten names — each with a definition, a decision criterion a reviewer can apply mechanically, and at least one instance anchor in a published specification or in byte-level test evidence — so that design reviews, draft comments, and test work can point at the same failure with the same word.

The taxonomy is the naming layer of the S-01 authorization-verification work. Its companion evidence layer is the WIMSE HTTP Signature test-vector line: the vector set (v4, DOI 10.5281/zenodo.24203971) and the personal Internet-Draft draft-miao-wimse-http-signature-test-vectors-00, which supply byte-level, reproducible instances for the classes that the WIMSE profile exhibits (notably Classes 3 and 7 below). The taxonomy itself is profile-neutral: its instance anchors are drawn from six specification sources, not from one working group.

### 1.2 Corpus

Instance anchors are drawn from the following reviewed corpus. Every anchor cites a document and a section; short verbatim quotations are given where the source text is on file.

| Short name | Document |
|---|---|
| OSAP | draft-zeng-osap-capability-tokens-00, *OSAP: Capability Tokens for AI Agent Delegation* |
| AA | draft-ganesan-agent-authenticator-00, *Agent Authenticator* |
| DNS-Link | draft-shankarlingam-oauth-agent-dns-link-03, *OAuth Agent DNS Link* |
| Poppy | draft-hood-agentproto-poppy-over-agtp-00, *Poppy over AGTP* (mapping draft) |
| RAR | draft-craig-oauth-rar-payment-mandates-00, *RAR Payment Mandates* |
| CLC | draft-wei-capability-language-core-02, *Capability Language Core (CLC)* |
| Vectors | draft-miao-wimse-http-signature-test-vectors-00 and the v4 vector set (WIMSE HTTP Signature profile) |

Three of the ten classes were first isolated by contrasting two corpus designs that solve the same problem with opposite hardness (e.g., Poppy §7 against AA §5.1 for Class 2). Counter-designs — places where a corpus document *prevents* a class — are cited as such; a class is defined by its failure, and a counter-design anchor shows the failure is avoidable, not that it occurred there.

### 1.3 How a class is stated

Each class below gives: (i) a **definition** — the failure in one or two sentences; (ii) a **criterion** — the test a reviewer applies to a specification or implementation to decide whether the class is present; (iii) **instance anchors** — document + section, with short quotations. Where an anchor's evidentiary status is not fully verified, it is marked [待核] (pending verification) rather than silently upgraded.

---

## 2. Class 1 — Scope Transgression （范围越界）

**Definition.** A child grant, or an action actually exercised under it, falls outside the boundary declared by its parent grant.

**Criterion.** Apply a hop-by-hop containment test along the delegation chain: if the subset relation between a child grant and its parent fails at any hop — actions, resources, expiry, or any quantitative dimension the parent constrains — the class is present.

**Instance anchors.**

- **CLC §13 (containment relation; positioned in §13.9.2).** CLC folds a delegation containment relation into the core document precisely to decide this question: "Contains(parent, child) decides whether a child grant stays inside a parent's declared boundary — the single question a delegation chain asks at every hop."
- **OSAP §4.1.** Ten attenuation conditions (actions ⊆ parent, resources ⊆ parent, expiry not later, max_uses not increased, rate not widened, budget not increased per dimension, depth = parent + 1, consent receipt still covering, can_delegate true) are all-or-nothing: "If any condition fails, the CA MUST reject the request with CAPABILITY_ATTENUATION_INVALID. The CA MUST NOT issue a child token with a warning or a partial scope."
- **AA §6.4 (supporting).** A child mandate MUST be a subset of its parent's RPs, actions, and expiry, and MUST NOT lower the parent's minimum assurance level — the same containment shape at coarser granularity.

## 3. Class 2 — Missing Approval Evidence （批准证据缺失）

**Definition.** A decision rests on the claim that approval was given, but no verifiable approval artifact — signed or witnessed by the approver — exists.

**Criterion.** If the approval value in the protocol is a self-statement by the party being authorized (or by its agent), with no signature, countersignature, or issuer record binding the approver to the approved terms, the class is present. The object of the test is the approval *event's* provability, not the action's scope (see the boundary ruling in §12.1).

**Instance anchors.**

- **Poppy §7.** The mapping draft states the gap in its own words: Poppy approvals over AGTP are signed by the Personal Agent and countersigned in the Company's record, but "It is no proof that the User approved, and a user approver value remains the Personal Agent's statement."
- **AA §5.1 (counter-design).** The Mandate is a JWT over which the human approver's WebAuthn assertion countersigns SHA-256(mandate), binding the approver to the agent key fingerprint, the relying-party list, and the authorization details — approval as a verifiable artifact.
- **RAR, single_payment (counter-design, a different solution).** The single-payment authorization is issued by the institution, never self-constructed by the agent, and bound by a JCS digest: the approval-evidence problem is solved by issuer issuance plus tamper-evident digest rather than by approver countersignature.

## 4. Class 3 — Validity-Window Failure （时效窗失效）

**Definition.** An artifact is accepted outside its validity window, or the window's boundary semantics are ambiguous in a way that stretches the effective window (exclusive-vs-inclusive expiry, rounding, undeclared clock tolerance).

**Criterion.** Acceptance at any instant outside the declared window — including one second past expiry — establishes the class; so does an undeclared tolerance parameter that lengthens the window in practice.

**Instance anchors.**

- **Vectors N-09 / N-09b (I-D -00 §5.9, §5.10).** N-09b is a contrast case on a single message: at verification time T0+300 the expected outcome is ACCEPT, at T0+301 it is REJECT, with every other decision stage invariant, isolating the signature validity window. The requirement under test: "Recipients MUST reject signatures that fall outside their validity time window." Together with N-09 (far outside the window), N-09b "brackets the right edge of the closed interval [created, expires] and catches implementations that treat expires as exclusive or round it to a coarser granularity."
- **DNS-Link §8.2.1 (window-adjacent).** Clock tolerance is named as a window-stretching parameter in the revocation setting: "The revocation delay is a property of the receiver's configuration, not of the token alone," and tolerance values add directly to the effective delay.

## 5. Class 4 — Revocation Non-Delivery （撤销不达）

**Definition.** A revocation decision exists, but no propagation path with a stated time bound carries it to the verifiers who must act on it.

**Criterion.** If the specification or profile contains no statement bounding the time between revocation and verifier-side effect — no formula, no freshness interval, no execution-time re-check — the class is present, regardless of how strong the revocation *trigger* is.

**Instance anchors.**

- **AA §6.5.** Revocation is event-push: the AA is an SSF receiver, and "a CAEP session-revoked or credential-change event from the IdP destroys the matching keys." The trigger is strong and immediate at the AA, but the draft states no bound for relying-party-side effect — push delivery to the AA is not a bound for the RP.
- **Poppy §5.** The OAuth revocation endpoint is carried unchanged and unmapped: sign-in, token, refresh, and revocation [RFC7009] "run between the User, a browser or device, and the Company's authorization server. They are unchanged and stay on HTTPS... This document maps no part of them." No propagation bound to AGTP verifiers is stated; in the revocation typology this is the endpoint-type, unbounded case.
- **WIMSE workload-credential profile (as reviewed).** The profile provides neither a bounded-pull nor an event-push revocation story for workload credentials; validity is carried by short credential lifetimes alone, which is Class 3 territory, not a revocation path.
- **DNS-Link §8.2.1 (counter-design).** The bound is stated as a configuration property with a direct test procedure (disable a client at an unannounced time; record the last acceptance; compare against the bound): the delay is the lesser of token lifetime and receiver maximum age, plus DNS/key caching and clock tolerance, and "must be recomputed when it changes."
- **OSAP §6.3–§6.4 (counter-design).** A cached revocation entry "MUST have a bounded freshness interval," and "A receiver MUST check revocation before executing an action" — an execution-time re-check bound.

## 6. Class 5 — Binding Failure （绑定失效）

**Definition.** An artifact is not bound to its presenter, key, or context, so it can be transferred and exercised by a party other than the one it was issued to.

**Criterion.** If the profile requires neither sender-constraining (e.g., DPoP or equivalent proof of possession) nor key binding of the artifact, the class is present.

**Instance anchors.**

- **Poppy §14, Open Issue 1, with §5.** DPoP carriage over AGTP is explicitly unsettled: "Whether a DPoP-bound Poppy token can be used over AGTP, and with what proof, is unspecified here. Until it is settled, a Company that offers a Poppy endpoint needs to issue tokens for it without DPoP binding and rely on the check of Section 5." Cross-carrier replay protection rests on a single client_id matching rule, with no negative-case surface.
- **Poppy §11 (supporting).** Over AGTP, all users of a service sign under the service's agent key: "it removes the per-User key separation that Poppy provides" — the key is bound to the service, not to the user whose authority is exercised.
- **RAR §4 preamble (counter-design).** "Access tokens and approval tokens SHOULD be sender-constrained, for example with DPoP [RFC9449], and the mandate SHOULD be bound to the agent's key when the customer approves it, so that a leaked token or grant identifier cannot be used by another client."

## 7. Class 6 — Replay and Repeated Consumption （重放与重复消费）

**Definition.** An artifact intended for single use can be consumed more than once, or its consumption marking is non-atomic so that concurrent presentations race past the check.

**Criterion.** If consumption is not recorded atomically with the decision, or if in-flight (held/pending) consumptions are excluded from the used-set, the class is present.

**Instance anchors.**

- **Poppy §7 (positive shape, evidence caveat).** Operations approvals are exact-terms, re-approved on revision change, and consumable at most once; an unknown outcome is reported as 503 and MUST NOT be reported as failure. The shape is correct; note, however, that the approval itself is subject to Class 2 (self-stated approver) in the same design — a single-use lock on an unevidenced approval does not cure the evidence gap.
- **AA §6.6, step 5 (detection-side design).** Monotonic counters detect replay-by-cloning: "Verify that counter is greater than the stored value, then store it. A non-increasing counter indicates a cloned credential; the RP MUST revoke it."
- **RAR §4.1 (atomicity anchor).** Held payments count until resolved and "MUST NOT be released on a timer"; §4's atomicity requirement exists because, without it, "concurrent requests could each pass a limit only one fits under."

## 8. Class 7 — Profile Confusion （剖面混淆）

**Definition.** Two profiles use the same field or algorithm name with different literals or meanings, and no equivalence statement exists, so a verifier applying one profile's rules to the other profile's artifacts misjudges them.

**Criterion.** If the same field carries non-equal literals across two profiles that share artifacts or key material, and neither profile declares the equivalence, the class is present.

**Instance anchors.**

- **F-1 seam, OSAP §3.4 against WIMSE HTTP Signature -08 (in-register evidence).** OSAP's proof object fixes the algorithm literal as `"alg": "EdDSA"` (Ed25519 per RFC 8032). The WIMSE HTTP Signature profile's JWK examples carry `"alg": "Ed25519"`. The same OKP key material is therefore described by two non-equal alg literals; a verifier requiring literal equality across the seam rejects conforming artifacts of the other profile, and one accepting both without a stated equivalence has an unexamined ambiguity. The S-01 vector set is internally consistent on the WIMSE side; the seam exists only at cross-profile reuse.
- **Independent-run report [待核].** An independent run of the v4 vector set against a WIMSE implementation (uibc-core, PR #376, 2026-11-21) reported the EdDSA/Ed25519 naming divergence from the field. This corroborating report is recorded as pending verification and is not load-bearing for the class definition; the F-1 literal comparison above stands on the two specification texts alone.

## 9. Class 8 — Attribution Absence （归因缺失）

**Definition.** A decision is made and acted on, but no record exists that a third party can later verify — who or what decided, on what basis, under which approval.

**Criterion.** If the design produces no signed receipt, no hash-chained record, and no equivalent tamper-evident decision record, the class is present.

**Instance anchors.**

- **RAR §6 (counter-design, most complete in corpus).** The draft's abstract states the shape: a "signed, hash-chained receipt for every decision, with personal data kept outside the chain so it can be erased." Each receipt carries its sequence position and the hash of the previous receipt; "An institution SHOULD keep one chain per mandate and SHOULD periodically publish each chain's head so that an operator or auditor" can verify continuity. The draft is equally explicit about the limit: receipts "do not by themselves prove that the customer understood what they approved, or allocate liability."
- **Poppy §7/§9 Attribution-Record (partial form).** Every response carries a server-signed Attribution-Record including the request hash as a countersign — a per-response attribution surface, though not a chained, independently verifiable decision log.

## 10. Class 9 — Limit-Counting Failure （限额计数失效）

**Definition.** The counting basis for a period or count limit omits live states — held, pending, or approved-but-unsettled items — so the limit can be exceeded by racing the settlement process; or the timestamp that assigns an item to a period is unspecified, so the same item can be counted in whichever period is convenient.

**Criterion.** If the counted set excludes any non-terminal state, or if period membership is not pinned to a named timestamp, the class is present.

**Instance anchors.**

- **RAR §4.1.** The counted set is defined to include completed, held, and customer-approved payments: "A held payment MUST continue to count until the payment system confirms or declines it, or the institution has cancelled it and the payment system has confirmed the cancellation. It MUST NOT be released on a timer." The rationale is stated as the attack: "Without counting held payments (Section 4.1), an agent could exceed a limit by sending payments faster than the payment system confirms them."
- **RAR §4.1 (residual gap, same section).** Which timestamp assigns a payment to a calendar period — request time or institution acceptance time — is not stated in the text as reviewed; the counting set is closed, the period-attribution point is not. The class is therefore *addressed but not fully closed* in this design, which is exactly the kind of partial state the criterion is meant to catch.

## 11. Class 10 — Approval-Channel Exhaustion （批准通道耗损）

**Definition.** The volume or frequency of approval requests degrades the approver's attention until approval becomes a rubber stamp; the approval step continues to occur, but its semantics — a human actually deciding — have failed.

**Criterion.** If the design places no cap on pending approvals per grant and no rate limit on approval requests (or on reason-probing that trains the agent where the limits are), the class is present.

**Instance anchors.**

- **RAR §7 (Security Considerations).** "A reason tells the agent which rule a payment broke. An agent could probe limits by sending payments and reading reasons. Institutions SHOULD rate-limit payment requests and approval requests, and limit the number of pending approvals per mandate, to prevent approval fatigue."
- **Internal isomorphic reference.** The S-01 programme's own pre-authorization register practice (D752 line) caps pending approvals for the same reason. This reference is internal practice, not a public specification anchor; it is recorded to show the class was met in operations before it was met in the corpus, and it carries no evidentiary weight beyond that statement.

---

## 12. Boundary Rulings （类界裁定）

Three boundary questions were left open in skeleton v0 (2026-11-24) and are ruled here. The rulings are part of the taxonomy: a reviewer applying the classes applies these boundaries.

### 12.1 Class 2 vs Class 1 — ruled: both classes stand

Missing Approval Evidence (Class 2) and Scope Transgression (Class 1) are **both retained, as orthogonal axes**. The boundary is the object of judgement. Class 1 judges *behaviour against the granted boundary*: did the action fall inside what was granted? Class 2 judges *whether the approval event itself can be evidenced*: does a verifiable artifact of the approval exist? An action can be fully inside the granted scope while the approval behind it is unevidenced (Poppy §7 is exactly this case: the exercised operations sit within the Authority-Scope, and the approver value is still only the agent's statement). Collapsing Class 2 into Class 1 would make an unevidenced approval unnameable whenever the resulting action happened to stay in scope — the most common operational case. A self-stated approver value is therefore classified under Class 2, never as a sub-case of Class 1.

### 12.2 Class 7 vs Class 5 — ruled: no merger, both classes stand

Profile Confusion (Class 7) and Binding Failure (Class 5) are **not merged**. They fail at different layers. Class 7 is an *interpretation-layer* failure: the verifier reads an artifact under the wrong profile's rules — wrong literal, wrong field meaning, wrong version — so a correctly bound artifact is misjudged. Class 5 is a *cryptographic/association-layer* failure: the artifact is not bound to its presenter or context at all, so any holder can exercise it. The F-1 seam (Class 7) involves strongly bound WIMSE credentials read under a divergent alg literal; the Poppy DPoP gap (Class 5) involves tokens whose profile reading is unambiguous but which nothing binds. A merger would force one criterion to test two unrelated mechanisms and would misdirect remediation (declare an equivalence, vs. add sender-constraining).

### 12.3 Class 9 vs Class 1 — ruled: both classes stand

Limit-Counting Failure (Class 9) and Scope Transgression (Class 1) are **both retained**. The boundary is qualitative versus quantitative. Scope (Class 1) is the qualitative boundary: *what* may be done, against which resources, under which parent grant. Limits (Class 9) are quantitative consumption: *how much, how many times, how often* within that scope. A counting failure is a failure of the limit ledger — the counted set or the period attribution is wrong — not a transgression of the scope boundary: every individual payment in the RAR §4.1 race is, taken alone, an in-scope, properly approved action; the failure is that the ledger lets their sum pass the limit. When a counting failure results in an over-limit exercise, the event is recorded as Class 9 (the mechanism that failed), with the over-limit outcome noted; it is not reclassified as Class 1.

## 13. Provenance （溯源表）

### 13.1 Class × corpus matrix

Legend: ● primary instance anchor · ◐ counter-design (the corpus document prevents or bounds the class) · ○ supporting anchor or partial form · — not present in that source.

| Class | OSAP | AA | DNS-Link | Poppy | RAR | CLC | Vectors / F-1 |
|---|---|---|---|---|---|---|---|
| 1 Scope Transgression | ● §4.1 | ○ §6.4 | — | — | ○ §4.2 reasons | ● §13/§13.9.2 | — |
| 2 Missing Approval Evidence | ○ §4.1 (receipt condition) | ◐ §5.1 | — | ● §7 | ◐ single_payment | — | — |
| 3 Validity-Window Failure | — | — | ○ §8.2.1 | — | — | — | ● N-09/N-09b |
| 4 Revocation Non-Delivery | ◐ §6.3–§6.4 | ● §6.5 | ◐ §8.2.1 | ● §5 | ○ (mandate-level gap) | — | ○ (WIMSE profile absence) |
| 5 Binding Failure | — | — | — | ● §14/§5, §11 | ◐ §4 preamble | — | — |
| 6 Replay / Repeated Consumption | — | ● §6.6 step 5 | — | ● §7 | ● §4.1/§4 | — | — |
| 7 Profile Confusion | ● §3.4 | — | — | — | — | — | ● F-1 seam (-08) |
| 8 Attribution Absence | — | ○ §8 (action records) | — | ○ Attribution-Record | ◐ §6 | — | — |
| 9 Limit-Counting Failure | — | — | — | — | ● §4.1 | — | — |
| 10 Approval-Channel Exhaustion | — | — | — | — | ● §7 | — | — |

### 13.2 Instance rows (source · section · short quotation or anchor note)

| # | Class | Source · section | Short quotation / note |
|---|---|---|---|
| 1 | 1 | CLC §13, §13.9.2 | "Contains(parent, child) decides whether a child grant stays inside a parent's declared boundary" |
| 2 | 1 | OSAP §4.1 | "If any condition fails, the CA MUST reject the request with CAPABILITY_ATTENUATION_INVALID." |
| 3 | 2 | Poppy §7 | "It is no proof that the User approved, and a user approver value remains the Personal Agent's statement." |
| 4 | 2 | AA §5.1 | Mandate = JWT countersigned by the human approver's WebAuthn assertion over SHA-256(mandate) |
| 5 | 3 | Vectors, I-D -00 §5.10 (N-09b) | "at verification time T0+300 the expected outcome is ACCEPT; at T0+301 it is REJECT" (construction summary); requirement quoted: "Recipients MUST reject signatures that fall outside their validity time window" |
| 6 | 3/4 | DNS-Link §8.2.1 | "The revocation delay is a property of the receiver's configuration, not of the token alone." |
| 7 | 4 | AA §6.5 | "a CAEP session-revoked or credential-change event from the IdP destroys the matching keys" — no RP-side bound stated |
| 8 | 4 | Poppy §5 | Revocation [RFC7009] among the endpoints that "are unchanged and stay on HTTPS... This document maps no part of them." |
| 9 | 4 | OSAP §6.4 | "A receiver MUST check revocation before executing an action." |
| 10 | 5 | Poppy §14, Open Issue 1 | "needs to issue tokens for it without DPoP binding and rely on the check of Section 5" |
| 11 | 5 | Poppy §11 | "it removes the per-User key separation that Poppy provides" |
| 12 | 5 | RAR §4 preamble | "the mandate SHOULD be bound to the agent's key when the customer approves it, so that a leaked token or grant identifier cannot be used by another client" |
| 13 | 6 | AA §6.6 step 5 | "A non-increasing counter indicates a cloned credential; the RP MUST revoke it." |
| 14 | 6/9 | RAR §4.1 | "A held payment MUST continue to count until the payment system confirms or declines it... It MUST NOT be released on a timer." |
| 15 | 7 | OSAP §3.4 vs WIMSE hs-08 | `"alg": "EdDSA"` (OSAP proof) against `"alg": "Ed25519"` (WIMSE JWK) — F-1 seam, in-register evidence |
| 16 | 7 | uibc-core PR #376 (2026-11-21) | Independent run reporting the EdDSA/Ed25519 naming divergence — [待核], corroborating only |
| 17 | 8 | RAR Abstract, §6 | "signed, hash-chained receipt for every decision, with personal data kept outside the chain so it can be erased"; "periodically publish each chain's head" |
| 18 | 9 | RAR §4.1 rationale | "Without counting held payments (Section 4.1), an agent could exceed a limit by sending payments faster than the payment system confirms them." |
| 19 | 10 | RAR §7 | "limit the number of pending approvals per mandate, to prevent approval fatigue" |

## 14. Usage Notes （使用说明）

**Citation.** Cite as: Miao, J. (2026). *Authorization Failure Modes: A Taxonomy for Agent Authorization Systems* (First Edition, 2026-12-01). VERTCITY LLC / S-01 Authorization Verification Layer. Deposited on Zenodo (2026-12-01); cite with the DOI shown on the deposit record. Class citations take the form "AFM Class 9 (Limit-Counting Failure)".

**Scope of the claims.** The ten class names are adopted unchanged from skeleton v0 (2026-11-24); the three boundary questions left open there are ruled in §12 of this edition. Instance anchors are limited to the corpus in §1.2 and to evidence actually on file; the single [待核] item is marked where it stands and carries no definitional weight. Nothing in this edition claims the existence of any artifact not yet produced: per-class test vectors beyond the WIMSE HTTP Signature set, and any implementation of this taxonomy as a checker, are future work and are not asserted here.

**Version governance.** Class names and boundary rulings change only by a new edition carrying an explicit change log; there are no silent renames, splits, or mergers between editions.

*— End of First Edition —*
