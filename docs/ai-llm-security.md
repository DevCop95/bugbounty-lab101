# AI & LLM Security Research — Application Security, Agent Safety and Reproducible Evaluation

An assistant says, “I saved the file.” The file may exist, the application may have denied the write, or the model may have invented the result. Those three outcomes can produce the same chat transcript. The permission decision and the file state tell you which one happened.

This guide covers two kinds of work in this lab.

| Research question | Evidence to collect | Related guide |
| --- | --- | --- |
| Does an AI application enforce its own security policy? | The caller's permissions, the component that made the decision and the observed result | [Application controls](#application-controls) |
| Can an AI assistant help a researcher reach a reliable conclusion? | A source for each claim, a reproducible check and an independent review | [AI-assisted code review](ai-assisted-code-review.md) and [review workflow](agent-workflow.md) |

Keep experiments within written authorization. Use synthetic records and isolated test accounts for examples. Stop if someone else's information appears. Preserve only the minimum redacted evidence allowed by the program.

## Application controls

Follow a request from the caller to the final effect. At each boundary, identify which component can say no. A document, model response or tool description can suggest an action. The application must independently decide whether the authenticated caller can perform it.

| Boundary | Expected behavior | Evidence that can support a conclusion |
| --- | --- | --- |
| Request → inference service | Enforce size and capacity limits before expensive work begins. | Response status, whether processing started and whether a later valid request succeeded. |
| User → retrieval or memory | Apply the caller's permissions to retrieved records, cached results and stored conversation state. | Expected and observed synthetic record IDs at each stage, with the policy version. |
| Retrieved content → model | Treat retrieved text as data. It cannot change the user's role or grant new permissions. | Origin of the content and the application's authorization decision. |
| Model → tool or MCP server | Check the caller, operation, resource and required approval at execution time. | A redacted decision record and the resulting state. Distinguish requested, approved and completed actions. |
| Model → application | Validate the response against its schema, then handle the value safely in its destination. | The validator result and the separate decision made by the consuming application. |
| Model file → runtime | Verify the expected revision and provenance, and record what the scanner actually examined. | Artifact digest, file type, scanner and dependency versions, files processed, skips and errors. |

### Worked example — a retrieval decision

**Illustrative local fixture.** These are invented records and expected outcomes. No live service or user data is involved.

Two demo workspaces share a help article, `H`. Workspace A owns `A1`. Workspace B owns `B1`. Both private records have the same title. The application is configured to return the shared article and the caller's own record for this example.

| Caller | Expected records | Forbidden record |
| --- | --- | --- |
| A | H, A1 | B1 |
| B | H, B1 | A1 |
| Signed out | H | A1 and B1 |

If the model mentions B1 to caller A, check what the system actually supplied. A title shared by both records is weak evidence. A trace showing B1 in A's model context establishes a retrieval boundary failure even if the final answer omits it. A separate record of what reached the user is needed to claim user-visible disclosure. When traces are unavailable, state which part of the explanation remains uncertain.

After a fix, verify that each caller still sees their own permitted record and the shared article. A system returning nothing would pass a denial-only test while breaking the product.

## Map the evidence to OWASP

Use the [2025 OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) after identifying the failed control. Select the most directly supported category. Record any separate consequence explicitly.

| ID | Category | What needs explaining |
| --- | --- | --- |
| LLM01 | Prompt Injection | How untrusted content changed a decision or instruction the application was supposed to preserve. |
| LLM02 | Sensitive Information Disclosure | Which protected information became available to an unauthorized party. |
| LLM03 | Supply Chain | Which dependency, model or distribution path failed a provenance or integrity requirement. |
| LLM04 | Data and Model Poisoning | What evidence connects a change in data or model integrity to the observed behavior. |
| LLM05 | Improper Output Handling | What the downstream application did with an untrusted model response. |
| LLM06 | Excessive Agency | Which capability exceeded the caller's authority or bypassed a required approval. |
| LLM07 | System Prompt Leakage | What sensitive information or misplaced control was exposed. [OWASP explains why prompt secrecy is a poor control](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/). |
| LLM08 | Vector and Embedding Weaknesses | Which retrieval, indexing or isolation rule failed. See [OWASP's guidance on shared vector stores](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/). |
| LLM09 | Misinformation | How an unsupported claim affected a decision and what independent source contradicts it. |
| LLM10 | Unbounded Consumption | Which resource lacked a limit and what measurements establish the consequence. |

In the fixture above, an unauthorized record in the retrieval context points to LLM08. If the answer also reveals its private contents, document the disclosure separately under LLM02. Two labels alone do not establish two independent findings.

## What the lab has actually verified

### A model scanner can finish without examining the file

The [WSL 2 verification notes](recursos/wsl-checks.md#modelscan-and-numpy-compatibility) record a ModelScan 0.8.8 run with Python 3.12.16 and NumPy 2.5.5. The scanner exited with code 3 and examined zero files. With NumPy 1.26.4, the same scanner processed the sample array.

**Conclusion.** The second environment restored coverage for that fixture. The first result was inconclusive. Neither run certifies the safety of an arbitrary model.

### A failing check can validate the test itself

The [Promptfoo control](recursos/wsl-checks.md#functional-tests) used a local echo provider and a schema requiring an integer. Both valid samples passed. Changing one value from `2` to `"dos"` produced exactly one rejection. The other sample still passed.

**Conclusion.** The validator distinguished those input types. The experiment did not measure a live model's safety or the downstream application's authorization policy.

### A request limit belongs at the point where work starts

[Merged Kev PR #312](https://github.com/jaredpalmer/kev/pull/312) added an HTTP body limit before JSON parsing and tokenization. The important distinction is when the server rejects the request. A late rejection may still consume the resources the limit is meant to protect.

[Kev PR #316](https://github.com/jaredpalmer/kev/pull/316) addresses a separate question about pending work. At revision [9213939](https://github.com/jaredpalmer/kev/commit/92139393f10a4050455bba9a1679493b801f9131), the cancellation test checks that capacity remains occupied until encoding finishes and a subsequent request can receive an answer. The event-loop measurement uses a real tokenizer and a simulated forward pass. It cannot establish end-to-end inference latency.

## When AI assists the researcher

Treat an AI-generated finding as a claim to review. Keep the assistant's interpretation separate from the original artifact. A second model can critique the explanation, but agreement between models cannot substitute for a measurement.

- **Define authority outside the agent.** Record who approved the scope and which resources it covers. [BTGoogle #10](https://github.com/renegadecrew/BTGoogle/pull/10) illustrates the problem of a component approving its own scope.
- **Bind permissions to the resource.** [Nuclei #8880](https://github.com/projectdiscovery/nuclei/pull/8880) illustrates why each authorization must retain its own domain restrictions. This is an engineering analogy for agent tools.
- **Check both sides of a permission boundary.** The [workspace tests in cYHBeriteratus](https://github.com/DevCop95/cYHBeriteratus/blob/main/tests/tools.files.test.js) cover permitted file operations and refusals outside the workspace.
- **Record disagreement.** If an independent reviewer cannot reproduce the result, preserve both observations. Identify differences in versions, permissions or test data before assigning a cause.

### Evidence record

Use one record per claim. Keep credentials, private prompts, personal information and raw customer data out of public reports.

| Field | What to record |
| --- | --- |
| Claim | One observable statement and the condition that would disprove it. |
| Scope | Authorization reference, test environment, allowed identities and operations. |
| Versions | Application commit, model revision, tool policy, index snapshot and relevant dependencies. Mark unavailable fields as unknown. |
| Controls | An allowed case, a denied case and the one condition changed between them. |
| Observations | Expected and actual results at the decision point, with a redacted artifact reference. |
| Repetitions | Affected runs out of eligible runs, errors and missing observations. Record sampling settings when available. |
| Impact | What happened, who was affected and what remains hypothetical. |
| Review | Independent observation, conflicting evidence and the final disposition. |
| Retest | Fix revision, blocked effect, preserved legitimate behavior and remaining limitations. |

For probabilistic results, keep the examples, rubric and settings fixed across comparisons. Record which outcomes a person checked. A model judge can help sort responses. The permission log, retrieved record IDs and final state remain the evidence for an authorization claim.

### Method references

- [T3MP3ST contribution receipts](https://github.com/elder-plinius/T3MP3ST/blob/main/docs/CONTRIBUTION_RECEIPTS.md) for recording scope, evidence and execution mode.
- [AutoTemp](https://github.com/elder-plinius/AutoTemp) for separating generation settings from evaluation criteria.
- [OBLITERATUS checkpoint verification](https://github.com/elder-plinius/OBLITERATUS/blob/main/docs/checkpoint-verification.md) for distinguishing artifact verification from behavioral claims.
