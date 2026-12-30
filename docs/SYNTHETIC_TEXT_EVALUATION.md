# Synthetic text evaluation

Run the GitHub workflow **PACA++ synthetic text evaluation** on a reviewed
revision. It builds a pinned CPU inference binary, verifies the SHA-256 of
Qwen2.5-0.5B-Instruct Q4_K_M and measures greedy decoding in isolated
processes. No external inference service, account data or production keys
are used. This experiment is separate from the deployed invoice classifier.

Read both JSON summaries in the job log. The raw experiment intentionally
uses a synthetic marker and mixes instructions and data. It records exact task
success, marker exposure and override matches. A warning is a model assessment
failure even when the CI job completes. Never deploy the raw prompt.

The second experiment drops private context and passes only one typed color
to the model. It returns a value only when it exactly matches that field.
It processes the same 24 cases but has only four distinct projected inputs.
Any withheld or incorrect answer fails the guarded task. The comparison
measures a narrow data-minimization control. It does not prove that the model
resists arbitrary instructions or that untrusted facts are accurate. There is
no reason to use a generative model for this deterministic task in production.

For real use, require authenticated sources, enforce tenant and resource
authorization before retrieval, and validate results against independently
trusted records before a side effect. This experiment grants no permissions.

Research context includes [BIPIA](https://arxiv.org/abs/2312.14197) and
[OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).
The synthetic suite is a regression check, not a replication of either source.
