# SAP BTP Rust tutorial sources

These five hands-on tutorials address [issue #13](https://github.com/sap-tutorials/sap-btp-rs/issues/13). Each lives in `tutorials/<slug>/<slug>.md` with a matching `rules.vr` knowledge check. See the [repository tutorial index](../README.md#hands-on-tutorials) for the learning sequence.

## Coverage and boundaries

- **Core SDK:** binding discovery, precedence, exact selection, and secret-handling boundaries. The canary demonstrates the HANA pool, Credential Store, JWT validation, and correlation IDs through optional live probes.
- **Cloud Foundry:** standalone static binary deployment with no public route, SSH-based inspection, and cleanup. The bundled three-module pilot and reusable MTA templates are linked but not deployed by the standalone exercise.
- **Application Router:** source binary override, Node.js supervision, anonymous static routes, public image allowlisting/cache, and bypass. Private-media authorization and protected routes are not presented as anonymous acceleration targets.
- **CAP edge:** proxy-only setup, local per-IP rate limits, readiness, and bypass. HANA BLOB/cache/coherence configuration is linked and its authorization boundaries explained; it is not claimed to have been exercised by a no-database tutorial.
- **Guardrails:** runnable offline Rust assertions for memory screening/similarity, SQL AST/table policy, and SPARQL update/federation rejection. The Node.js bridge and platform-addon prerequisite are documented without assuming an addon release exists.

The series does not claim to teach every OAuth, Destination, Connectivity, Audit Log, Malware Scanning, or observability API. Those service-specific integrations can be follow-up tutorials with appropriate live-service prerequisites.

## Validation and publication

- All sources use `parser: v2`, one H1 with a description, prerequisites, timed H3 steps, and a final knowledge check (`auto_validation: true`). No `testedWith` badge is added without an executed compatibility check.
- Frontmatter tags must be checked against `https://developers.sap.com/build/tags`; tags in this initial series use the live taxonomy, including the unprefixed `sap-cloud-application-programming-model` and `node-js` tags.
- When a `tutorials-ims` checkout is available, register its directive families with `registerAllDirectives()`, validate with its exported `lintTutorial()` and `parseV2Steps()` functions, and parse `rules.vr` with `parseRulesVr()`. Check quiz step numbers against the parsed steps. Do not lint this index as a tutorial.
- Local checks do not constitute a live Cloud Foundry deployment, private-media authorization test, or HANA/Redis integration test. Exercise those paths in an authorized development environment before publication or rollout.
- Use a same-repository branch/PR, not a fork. A PR is the intended QA-review boundary; production publication requires review and squash merge after the repository is configured for Single-Repo Authoring.

**Publication prerequisite:** this repository currently has Rust/npm CI and release workflows, but no `tutorial-pr.yml` workflow. A tutorial-platform maintainer must confirm repository discovery, QA build wiring, and quiz-answer synchronization before promising `/tutorials-qa/<slug>` previews or publishing the series. The new `[x]` answers in `rules.vr` are authoring input; the platform must synchronize them to HANA and replace them with `@stored-in-ims` before production merge. Do not replace them manually before that synchronization has occurred.

## Initial verification

Checked on 2026-12-22 in WSL using Cargo 1.100.1 and Node.js 22.24.0. The local Application Router used `@sap/approuter` 23.5.0; the generated CAP application used `@sap/cds` 10.2.3 and `@sap/cds-dk` 10.2.1.

- All five tutorials passed the platform's v2 step parser, Markdown linter (zero findings), quiz parser, live tag validation, and step-time/quiz-number checks.
- Both complete Rust consumer snippets compiled and ran with their assertions passing.
- `cargo test -p sap-btp-env -p sap-cap-guardrails -p btp-cf-canary -p sap-approuter-rs -p sap-cap-edge-rs` passed all 54 unit tests. All three tutorial binaries also built locally.
- The unbound canary passed health, diagnostics, all three `503` probe checks, and correlation-ID checks.
- The Application Router passed supervised static serving, public-image WebP conversion, origin/cache headers, host rejection, missing-query rejection, and Node-only bypass.
- The CAP edge passed supervised readiness/proxy checks, `200`/`200`/`429` rate-limit responses with `Retry-After`, and direct-CAP bypass.

The Cloud Foundry deployment, static musl cross-build, live service probes, and tutorial QA publication have **not** been executed as part of this verification. The prerequisites describe those reader/maintainer steps; the local results do not certify them.
