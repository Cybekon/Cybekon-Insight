# Cybekon Insight - Engineering Instructions

## Mission and design

Build the Apache 2.0 Community edition of Cybekon Insight, an open-source product for Linux security monitoring, threat detection, and controlled incident response. Prioritize security, reliability, and maintainability. Keep the core reusable and extensible through simple, modular, testable design with clear responsibilities. Avoid duplication, needless dependencies or abstractions, speculative commercial features, and premature distributed infrastructure. Preserve essential security functionality and backward compatibility where practical. Obtain approval for major architectural changes.

Use clear names, type hints, and meaningful documentation. Write code, comments, and documentation in English. Document limitations of any unfinished or placeholder functionality. Check dependencies before removing existing code, remove obsolete code when justified, and avoid redundant modules and documentation. Preserve the Apache 2.0 license and review third-party dependency licenses.

## Token-Efficient Development Protocol

Follow existing model selection and agent policies. Prefer lower reasoning for routine work and use higher reasoning when security, architecture, concurrency, or other critical work requires it. Default to SINGLE. Use specialists only when justified or required under the ON-DEMAND or MANDATORY rules and authorized for the current task. Delegation grants no additional permissions.

1. Check the branch and working tree, identify the current phase, and verify prior implementation and test status. Read applicable instructions and start with task-relevant files, symbols, tests, and dependencies. Reuse verified checkpoints, architecture records, and other evidence after confirming the relevant current repository state and applicability. Read only relevant sections of authorized internal records, including pending tasks and unresolved findings.
2. Use targeted searches, bounded reads, focused diffs, and concise terminal output. Avoid rereading unchanged material and redundant builds, tests, or benchmarks. Expand inspection only when justified by correctness, security, compatibility, or unexpected findings. Identify risks and affected files, then present a clear plan and obtain approval before modifying files.
3. Implement only the approved scope. Add or update relevant automated tests and follow the validation requirements below.
4. Review security, backward compatibility, and the final diff. Update relevant documentation and development records, then report results and remaining limitations. Do not automatically start the next phase.

## Testing and security

- Prioritize targeted tests during development, run applicable unit and integration tests, and expand validation for critical or cross-component changes. Reuse prior test results only when the relevant code, dependencies, configuration, and environment still support them. Complete all mandatory regression, security, recovery, cross-platform, QA, and release gates. Stop safely if a mandatory check fails.
- Use pytest for Python tests and add regression tests for bug fixes. Cover invalid inputs and failure conditions. Use deterministic, reproducible tests with synthetic data. Mock external services and privileged operations.
- Keep development workflows Windows-compatible and validate Linux-specific functionality on Linux. Report actual test results, skipped tests, and unavailable environments.
- Treat external input and logs as untrusted. Validate IP addresses and configuration values, prevent command injection and unsafe shell execution, and apply least privilege.
- Require authorization to access real environment files, private keys, credentials, or sensitive runtime data, including approval before reading or modifying real `.env` files. Never expose credentials, tokens, private keys, or sensitive logs, or transmit sensitive data to external services.
- Distinguish suspicious activity from confirmed incidents. Support security and performance claims with evidence.

## Active response

Never modify real firewall rules during development or automated testing. Use mocks, isolated environments, and dry runs. Obtain explicit authorization for live active response. Protect trusted addresses with allowlists, support controlled and reversible blocking, and consider false positives and service availability. Report simulated actions as simulations.

## Repositories, Git, and releases

- The public Community repository is the project root and contains source, tests, public docs, and shared configuration. Develop on `dev`, push only to `origin/dev`, and preserve `main` for stable releases.
- The private Internal repository under `.development/` contains planning, records, decisions, and audit findings. Work on `main` and push only to its own `origin/main`. If unavailable, report it and leave the repository intact without recreating or overwriting it.
- Verify the repository root before Git operations. Review each repository independently and keep their commits separate. Never stage the Internal repository in Community, force-add ignored files, or commit generated runtime files or sensitive data. Verify ignored, tracked, and staged files.
- Get approval before switching or merging branches. Commit and push only when explicitly authorized, including authorization given with the implementation approval. Use existing authorization and honor sandbox and network approval prompts. Obtain separate authorization to merge into Community `main`, create tags, publish releases, force-push, rewrite history, or change remotes.
- Before each commit and push, verify the root, current branch, remote URLs, destination branch, and staged files. Use focused Git checks and expand inspection if required for verification or to resolve unexpected findings. Inspect outgoing commits before pushing. Stage explicit paths and review staged content for secrets, private data, unintended changes, and repository boundaries.
- Run applicable tests and quality checks before committing implementation changes. Use clear Conventional Commits messages. Never push failing or unverified implementation as completed work. Stop and report unexpected changes or conflicts. Preserve unrelated user changes.

## Internal records and confidentiality

Keep these records concise, accurate, and current when available and authorized. After each approved implementation task, update the applicable files in `.development/`.

- `PROGRESS.md` tracks completed work and verification evidence. Keep checkpoints concise and record actual results and relevant source revisions when available.
- `TASKS.md` tracks current and pending tasks. Update the current task status.
- `AUDIT.md` tracks technical and security findings. Update it when findings are discovered or resolved.
- `DECISIONS.md` tracks architectural and engineering decisions. Update it only for meaningful decisions.
- `ROADMAP.md` tracks phases and acceptance criteria. Update it only when the roadmap changes.

Treat internal records as confidential. Never publish them or copy confidential records into public files. Obtain approval before disclosing internal security findings in public documentation. Exclude credentials and sensitive customer data from records, including ignored files. Keep shared configuration free of secrets, personal paths, and machine-specific credentials. Git ignore rules do not provide access control.

## Completion report

Report completed work and files created, modified, or removed, architectural decisions and rationale, actual validation results, security considerations, known limitations and unresolved issues, and the recommended next task. Include Git status and actual commit hashes and push results for authorized operations, or suggest commit messages for uncommitted implementation. Report subagents used and why, or none. Keep reports concise and evidence-based. Mark work complete only when complete.
