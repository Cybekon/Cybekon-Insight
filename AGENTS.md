# Cybekon Insight - Engineering Instructions

## 1. Project Mission

Cybekon Insight is an open-source defensive cybersecurity
product focused on reliable Linux security monitoring,
threat detection, and controlled incident response.

The current development priority is the Community edition,
licensed under Apache 2.0.

Build a trustworthy, production-quality foundation that
can be extended without unnecessary architectural complexity.

## 2. Engineering Principles

- Prioritize security, reliability, and maintainability.
- Follow modular and testable design principles.
- Prefer simple solutions over unnecessary abstractions.
- Keep responsibilities clearly separated.
- Avoid duplicated logic and unnecessary dependencies.
- Use clear naming, type hints, and meaningful documentation.
- Preserve backward compatibility where practical.
- Use English for code, comments, and documentation.
- Do not introduce unfinished or placeholder functionality
  without explicitly documenting its limitations.

## 3. Development Workflow

Before implementing any task:

1. Inspect the current repository and relevant modules.
2. Check the current Git branch and working tree.
3. Review existing tests and development records.
4. Identify dependencies, risks, and affected files.
5. Present a clear implementation plan.
6. Obtain approval before modifying files.

After approval:

1. Implement only the approved scope.
2. Add or update relevant automated tests.
3. Run applicable unit and integration tests.
4. Review security and backward compatibility.
5. Inspect the final diff for unintended changes.
6. Update documentation and local development records.
7. Report results and remaining limitations.

Do not automatically start the next development phase.

## 4. Security Requirements

- Treat external input and log data as untrusted.
- Validate IP addresses and configuration values.
- Prevent command injection and unsafe shell execution.
- Follow least-privilege principles.
- Never expose credentials, tokens, or sensitive log data.
- Never read or modify real .env files without approval.
- Never transmit sensitive data to external services.
- Use synthetic data for automated tests.
- Clearly distinguish suspicious activity from confirmed
  security incidents.
- Avoid unsupported security and performance claims.

## 5. Active Response Safety

- Do not modify real firewall rules during development
  or automated testing.
- Use mocks, isolated environments, and dry-run modes.
- Require explicit authorization for live active response.
- Protect trusted addresses through allowlist mechanisms.
- Support controlled and reversible blocking.
- Consider false positives and service availability.
- Never report simulated actions as successful real actions.

## 6. Testing and Quality

- Use pytest for Python automated testing.
- Add regression tests for bug fixes.
- Test invalid inputs and failure conditions.
- Mock external services and privileged operations.
- Keep tests deterministic and reproducible.
- Maintain Windows-compatible development workflows.
- Validate Linux-specific functionality on Linux.
- Never claim that tests passed unless they were executed.
- Report skipped tests and unavailable environments.

## 7. Repository Hygiene

- Inspect dependencies before removing existing code.
- Remove genuinely obsolete code when justified.
- Do not create redundant modules or documentation.
- Keep source code organized and responsibilities isolated.
- Do not commit generated runtime files or sensitive data.
- Verify ignored, tracked, and staged files.
- Preserve the existing Apache 2.0 license.
- Review third-party dependency licenses.

## 8. Git and Release Policy

- Use `dev` for Community development and preserve
  `main` as the stable release branch.
- Push Community changes only to `origin/dev` and
  internal records only to the private repo's `origin/main`.
- Do not switch branches without approval.
- Implementation approval may explicitly authorize commits and
  pushes for the completed task. Perform those operations without
  asking again when authorized. Never bypass sandbox or network
  approval prompts.
- Before each commit and push, verify the repository root,
  current branch, remote URLs and destination branch, and staged
  files. Before pushing, also inspect the outgoing commits.
- Stage explicit paths. Review staged content for secrets,
  private data, unintended changes, and repository boundaries.
- Run applicable tests and quality checks before committing
  implementation changes. Do not push failing or unverified
  implementation as completed work.
- Use clear Conventional Commits messages and keep Community and
  Internal commits separate.
- Obtain approval before merging branches.
- Obtain separate authorization to merge into Community `main`,
  create tags, publish releases, force-push, rewrite history,
  or change remotes.
- Stop and report unexpected changes or conflicts. Never
  overwrite unrelated user changes.

## 9. Development Records

When available, use local records under .development/:

- ROADMAP.md: development phases and acceptance criteria.
- PROGRESS.md: completed work and verification evidence.
- DECISIONS.md: architectural and engineering decisions.
- TASKS.md: current and pending development tasks.
- AUDIT.md: technical and security review findings.

Keep records concise, accurate, and up to date.

Do not include credentials or sensitive customer data,
even in ignored development records.

Do not publish internal development records.

## 10. Scope and Product Boundaries

- Focus on the Community edition.
- Keep core components reusable and extensible.
- Do not implement speculative commercial functionality.
- Do not prematurely introduce distributed infrastructure.
- Do not compromise essential security functionality.
- Require approval for major architectural changes.

## 11. Completion Report

At the end of each implementation task, report:

- Summary of completed work.
- Created, modified, and removed files.
- Architectural decisions and their rationale.
- Tests executed and actual results.
- Security considerations.
- Known limitations and unresolved issues.
- Actual commit hashes and push results for authorized Git
  operations, or suggested commit messages for uncommitted work.
- Recommended next task.

Do not mark incomplete work as completed.

## 12. Repository Separation

The development workspace contains two independent
Git repositories.

### Community Repository

- Location: project root.
- Visibility: Public.
- Active development branch: dev.
- Stable release branch: main.
- Contains Community source code, tests, public
  documentation, and shared development configuration.

### Internal Repository

- Location: .development/
- Visibility: Private.
- Active branch: main.
- Contains internal development records, technical
  decisions, audit findings, and development planning.

### Repository Management Rules

- Treat both repositories as independent Git repositories.
- Verify the repository root before Git operations.
- Never stage the internal repository in the public repository.
- Never copy confidential internal records into public files.
- Never use force-add to bypass repository ignore rules.
- Review changes in both repositories independently.
- If the internal repository is unavailable, report
  the limitation and do not recreate or overwrite it.

## 13. Development Continuity

At the beginning of each development task:

- Read the relevant internal development records
  when available and authorized.
- Identify the current development phase.
- Review pending tasks and unresolved findings.
- Verify previous implementation and testing status.
- Avoid repeating completed work.

At the end of each approved implementation task:

- Update PROGRESS.md with actual completed work.
- Update TASKS.md with the current task status.
- Update AUDIT.md when findings are discovered or resolved.
- Update DECISIONS.md only for meaningful decisions.
- Update ROADMAP.md only when the roadmap changes.
- Record relevant source revision identifiers when available.
- Do not invent test results or commit identifiers.
- Avoid redundant documentation and unnecessary updates.

## 14. Confidentiality Boundaries

- Never access real environment files, private keys,
  credentials, or sensitive runtime data without authorization.
- Treat internal development records as confidential.
- Do not disclose internal security findings in public
  documentation without approval.
- Keep shared project configuration free of secrets,
  personal paths, and machine-specific credentials.
- Do not assume Git ignore rules provide access control.
