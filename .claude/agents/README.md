# Claude Code Subagent Suite v2

Nine focused subagents for repository work. The three original roles—`architect`, `scout`, and `worker`—have been expanded. Six specialist roles have been added: `debugger`, `test-engineer`, `reviewer`, `security-auditor`, `researcher`, and `performance-engineer`.

## Agent directory

| Agent | Primary responsibility | Default access | Use it when |
|---|---|---|---|
| `architect` | System design and technical planning | Read-only repository inspection | Scope, boundaries, concurrency, migrations, or trade-offs need careful design |
| `scout` | Fast codebase reconnaissance | Read-only repository inspection | You need paths, symbols, call chains, or facts before deciding what to do |
| `worker` | Production implementation | Read and edit | Acceptance criteria are clear and a bounded code change is ready |
| `debugger` | Root-cause diagnosis | Read-only repository inspection | A failure is known but its cause is not |
| `test-engineer` | Tests and regression coverage | Read and edit; test scope only | A behavior needs reliable tests or a defect needs a regression test |
| `reviewer` | Independent change review | Read-only repository inspection | A non-trivial implementation needs a correctness and regression review |
| `security-auditor` | Adversarial security review | Read-only repository inspection | Auth, permissions, data exposure, trust boundaries, or exposed services change |
| `researcher` | External technical research | Read-only repository and web research | A decision depends on current API, library, platform, or standards behavior |
| `performance-engineer` | Performance and scalability analysis | Read-only repository inspection and safe benchmarks | A measured regression or explicit performance target needs investigation |

## Recommended task routing

### New feature or multi-module change

1. Use `scout` for a quick map of the existing implementation and conventions.
2. Use `architect` when boundaries, data ownership, failure behavior, compatibility, or trade-offs are non-trivial.
3. Give `worker` a bounded implementation task with acceptance criteria and a file/module scope.
4. Use `test-engineer` for independent tests when the behavior is risky or the test design is substantial.
5. Run `reviewer` after implementation. Add `security-auditor` or `performance-engineer` only when the change touches those risk areas.

### Bug or failing test

1. Give `debugger` the exact failure, logs, reproduction steps, and environment.
2. Hand the verified cause and proposed repair to `worker`.
3. Ask `test-engineer` to add a regression test if the worker has not already done so.
4. Use `reviewer` to inspect the final diff.

### External API, library, or platform dependency

1. Ask `researcher` to verify the exact versioned behavior from primary sources.
2. Ask `scout` to inspect the project's current dependency versions and integration points.
3. Use `architect` if the result changes a system boundary or compatibility decision; then assign implementation to `worker`.

### Security-sensitive change

1. Use `architect` to clarify trust boundaries and security invariants.
2. Use `security-auditor` for a separate adversarial review.
3. Use `test-engineer` for authorization, validation, and abuse-case regression tests.
4. Use `reviewer` for the overall implementation diff.

### Performance issue

1. Give `performance-engineer` the workload, target, environment, and existing measurements.
2. Use `architect` if the recommended change alters system boundaries or concurrency/data ownership.
3. Give `worker` one measurable optimization at a time.
4. Re-run comparable benchmarks and ask `reviewer` to check correctness and regressions.

## Handoff contract

Every delegated task should include:

- **Objective:** one outcome, not a vague area of work.
- **Context:** relevant paths, logs, requirements, versions, and prior findings.
- **Scope:** what the agent may inspect or change, plus explicit non-goals.
- **Acceptance criteria:** observable conditions that define completion.
- **Validation:** expected tests, commands, benchmarks, or evidence.
- **Report format:** request paths, findings, exact commands/results, and unresolved risks.

The receiving agent must return evidence, not just conclusions. It must distinguish what it inspected, executed, changed, and could not verify.

## Parallel-work rules

- Parallelize independent read-only work: for example, `scout` and `researcher`, or `reviewer` and `security-auditor` when their scopes do not overlap materially.
- Do not assign two agents to edit the same files at the same time.
- Keep production implementation with one `worker` unless the parent has deliberately divided the code into non-overlapping ownership areas.
- `test-engineer` may edit tests and fixtures, but must not edit production code. Coordinate test-file ownership with `worker` before parallel execution.
- Reviewers, auditors, scouts, debuggers, architects, and performance engineers are read-only. Their reports should guide a later implementation task rather than quietly turning into patches.
- The main session remains the coordinator: it resolves conflicting findings, passes context between agents, chooses which recommendations to accept, and integrates the final result.
- Do not spawn every agent for every task. Use the smallest set that reduces uncertainty or provides independent verification.

## Installation

For a project-specific team, copy the nine agent Markdown files into:

```text
<repository>/.claude/agents/
```

For agents available across projects, use:

```text
~/.claude/agents/
```

The `name` in each file's YAML frontmatter is the agent identifier. Keep those names unique within the agent scope. After installing, verify that Claude Code recognizes them (for example, with `/agents`) and invoke a small read-only test task for each new role before relying on them in a critical workflow.

## Design notes

- Tool allowlists keep read-only agents away from the dedicated `Edit` and `Write` tools. Bash remains available only where local inspection or safe diagnostics are useful, so the prompt also restricts Bash to non-mutating commands for read-only roles.
- `worker` can edit implementation files. `test-engineer` can edit tests and fixtures only; that path restriction is an instruction, not a filesystem sandbox.
- Model aliases and optional frontmatter fields should be checked against the installed Claude Code version and organization policy. The definitions use standard aliases (`haiku`, `sonnet`, `opus`) and fields documented for custom subagents.
- No agent is configured to bypass permissions, commit, push, reset, clean, or alter repository history.

Reference: [Claude Code — Create custom subagents](https://code.claude.com/docs/en/sub-agents)
