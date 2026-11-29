# 12-Week Roadmap

This is an ambitious solo build. Aim for four narrow, complete MVPs, not four enterprise platforms. Plan around 15–20 focused hours weekly; if less time is available, cut optional features, not tests or security documentation.

| Week | Focus | Exit deliverable |
|---|---|---|
| 1 | Foundation + APIShield design | Repo conventions, threat model, architecture, wireframes, CI skeleton |
| 2 | APIShield core | OpenAPI import, endpoint inventory, environments, scan model |
| 3 | APIShield verification | BOLA/IDOR and role tests, findings, report export, demo |
| 4 | AgentGuard foundation | Agent identity, tool registry, policy decision point |
| 5 | AgentGuard enforcement | Tool authorization, tenant/resource scope, approvals, audit |
| 6 | AgentGuard adversarial lab | Prompt injection/tool misuse fixtures, regression suite, case study |
| 7 | CloudScope collection | Read-only AWS collector, normalized inventory, local fixtures |
| 8 | CloudScope analysis | IAM rules, trust relationships, explainable attack-path graph |
| 9 | CloudScope evidence | Findings, remediation, export, snapshot comparison |
| 10 | ControlRoom foundation | Assets, risks, controls, framework references |
| 11 | ControlRoom assurance | Assessment, evidence, remediation, residual risk |
| 12 | Release hardening | End-to-end QA, threat review, scans, demo videos, case studies, portfolio index |

## Weekly rhythm
Plan and review acceptance criteria; implement one vertical slice; add tests; perform security review; update docs/screenshots. Do not start a new feature while a critical authorization regression remains open.

## Must-have versus optional
Must-have: working core workflow, authz, one realistic attack simulation, mitigation, automated regression test, evidence, clean setup, CI and documentation.
Optional: public hosted demo, multi-cloud, advanced graph, LLM summaries, automatic remediation, enterprise SSO.

## Final release checklist
- [ ] Each repository has product statement, architecture, threat model and screenshots.
- [ ] Clean-clone demo instructions work.
- [ ] Negative authorization and security regression tests pass.
- [ ] CI is green and no secrets are committed.
- [ ] Each project has attack → impact → mitigation → verification case study.
- [ ] Each project has a risk-oriented executive summary and honest limitations.
- [ ] Portfolio landing page links four repositories and short demos.
