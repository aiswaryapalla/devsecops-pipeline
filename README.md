# devsecops-pipeline

A GitHub Actions pipeline that runs SAST, secrets scanning, dependency and container scanning, IaC scanning and DAST on every push, then applies one security policy to all of the results.

The target is a small Notes API that is **vulnerable on purpose**: ten planted flaws, from SQL injection to a public S3 bucket, listed with their fixes in [`docs/vulnerabilities.md`](docs/vulnerabilities.md). The point is to show what each tool catches, what none of them catch, and how to turn scanner output into a decision developers can act on.

> Do not deploy the app in `app/`. It exists to be found.

## Pipeline

```mermaid
flowchart LR
    P[push / pull request] --> U[Unit + exploit tests]
    P --> S[SAST<br/>Semgrep]
    P --> G[Secrets<br/>Gitleaks, full history]
    P --> T[Dependencies + image<br/>Trivy]
    P --> C[IaC + Dockerfile<br/>Checkov]
    P --> D[DAST<br/>OWASP ZAP baseline]
    S & G & T & C --> R[(SARIF)]
    R --> CS[GitHub code scanning]
    R --> GATE{Security gate<br/>audit or enforce}
    U & D --> GATE
```

| Stage | Tool | Finds |
|---|---|---|
| SAST | Semgrep (`p/python`, `p/flask`, `p/owasp-top-ten`) | Injection, hard-coded secrets, weak crypto, debug mode |
| Secrets | Gitleaks | Credentials anywhere in git history, not just the latest commit |
| SCA | Trivy filesystem scan | Known CVEs in `requirements.txt` |
| Container | Trivy image scan | OS package CVEs in the built image |
| IaC | Checkov | Terraform and Dockerfile misconfigurations |
| DAST | OWASP ZAP baseline (passive) | Missing security headers and server version leaks on the running app |
| Exploit tests | pytest | Proof that BOLA, SQL injection and XSS actually work |

## The security gate

Every scanner writes SARIF. [`scripts/security_gate.py`](scripts/security_gate.py) reads all of it and:

- normalizes severities across tools, using GitHub's `security-severity` score when a tool provides it (Trivy does), otherwise the SARIF level;
- writes a summary table to the Actions run page;
- in **audit** mode, reports and passes; in **enforce** mode, fails the build when anything meets the threshold.

Audit is the default here because the target is meant to fail. To see the gate block a build, run the workflow manually from the Actions tab with `gate_mode: enforce`.

This mirrors how a real rollout goes: start in audit so teams see their backlog without being blocked, agree on a threshold, then enforce for new code.

## What the scanners miss

The ZAP stage is a **baseline** scan: it crawls and inspects responses but does not attack, and most routes need a token it does not have. It will not find the XSS or SQL injection. Finding those dynamically needs an authenticated active scan (`zaproxy/action-full-scan` with a context file), which is slow and only belongs against a disposable environment.

VULN-4, Broken Object Level Authorization, is the top item in the OWASP API Security Top 10, and no scanner in this pipeline flags it. The code looks fine; the bug is that it never checks who owns the note. It is caught by [`tests/test_exploits.py`](tests/test_exploits.py), which signs in as Alice and reads Bob's note. Authorization tests like that belong in every API pipeline.

## Run it locally

```bash
pip install flask pytest
python -m pytest -v tests             # gate logic + exploit proofs

# the vulnerable app
cd app && pip install -r requirements.txt && python app.py
curl -H "Authorization: Bearer token-alice" http://localhost:5000/notes/2   # Bob's note
```

## Related

- [`threat-model-notes-api`](https://github.com/aiswaryapalla/threat-model-notes-api): STRIDE threat model of this same API.
- [`api-pentest-kit`](https://github.com/aiswaryapalla/api-pentest-kit): manual API testing toolkit and report template.

## License

MIT
