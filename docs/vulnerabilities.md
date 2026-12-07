# Planted vulnerabilities and fixes

The demo API in `app/` is vulnerable on purpose so every stage of the pipeline has something real to find. This table is the answer key: which flaw, which scanner should catch it, and how to fix it.

| ID | Flaw | CWE | Where | Expected to be caught by |
|---|---|---|---|---|
| VULN-1 | Hard-coded Flask secret key | CWE-798 | `app/app.py` | Semgrep |
| VULN-2 | Unsalted MD5 password hashes | CWE-916 | `app/app.py` | Semgrep |
| VULN-3 | SQL injection via f-string query | CWE-89 | `GET /notes/<id>` | Semgrep, exploit test |
| VULN-4 | Broken object level authorization (BOLA/IDOR) | CWE-639 | `GET /notes/<id>` | Exploit test, manual review (scanners rarely see authorization logic) |
| VULN-5 | Reflected XSS | CWE-79 | `GET /search` | Semgrep, exploit test |
| VULN-6 | OS command injection (`shell=True`) | CWE-78 | `POST /admin/ping` | Semgrep |
| VULN-7 | Debug mode, binds all interfaces | CWE-489 | `app.run(...)` | Semgrep; ZAP sees the Werkzeug server header |
| VULN-8 | Dependencies with known CVEs | CWE-1395 | `app/requirements.txt` | Trivy (filesystem) |
| VULN-9 | End-of-life base image, root user, no healthcheck | CWE-250 | `app/Dockerfile` | Trivy (image), Checkov |
| VULN-10 | Public S3 access allowed, SSH open to 0.0.0.0/0 | CWE-284 | `infra/main.tf` | Checkov |

VULN-4 is the important lesson: the most damaging API flaw in the OWASP API Top 10 (API1:2023, Broken Object Level Authorization) is the one automated scanners are worst at. It is caught here by a test that logs in as Alice and reads Bob's note. Pipelines need tests like that alongside the scanners.

## Fixes

### VULN-3 and VULN-4: parameterized query with an owner check

```python
@app.get("/notes/<int:note_id>")
def get_note(note_id):
    user_id = current_user()
    if user_id is None:
        return {"error": "unauthorized"}, 401
    row = db().execute(
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, user_id)
    ).fetchone()
    if row is None:
        return {"error": "not found"}, 404   # same answer for "not yours" and "missing"
    return dict(row)
```

Returning 404 rather than 403 for someone else's note avoids confirming that the ID exists.

### VULN-1: secret from the environment

```python
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]  # fail fast if unset
```

Store the value in a secrets manager (AWS Secrets Manager, GitHub Actions secrets) and rotate it.

### VULN-2: a password hashing function built for passwords

```python
from werkzeug.security import generate_password_hash, check_password_hash
generate_password_hash("alice123")  # scrypt with a per-password salt
```

### VULN-5: let the template engine escape output

```python
from flask import render_template_string
return render_template_string("<h1>Results for {{ q }}</h1>", q=q)
```

### VULN-6: no shell, validated input

```python
import ipaddress
ip = str(ipaddress.ip_address(request.json["host"]))   # raises on anything else
subprocess.run(["ping", "-c", "1", ip], capture_output=True, text=True, timeout=5)
```

### VULN-7: production server, debug off

```dockerfile
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app:app"]
```

### VULN-8 and VULN-9: current dependencies and a hardened image

```dockerfile
FROM python:3.12-slim
RUN useradd --create-home appuser
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
USER appuser
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')"
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app:app"]
```

Pin to current patched versions and let Dependabot keep them current.

### VULN-10: private bucket, no public SSH

Set all four `block_*`/`ignore_*`/`restrict_*` flags to `true`, and replace the SSH rule with AWS Systems Manager Session Manager, which needs no inbound port at all.
