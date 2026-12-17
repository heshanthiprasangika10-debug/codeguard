<div align="center">

# 🛡️ CodeGuard

**Automated Security Code Scanner (SAST) for DevSecOps pipelines**

Finds SQL injection, XSS, command injection, hardcoded secrets, weak cryptography and more in
**Python, PHP, JavaScript/TypeScript and Java**, mapped to **OWASP Top 10** and **CWE**.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-7c5cff)
![License](https://img.shields.io/badge/License-MIT-green)

![CodeGuard dashboard](docs/dashboard.png)

</div>

## ✨ Features

| Area | What CodeGuard does |
|---|---|
| 🔍 **Static analysis engine** | 40+ rules. **AST-based analysis for Python** (understands imports, aliases, keyword args) plus pattern rules for PHP, JS/TS and Java |
| 🔑 **Secret detection** | AWS / GitHub / Stripe / Google / Slack / OpenAI keys, private keys, DB URLs with passwords, hardcoded credentials. Placeholders and password hashes are ignored, and secrets are **masked** in reports |
| 📊 **Web dashboard** | Scan a public GitHub repo by URL or upload a ZIP. Security score (A–F), severity charts, trend line, top vulnerabilities, filterable findings with fix advice |
| ⚙️ **CI/CD integration** | Reusable **GitHub Action**. Fails the build on high-severity issues, uploads **SARIF** to the GitHub *Security → Code scanning* tab, and writes a summary to the job page |
| 📄 **Reports** | Console, JSON, SARIF 2.1.0, Markdown and standalone HTML |
| 🔐 **Secure by design** | Zip Slip and zip bomb protection, no-shell `git clone` with URL/branch validation, CSP and security headers, XSS-safe DOM rendering, non-root Docker image |

## 🧠 What it detects

| Category | Examples | OWASP |
|---|---|---|
| SQL / NoSQL Injection | f-string / concatenated queries, `$where` | A03 |
| Cross-Site Scripting | `echo $_GET`, `innerHTML`, `dangerouslySetInnerHTML`, autoescape off | A03 |
| Command & Code Injection | `os.system`, `shell=True`, `exec()`, `eval()`, `Runtime.exec` | A03 |
| Template Injection | `render_template_string(user_input)` | A03 |
| File Inclusion / Path Traversal | `include($_GET[...])`, `open(request...)`, `sendFile(req.query...)` | A01 |
| Insecure Deserialization | `pickle.loads`, `yaml.load`, `unserialize`, `ObjectInputStream` | A08 |
| Cryptographic Failures | MD5/SHA1, DES/ECB, `Math.random()` tokens, TLS verification disabled | A02 |
| Misconfiguration | Debug mode, CORS `*`, cookies without HttpOnly, display_errors | A05 |
| Auth Failures | JWT without signature check, `none` algorithm, hardcoded secrets | A07 |

Run `python -m codeguard rules` to see the full list.

## 🏗️ Architecture

```mermaid
flowchart LR
    A[GitHub URL / ZIP upload] --> B[FastAPI REST API]
    G[git push / PR] --> H[GitHub Action]
    B --> C[Secure workspace<br/>clone / safe unzip]
    C --> D[CodeGuard engine]
    H --> D
    D --> D1[Python AST analyzer]
    D --> D2[Regex rules<br/>PHP · JS · Java]
    D --> D3[Secret detector]
    D --> E[(SQLite)]
    E --> F[Dashboard<br/>Chart.js]
    D --> R[Reports<br/>SARIF · HTML · JSON · MD]
    R --> S[GitHub Security tab]
```

```
codeguard/
├── codeguard/            # Scanner engine (standard library only)
│   ├── scanner.py        # File discovery, pipeline, suppression
│   ├── python_ast.py     # AST-based Python analysis
│   ├── rules.py          # Pattern rules (PHP, JS/TS, Java, Python)
│   ├── secret_scanner.py # Secret & credential detection
│   ├── report.py         # Console / JSON / SARIF / Markdown / HTML
│   └── cli.py            # Command line interface
├── api/                  # FastAPI backend + SQLite persistence
├── dashboard/            # Web UI (HTML/CSS/JS + Chart.js)
├── tests/                # pytest suite + intentionally vulnerable samples
├── action.yml            # Reusable GitHub Action
├── .github/workflows/    # CI: tests + self-scan (dogfooding)
└── Dockerfile
```

## 🚀 Quick start

```bash
git clone https://github.com/heshanthiprasangika10-debug/codeguard.git
cd codeguard
python -m venv .venv
# Windows: .venv\Scripts\activate    |    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

### 1. CLI

The scanner needs no dependencies, so this works straight after cloning:

```bash
python -m codeguard scan tests/samples                 # coloured console report
python -m codeguard scan ./my-project --fail-on high   # exit code 1 if high/critical issues exist
python -m codeguard scan . --report html:report.html --report sarif:codeguard.sarif
python -m codeguard scan . --exclude "tests/*" --min-severity medium -f json
python -m codeguard rules                              # list all rules
```

### 2. Web dashboard

```bash
uvicorn api.main:app --reload
```

Open **http://localhost:8000** for the dashboard, or **http://localhost:8000/docs** for the interactive API docs.
Try scanning `https://github.com/OWASP/NodeGoat` or `https://github.com/digininja/DVWA`.

### 3. Docker

```bash
docker compose up --build      # → http://localhost:8000
```

## 🔄 Use it in any GitHub repository

Add `.github/workflows/security.yml` to your project:

```yaml
name: Security scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  codeguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: heshanthiprasangika10-debug/codeguard@v1
        with:
          fail-on: high              # critical | high | medium | low | none
          exclude: "tests/* docs/*"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: codeguard.sarif
```

Findings then appear in **Security → Code scanning**, and a summary table is added to each workflow run.

![Findings view](docs/findings.png)

## 🔌 REST API

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scans/github` | `{"repo_url": "...", "branch": "main"}` clones and scans a public repo |
| `POST` | `/api/scans/upload` | multipart `file=@project.zip` |
| `GET` | `/api/scans` | Scan history |
| `GET` | `/api/scans/{id}` | Scan with all findings |
| `GET` | `/api/scans/{id}/report.html` | Standalone HTML report |
| `GET` | `/api/scans/{id}/report.sarif` | SARIF download |
| `DELETE` | `/api/scans/{id}` | Delete a scan |
| `GET` | `/api/stats` | Totals, trend and top vulnerabilities |
| `GET` | `/api/rules` | Rule catalogue |

## 🤫 Suppressing a false positive

```python
result = eval(trusted_constant_expr)  # codeguard: ignore
```

`# nosec` and `// codeguard-ignore` are also recognised.

## 🧪 Tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

The suite covers every language's rules, false-positive regressions, secret masking, SARIF validity, CLI exit codes,
and the API's defences against Zip Slip, command/argument injection and malicious URLs.

## 📈 Security score

Each finding deducts points from 100: critical −15, high −8, medium −3, low −1.
Grades: **A** ≥ 90 · **B** ≥ 75 · **C** ≥ 60 · **D** ≥ 40 · **F** < 40.

## 🗺️ Roadmap

- [ ] Taint tracking (follow user input across functions)
- [ ] Dependency vulnerability check (OSV database)
- [ ] PR review comments on the exact changed lines
- [ ] Custom rules from a YAML config file
- [ ] More languages (Go, C#)

## ⚠️ Disclaimer

`tests/samples/` contains **intentionally vulnerable code** used for testing. Do not deploy it.
CodeGuard is a learning and portfolio project, so use it alongside established tools such as Semgrep, CodeQL or Bandit.

## 👩‍💻 Author

**Heshanthi Prasangika** · HND in Information Technology, SLIATE
[GitHub](https://github.com/heshanthiprasangika10-debug) · [LinkedIn](https://www.linkedin.com/in/heshanthi-prasangika-1610382a3/)

Licensed under the [MIT License](LICENSE).


| Dependency scan (SCA) | Checks requirements.txt, package.json and composer.json against OSV.dev (`--deps`) |
| Baseline mode | Report only NEW findings: `--write-baseline` once, then `--baseline` (adopt in old projects) |
| Taint tracking | Follows user input through variables to SQL, shell, file, HTTP and HTML sinks (Python) |