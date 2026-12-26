/**
 * SecureFlow CLI Rule Explanation Engine (#2142)
 *
 * Provides offline rule documentation, severity descriptions, vulnerable and fixed
 * code examples, further reading links, rule discovery (--list), and fuzzy matching
 * for typos without requiring an AI API key or network access.
 */

import type { Severity } from "./scanner.js";

export interface RuleExplanation {
  id: string;
  name: string;
  severity: Severity;
  category: string;
  description: string;
  vulnerableExample: string;
  fixedExample: string;
  links: string[];
  aliases?: string[];
  languages?: string[];
}

export const ALL_BUILTIN_RULES: RuleExplanation[] = [
  // ── Core Scanner & Secret Logging ──────────────────────────────────────────
  {
    id: "SECUREFLOW-000",
    name: "Generic Secret Logging in Console",
    severity: "HIGH",
    category: "Secret Protection",
    description:
      "Potential secret, password, or sensitive token passed directly into console logging statements, which can leak credentials into build artifacts, system logs, or third-party log collectors.",
    vulnerableExample:
      '// Unredacted sensitive token logged\nconsole.log("Authorization header:", clientToken);\nconsole.error("Authentication failed for secret:", secretKey);',
    fixedExample:
      '// Redacted or safe context logging\nconsole.log("Authorization header:", maskSecret(clientToken));\nconsole.error("Authentication failed for user ID:", userId);',
    links: [
      "https://cwe.mitre.org/data/definitions/532.html",
      "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html",
    ],
    aliases: ["console-secret-logging", "generic-secret-logging"],
  },
  {
    id: "SECUREFLOW-001",
    name: "Environment Variable Secret Logging",
    severity: "HIGH",
    category: "Secret Protection",
    description:
      "Logging process.env or other environment variable getters into console methods exposes database credentials, API keys, and server secrets in standard output or CI build transcripts.",
    vulnerableExample:
      '// Environment secrets leaked to output\nconsole.log("Database connection string:", process.env.DATABASE_URL);\nconsole.info("Configured secrets:", process.env.AUTH_SECRET);',
    fixedExample:
      '// Safe redaction or verify presence without printing values\nconsole.log("DATABASE_URL configured:", Boolean(process.env.DATABASE_URL));\nlogger.info("Service initialized with secure environment settings");',
    links: ["https://cwe.mitre.org/data/definitions/532.html", "https://12factor.net/config"],
    aliases: ["environment-variable", "SEC_ENV_VAR_LOGGING"],
  },
  {
    id: "SECUREFLOW-002",
    name: "Secret Identifier Console Logging",
    severity: "HIGH",
    category: "Secret Protection",
    description:
      "Variables with identifier names matching passwords, tokens, API keys, private keys, or credentials passed into console calls risk accidental exposure in production logs.",
    vulnerableExample:
      "// Secret-named parameters output to console\nfunction authenticate(apiKey: string, secretHash: string) {\n  console.log(`Connecting with apiKey: ${apiKey}, secret: ${secretHash}`);\n}",
    fixedExample:
      "// Sanitize or avoid logging credentials\nfunction authenticate(apiKey: string, secretHash: string) {\n  console.log(`Authenticating apiKey ending in ...${apiKey.slice(-4)}`);\n}",
    links: [
      "https://cwe.mitre.org/data/definitions/312.html",
      "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure",
    ],
    aliases: ["secret-named-identifier", "SEC_SECRET_IDENTIFIER_LOGGING"],
  },

  // ── AST Semantic Taint Analysis ────────────────────────────────────────────
  {
    id: "SECUREFLOW-010",
    name: "Dynamic Database Query Taint Sink",
    severity: "CRITICAL",
    category: "AST Semantic Analysis",
    description:
      "Unescaped taint flow (environment variables, user input, or sensitive parameters) concatenated into dynamic SQL or database query sinks without parameterization, risking SQL injection.",
    vulnerableExample:
      '// Untrusted variable concatenated into raw SQL\nconst query = "SELECT * FROM users WHERE email = \'" + userEmail + "\'";\nawait db.query(query);',
    fixedExample:
      '// Parameterized prepared query\nawait db.query("SELECT * FROM users WHERE email = $1", [userEmail]);',
    links: [
      "https://cwe.mitre.org/data/definitions/89.html",
      "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    ],
    aliases: ["SQL-INJECTION-TAINT", "DB-TAINT-SINK"],
  },
  {
    id: "SECUREFLOW-011",
    name: "Credential Taint Passed to Console Logging",
    severity: "HIGH",
    category: "AST Semantic Analysis",
    description:
      "Semantic taint analysis identified a sensitive environment variable or credential variable propagating through string templates, concatenation, or assignments into a console logging sink.",
    vulnerableExample:
      '// Tainted credential propagated through template string\nconst token = process.env.SECRET_TOKEN;\nconst msg = `Bearer: ${token}`;\nconsole.warn("Auth token generated:", msg);',
    fixedExample:
      '// Redact or mask before logging\nconst token = process.env.SECRET_TOKEN;\nconsole.warn("Auth token generated for deployment (redacted)");',
    links: [
      "https://cwe.mitre.org/data/definitions/532.html",
      "https://cwe.mitre.org/data/definitions/200.html",
    ],
    aliases: ["CONSOLE-TAINT-LOGGING"],
  },
  {
    id: "SECUREFLOW-012",
    name: "Shell Execution Taint Sink",
    severity: "CRITICAL",
    category: "AST Semantic Analysis",
    description:
      "Unescaped variables or user inputs flow directly into shell execution functions (exec, execSync, spawn with shell: true), permitting arbitrary command injection on the host system.",
    vulnerableExample:
      '// Command concatenation with untrusted input\nimport { execSync } from "child_process";\nexecSync("git checkout " + branchName);',
    fixedExample:
      '// Safe execution without shell interpolation or with argument arrays\nimport { execFileSync } from "child_process";\nexecFileSync("git", ["checkout", branchName]);',
    links: [
      "https://cwe.mitre.org/data/definitions/78.html",
      "https://cheatsheetseries.owasp.org/cheatsheets/Command_Injection_Defense_Cheat_Sheet.html",
    ],
    aliases: ["COMMAND-INJECTION-TAINT", "SHELL-TAINT-SINK"],
  },

  // ── CI/CD Workflows ────────────────────────────────────────────────────────
  {
    id: "WORKFLOW-UNPINNED-ACTION",
    name: "Action Not Pinned to Full Commit SHA",
    severity: "MEDIUM",
    category: "CI/CD Security",
    description:
      "GitHub Action is referenced by a mutable tag or branch (e.g. @v1, @main) instead of an immutable 40-character commit SHA, exposing workflows to supply-chain attacks if the repository or tag is compromised.",
    vulnerableExample: "steps:\n  - name: Checkout Code\n    uses: actions/checkout@v4",
    fixedExample:
      "steps:\n  - name: Checkout Code\n    uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1",
    links: [
      "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",
      "https://cwe.mitre.org/data/definitions/829.html",
    ],
    aliases: ["UNPINNED_ACTION", "UNPINNED-ACTION"],
  },
  {
    id: "WORKFLOW-PR-TARGET-CHECKOUT",
    name: "PR Target Trigger with Head Checkout",
    severity: "CRITICAL",
    category: "CI/CD Security",
    description:
      "The pull_request_target event runs in the context of the base repository with read/write tokens and access to secrets. Checking out the PR head allows arbitrary, untrusted pull request code to execute with repository secrets.",
    vulnerableExample:
      "on: pull_request_target\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}",
    fixedExample:
      "on: pull_request\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4",
    links: [
      "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
      "https://cwe.mitre.org/data/definitions/250.html",
    ],
    aliases: ["PULL_REQUEST_TARGET_CHECKOUT", "PR-TARGET-CHECKOUT"],
  },
  {
    id: "WORKFLOW-PERMISSIONS-BROAD-OR-MISSING",
    name: "Missing or Overly Broad Workflow Permissions",
    severity: "HIGH",
    category: "CI/CD Security",
    description:
      "Workflows without an explicit permissions block inherit default write permissions for all scopes, or specify permissions: write-all, violating the principle of least privilege.",
    vulnerableExample:
      "name: CI\non: push\n# Missing permissions block (inherits write permissions for GITHUB_TOKEN)\njobs:\n  test:\n    runs-on: ubuntu-latest",
    fixedExample:
      "name: CI\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest",
    links: [
      "https://docs.github.com/en/actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token",
      "https://cwe.mitre.org/data/definitions/276.html",
    ],
    aliases: ["PERMISSIONS_BROAD_OR_MISSING", "WORKFLOW-PERMISSIONS"],
  },
  {
    id: "WORKFLOW-SCRIPT-INJECTION",
    name: "Untrusted Event Context in Run Step",
    severity: "HIGH",
    category: "CI/CD Security",
    description:
      "Inline expansion of untrusted event data (${{ github.event.issue.title }}, etc.) directly in run: commands allows attackers to escape string bounds and execute arbitrary shell commands.",
    vulnerableExample:
      'steps:\n  - name: Print Title\n    run: echo "PR title: ${{ github.event.pull_request.title }}"',
    fixedExample:
      'steps:\n  - name: Print Title\n    env:\n      PR_TITLE: ${{ github.event.pull_request.title }}\n    run: echo "PR title: $PR_TITLE"',
    links: [
      "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections",
      "https://cwe.mitre.org/data/definitions/78.html",
    ],
    aliases: ["SCRIPT_INJECTION", "WORKFLOW-INJECTION"],
  },
  {
    id: "WORKFLOW-SECRETS-INHERIT-THIRD-PARTY",
    name: "Inheriting Secrets in Third-Party Reusable Workflow",
    severity: "HIGH",
    category: "CI/CD Security",
    description:
      "Passing secrets: inherit to third-party or untrusted external reusable workflows transmits all repository secrets to external workflows without fine-grained scoping.",
    vulnerableExample:
      "jobs:\n  call-external:\n    uses: external-org/workflow/.github/workflows/reusable.yml@main\n    secrets: inherit",
    fixedExample:
      "jobs:\n  call-external:\n    uses: external-org/workflow/.github/workflows/reusable.yml@sha\n    secrets:\n      API_TOKEN: ${{ secrets.SPECIFIC_API_TOKEN }}",
    links: [
      "https://docs.github.com/en/actions/using-workflows/reusing-workflows#passing-secrets-to-nested-workflows",
    ],
    aliases: ["SECRETS_INHERIT_THIRD_PARTY"],
  },

  // ── Infrastructure as Code & Containers ────────────────────────────────────
  {
    id: "IAC-DOCKERFILE-USER-ROOT",
    name: "Dockerfile Running as Root User",
    severity: "HIGH",
    category: "Container Security",
    description:
      "Container images without a non-root USER instruction execute entrypoints and applications with root privileges (UID 0), increasing blast radius in the event of container breakout.",
    vulnerableExample: 'FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nCMD ["node", "server.js"]',
    fixedExample:
      'FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nUSER node\nCMD ["node", "server.js"]',
    links: [
      "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user",
      "https://cwe.mitre.org/data/definitions/250.html",
    ],
    aliases: ["IAC_DOCKERFILE_USER_ROOT", "DOCKERFILE-ROOT"],
  },
  {
    id: "IAC-DOCKERFILE-SECRET-ENV-ARG",
    name: "Secrets in Dockerfile ENV or ARG",
    severity: "HIGH",
    category: "Container Security",
    description:
      "Credentials, tokens, or private keys declared in Dockerfile ENV or ARG instructions are permanently baked into intermediate image layers and visible via docker inspect or docker history.",
    vulnerableExample:
      "ARG GITHUB_TOKEN=ghp_secretToken12345\nENV DATABASE_PASSWORD=SuperSecretPass123",
    fixedExample:
      "# Pass secrets at build time using BuildKit secret mounts\n# syntax=docker/dockerfile:1\nRUN --mount=type=secret,id=gh_token npm install",
    links: [
      "https://docs.docker.com/build/building/secrets/",
      "https://cwe.mitre.org/data/definitions/798.html",
    ],
    aliases: ["IAC_DOCKERFILE_SECRET_ENV_ARG", "DOCKERFILE-SECRET"],
  },
  {
    id: "IAC-DOCKERFILE-CURL-PIPE-SHELL",
    name: "Piping Downloads into Shell in Dockerfile",
    severity: "HIGH",
    category: "Container Security",
    description:
      "Downloading remote scripts via curl or wget and piping directly into sh or bash without cryptographic checksum verification allows MITM attackers to compromise the image build.",
    vulnerableExample: "RUN curl -fsSL https://example.com/install.sh | sh",
    fixedExample:
      "RUN curl -fsSL -o install.sh https://example.com/install.sh \\\n    && echo 'expected_sha256_hash install.sh' | sha256sum -c - \\\n    && sh install.sh && rm install.sh",
    links: ["https://cwe.mitre.org/data/definitions/494.html"],
    aliases: ["IAC_DOCKERFILE_CURL_PIPE_SHELL", "DOCKERFILE-CURL-PIPE"],
  },
  {
    id: "IAC-LATEST-IMAGE-TAG",
    name: "Container Image Tagged with Latest or Mutable Tag",
    severity: "MEDIUM",
    category: "Container Security",
    description:
      "Using the :latest tag or omitting image tags causes non-deterministic deployments and exposes infrastructure to unexpected breaking changes or malicious upstream tag overwrites.",
    vulnerableExample: "FROM python:latest\n# or in Kubernetes\nimage: nginx:latest",
    fixedExample:
      "FROM python:3.11.8-slim-bookworm\n# or in Kubernetes with SHA\nimage: nginx:1.25.4@sha256:6db391d1c0cfb30588ba0bf2bbedd037c08f2f874f6f4b66e53da913043139a0",
    links: ["https://kubernetes.io/docs/concepts/configuration/overview/#container-images"],
    aliases: ["IAC_LATEST_IMAGE_TAG", "LATEST-IMAGE-TAG"],
  },
  {
    id: "IAC-DOCKER-SOCKET-MOUNT",
    name: "Mounting the Docker Daemon Socket",
    severity: "CRITICAL",
    category: "Container Security",
    description:
      "Mounting /var/run/docker.sock into a container gives container processes full root access to the host Docker daemon, equivalent to root access on the host operating system.",
    vulnerableExample: "volumes:\n  - /var/run/docker.sock:/var/run/docker.sock",
    fixedExample:
      "# Avoid mounting Docker daemon socket; use containerized build tools like Kaniko\n# or communicate via an authenticated, TLS-secured remote Docker API.",
    links: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/250.html",
    ],
    aliases: ["IAC_DOCKER_SOCKET_MOUNT", "DOCKER-SOCKET-MOUNT"],
  },
  {
    id: "IAC-COMPOSE-PRIVILEGED-CONTAINER",
    name: "Privileged Container in Docker Compose",
    severity: "CRITICAL",
    category: "Container Security",
    description:
      "Setting privileged: true disables all Linux kernel namespaces, cgroups, and seccomp restrictions, giving container processes direct hardware and kernel capabilities.",
    vulnerableExample: "services:\n  app:\n    image: my-service:1.0\n    privileged: true",
    fixedExample:
      "services:\n  app:\n    image: my-service:1.0\n    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE",
    links: [
      "https://docs.docker.com/engine/security/",
      "https://cwe.mitre.org/data/definitions/250.html",
    ],
    aliases: ["IAC_COMPOSE_PRIVILEGED_CONTAINER", "COMPOSE-PRIVILEGED"],
  },
  {
    id: "IAC-K8S-PRIVILEGED-CONTAINER",
    name: "Privileged Container in Kubernetes Pod",
    severity: "CRITICAL",
    category: "Container Security",
    description:
      "Containers running with securityContext.privileged: true possess full access to the host node's kernel devices and capabilities, effectively bypassing container isolation.",
    vulnerableExample: "securityContext:\n  privileged: true",
    fixedExample:
      'securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]',
    links: [
      "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
      "https://cwe.mitre.org/data/definitions/250.html",
    ],
    aliases: ["IAC_K8S_PRIVILEGED_CONTAINER", "K8S-PRIVILEGED"],
  },
  {
    id: "IAC-K8S-HOSTPATH-VOLUME",
    name: "HostPath Volume Mount in Kubernetes",
    severity: "HIGH",
    category: "Container Security",
    description:
      "Mounting host filesystem paths (hostPath) allows pods to read and write sensitive host system files, certificates, configuration, or socket endpoints.",
    vulnerableExample: "volumes:\n  - name: host-root\n    hostPath:\n      path: /",
    fixedExample:
      "volumes:\n  - name: app-storage\n    persistentVolumeClaim:\n      claimName: my-pvc",
    links: ["https://kubernetes.io/docs/concepts/storage/volumes/#hostpath"],
    aliases: ["IAC_K8S_HOSTPATH_VOLUME", "K8S-HOSTPATH"],
  },
  {
    id: "IAC-TF-OPEN-INGRESS",
    name: "Open Ingress (0.0.0.0/0) in Terraform Security Group",
    severity: "HIGH",
    category: "Cloud Infrastructure",
    description:
      "Allowing unrestricted ingress from 0.0.0.0/0 on sensitive administrative or database ports (SSH 22, RDP 3389, PostgreSQL 5432, MySQL 3306) exposes services to public probing and brute-force attacks.",
    vulnerableExample:
      'ingress {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}',
    fixedExample:
      'ingress {\n  from_port   = 22\n  to_port     = 22\n  protocol    = "tcp"\n  cidr_blocks = ["10.0.0.0/16"] # Restricted corporate CIDR\n}',
    links: [
      "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-rules.html",
      "https://cwe.mitre.org/data/definitions/284.html",
    ],
    aliases: ["IAC_TF_OPEN_INGRESS", "TF-OPEN-INGRESS"],
  },
  {
    id: "IAC-TF-PUBLIC-S3-ACL",
    name: "Public S3 Bucket ACL in Terraform",
    severity: "HIGH",
    category: "Cloud Infrastructure",
    description:
      "Configuring S3 bucket ACLs to public-read, public-read-write, or website permits anonymous public access to bucket objects without authentication.",
    vulnerableExample:
      'resource "aws_s3_bucket_acl" "example" {\n  bucket = aws_s3_bucket.example.id\n  acl    = "public-read"\n}',
    fixedExample:
      'resource "aws_s3_bucket_acl" "example" {\n  bucket = aws_s3_bucket.example.id\n  acl    = "private"\n}',
    links: [
      "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
      "https://cwe.mitre.org/data/definitions/732.html",
    ],
    aliases: ["IAC_TF_PUBLIC_S3_ACL", "TF-PUBLIC-S3"],
  },
  {
    id: "IAC-TF-UNENCRYPTED-STORAGE",
    name: "Unencrypted Storage Resource in Terraform",
    severity: "MEDIUM",
    category: "Cloud Infrastructure",
    description:
      "Provisioning EBS volumes, S3 buckets, or RDS instances without server-side encryption leaves sensitive at-rest data vulnerable in storage media snapshots.",
    vulnerableExample: 'resource "aws_ebs_volume" "example" {\n  encrypted = false\n}',
    fixedExample:
      'resource "aws_ebs_volume" "example" {\n  encrypted   = true\n  kms_key_id  = aws_kms_key.app.arn\n}',
    links: [
      "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html",
      "https://cwe.mitre.org/data/definitions/311.html",
    ],
    aliases: ["IAC_TF_UNENCRYPTED_STORAGE", "TF-UNENCRYPTED-STORAGE"],
  },

  // ── Dangerous Source Patterns ──────────────────────────────────────────────
  {
    id: "PATTERN-PYTHON-TLS-VERIFY-DISABLED",
    name: "Python TLS Certificate Verification Disabled",
    severity: "HIGH",
    category: "Cryptographic Practices",
    description:
      "Disabling SSL/TLS certificate validation (verify=False in requests, urllib3, or httpx) permits Man-in-the-Middle (MITM) attackers to intercept or manipulate HTTPS network traffic.",
    vulnerableExample:
      '# TLS verification explicitly disabled\nresponse = requests.get("https://api.internal/data", verify=False)',
    fixedExample:
      '# Enforce valid TLS certificates\nresponse = requests.get("https://api.internal/data", verify=True)',
    links: [
      "https://cwe.mitre.org/data/definitions/295.html",
      "https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification",
    ],
    aliases: ["SEC_PY_TLS_VERIFY_DISABLED"],
  },
  {
    id: "PATTERN-PYTHON-UNSAFE-YAML-LOAD",
    name: "Python Unsafe YAML Deserialization",
    severity: "CRITICAL",
    category: "Deserialization",
    description:
      "Invoking yaml.load() without SafeLoader allows arbitrary Python object instantiation and code execution from untrusted YAML documents.",
    vulnerableExample: "import yaml\nconfig = yaml.load(raw_yaml_string)  # Unsafe Loader",
    fixedExample: "import yaml\nconfig = yaml.safe_load(raw_yaml_string)",
    links: [
      "https://cwe.mitre.org/data/definitions/502.html",
      "https://pyyaml.org/wiki/PyYAMLDocumentation",
    ],
    aliases: ["SEC_PY_UNSAFE_YAML_LOAD"],
  },
  {
    id: "PATTERN-PYTHON-UNSAFE-PICKLE",
    name: "Python Arbitrary Code Execution via Pickle",
    severity: "CRITICAL",
    category: "Deserialization",
    description:
      "The pickle module is not secure against erroneous or maliciously constructed data. Unpickling untrusted data allows arbitrary Python bytecode and shell execution.",
    vulnerableExample: "import pickle\ndata = pickle.loads(untrusted_user_input)",
    fixedExample: "import json\ndata = json.loads(untrusted_user_input)",
    links: [
      "https://docs.python.org/3/library/pickle.html",
      "https://cwe.mitre.org/data/definitions/502.html",
    ],
    aliases: ["SEC_PY_UNSAFE_PICKLE"],
  },
  {
    id: "PATTERN-PYTHON-DEBUG-ENABLED",
    name: "Debug Mode Enabled in Production Framework",
    severity: "HIGH",
    category: "Application Security",
    description:
      "Enabling DEBUG = True in Flask or Django exposes interactive debuggers (such as Werkzeug) and stack traces revealing source code and environment variables to users.",
    vulnerableExample: "app.run(debug=True)\n# or in Django settings.py\nDEBUG = True",
    fixedExample: 'DEBUG = os.environ.get("FLASK_ENV") == "development"\napp.run(debug=DEBUG)',
    links: [
      "https://cwe.mitre.org/data/definitions/215.html",
      "https://flask.palletsprojects.com/en/latest/debugging/",
    ],
    aliases: ["SEC_PY_DEBUG_ENABLED"],
  },
  {
    id: "PATTERN-JS-TLS-REJECT-UNAUTHORIZED",
    name: "Node.js TLS Certificate Rejection Disabled",
    severity: "HIGH",
    category: "Cryptographic Practices",
    description:
      "Setting rejectUnauthorized: false in https / tls options or setting NODE_TLS_REJECT_UNAUTHORIZED='0' disables global TLS validation, enabling eavesdropping.",
    vulnerableExample:
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst agent = new https.Agent({ rejectUnauthorized: false });",
    fixedExample:
      "// Use trusted certificates and remove rejectUnauthorized: false\nconst agent = new https.Agent({ ca: trustedCaCertificates });",
    links: [
      "https://cwe.mitre.org/data/definitions/295.html",
      "https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue",
    ],
    aliases: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"],
  },
  {
    id: "PATTERN-JS-EVAL-USAGE",
    name: "JavaScript Dangerous eval() Execution",
    severity: "CRITICAL",
    category: "Code Injection",
    description:
      "Invoking eval() executes arbitrary strings in the current scope with full caller privileges, creating severe code injection and XSS vulnerabilities.",
    vulnerableExample: "const result = eval(userSuppliedExpression);",
    fixedExample:
      "// Use structured JSON parsing or safe calculation parser\nconst result = JSON.parse(userSuppliedJson);",
    links: [
      "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_eval!",
      "https://cwe.mitre.org/data/definitions/95.html",
    ],
    aliases: ["SEC_JS_EVAL_USAGE"],
  },
  {
    id: "PATTERN-JS-DANGEROUS-INNER-HTML",
    name: "Dangerous innerHTML or dangerouslySetInnerHTML XSS",
    severity: "HIGH",
    category: "Web Security",
    description:
      "Injecting unsanitized HTML via innerHTML or React dangerouslySetInnerHTML permits cross-site scripting (XSS) attacks by executing injected script tags.",
    vulnerableExample:
      "element.innerHTML = userContent;\n<div dangerouslySetInnerHTML={{ __html: userBio }} />",
    fixedExample:
      'import DOMPurify from "dompurify";\nelement.textContent = userContent;\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userBio) }} />',
    links: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/79.html",
    ],
    aliases: ["SEC_JS_DANGEROUS_INNER_HTML"],
  },
  {
    id: "PATTERN-SHELL-CHMOD-777",
    name: "Overly Permissive File Permissions (chmod 777)",
    severity: "MEDIUM",
    category: "Filesystem Security",
    description:
      "Assigning 777 permissions grants full read, write, and execute permissions to all users on the system, risking unauthorized tampering or execution.",
    vulnerableExample: "chmod -R 777 /var/app/data",
    fixedExample: "chmod 750 /var/app/data\nchmod 640 /var/app/data/*.conf",
    links: ["https://cwe.mitre.org/data/definitions/732.html"],
    aliases: ["SEC_SHELL_CHMOD_777"],
  },
  {
    id: "PATTERN-SHELL-CURL-PIPE-SH",
    name: "Shell Script Piping Untrusted Download to Shell",
    severity: "HIGH",
    category: "Supply Chain",
    description:
      "Piping curl or wget output directly to sh or bash executes unverified code without integrity validation or checksum matching.",
    vulnerableExample: "curl -sSL https://install.get.docker.com | sudo sh",
    fixedExample:
      "curl -sSL -o install.sh https://install.get.docker.com\n# Validate SHA256 checksum against signed source before executing\nsh install.sh",
    links: ["https://cwe.mitre.org/data/definitions/494.html"],
    aliases: ["SEC_SHELL_CURL_PIPE_SH"],
  },

  // ── Web Application & Network Security ─────────────────────────────────────
  {
    id: "SSRF-HTTP-REQUEST",
    name: "Server-Side Request Forgery via Unvalidated URL",
    severity: "HIGH",
    category: "Web Security",
    languages: ["JavaScript/TypeScript", "Python", "Java (Spring/Servlet)", "Go (net/http, Gin)"],
    description:
      "Making outgoing HTTP requests using client-provided URLs without IP allowlisting or loopback/private address filtering allows internal service enumeration and cloud metadata theft across JS/TS (fetch, axios), Python (requests, httpx), Java (RestTemplate, WebClient, HttpClient, URL.openConnection), and Go (net/http).",
    vulnerableExample:
      '// Java / Spring\nreturn restTemplate.getForObject(url, String.class);\n// Go (net/http)\nresp, err := http.Get(r.URL.Query().Get("url"))',
    fixedExample:
      "// Java / Spring\nURI parsed = URI.create(url);\nif (!ALLOWED_HOSTS.contains(parsed.getHost())) throw new IllegalArgumentException();\nInetAddress addr = InetAddress.getByName(parsed.getHost());\nif (addr.isSiteLocalAddress() || addr.isLoopbackAddress()) throw new SecurityException();\nreturn restTemplate.getForObject(url, String.class);",
    links: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/918.html",
    ],
    aliases: ["SSRF", "SEC_SSRF"],
  },
  {
    id: "SSTI-TEMPLATE-INJECTION",
    name: "Server-Side Template Injection (Jinja2, Mako, EJS, Pug, Handlebars)",
    severity: "HIGH",
    category: "Injection Security",
    languages: ["Python (Flask, Jinja2, Mako)", "JavaScript/TypeScript (EJS, Pug, Handlebars)"],
    description:
      "Rendering request-derived or concatenated strings as template source in render_template_string, Template(...), ejs.render, pug.render, handlebars.compile, or eval-style helpers exposes server code execution (CWE-1336). Always pass untrusted input as template context variables inside a sandboxed or precompiled template environment.",
    vulnerableExample:
      "// EJS / Python SSTI\nejs.render(`<h1>Hello ${req.query.name}</h1>`);\nreturn render_template_string(f\"<h1>Hello {request.args.get('name')}</h1>\")",
    fixedExample:
      '// Pass user input as template variables only + use SandboxedEnvironment\nconst html = ejs.render("<h1>Hello <%= name %></h1>", { name: req.query.name });\ntemplate = SandboxedEnvironment(autoescape=True).from_string("<h1>Hello {{ name }}</h1>")\nreturn template.render(name=request.args.get("name", ""))',
    links: [
      "https://cwe.mitre.org/data/definitions/1336.html",
      "https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html",
    ],
    aliases: [
      "SSTI",
      "SEC_SSTI_PYTHON_TEMPLATE_INJECTION",
      "SEC_SSTI_NODE_TEMPLATE_INJECTION",
      "CWE-1336",
    ],
  },
  {
    id: "OPEN-REDIRECT",
    name: "Unvalidated Open URL Redirection",
    severity: "MEDIUM",
    category: "Web Security",
    languages: [
      "JavaScript/TypeScript",
      "Python",
      "Java (Spring/Servlet)",
      "Go (net/http, Gin, Echo, Fiber)",
    ],
    description:
      'Redirecting users to untrusted, parameter-supplied URLs facilitates phishing attacks across Express, Flask/Django/FastAPI, Java Spring/Servlet ("redirect:" + ..., RedirectView, sendRedirect), and Go (http.Redirect, Gin/Echo/Fiber c.Redirect).',
    vulnerableExample:
      '// Express / Node\napp.get("/login", (req, res) => {\n  res.redirect(req.query.returnUrl);\n});\n// Java Spring\nreturn "redirect:" + next;\n// Go\nhttp.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)',
    fixedExample:
      '// Relative single-slash guard or host allowlist\nif (target.startsWith("/") && !target.startsWith("//")) {\n  return res.redirect(target);\n}',
    links: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
      "https://cwe.mitre.org/data/definitions/601.html",
    ],
    aliases: ["OPEN_REDIRECT", "SEC_OPEN_REDIRECT"],
  },
  {
    id: "CORS-WILDCARD-WITH-CREDENTIALS",
    name: "CORS Wildcard Origin with Credentials Allowed",
    severity: "HIGH",
    category: "Web Security",
    languages: [
      "JavaScript/TypeScript",
      "Python",
      "Java (Spring/Servlet)",
      "Go (net/http, Gin, Echo, Fiber)",
    ],
    description:
      "Reflecting arbitrary Origin headers or allowing wildcards alongside credentials permits third-party sites to read authenticated responses across Express, Flask/Django/FastAPI, Spring (CorsRegistry, @CrossOrigin), and Go (net/http, Gin cors.Config).",
    vulnerableExample:
      '// Spring MVC\nregistry.addMapping("/api/**").allowedOrigins("*").allowCredentials(true);\n// Go Gin CORS\ncors.Config{ AllowOrigins: []string{"*"}, AllowCredentials: true }',
    fixedExample:
      '// Explicit origin allowlist\nregistry.addMapping("/api/**").allowedOrigins("https://app.secureflow.dev").allowCredentials(true);',
    links: [
      "https://portswigger.net/web-security/cors",
      "https://cwe.mitre.org/data/definitions/942.html",
    ],
    aliases: [
      "CORS_WILDCARD_CREDENTIALS",
      "SEC_CORS_WILDCARD_CREDENTIALS",
      "SEC_CORS_ORIGIN_REFLECTION",
    ],
  },
  {
    id: "COOKIE-MISSING-SECURITY-FLAGS",
    name: "Cookie Missing HttpOnly, Secure, or SameSite Flags",
    severity: "MEDIUM",
    category: "Web Security",
    languages: [
      "JavaScript/TypeScript",
      "Python",
      "Java (Spring/Servlet)",
      "Go (net/http, Gin, Echo, Fiber)",
    ],
    description:
      "Setting session cookies without HttpOnly, Secure, or SameSite flags leaves cookies susceptible to XSS and CSRF theft across Express, Flask/Django/FastAPI, Java (ResponseCookie, Servlet Cookie), and Go (http.Cookie, Gin c.SetCookie, fiber.Cookie).",
    vulnerableExample:
      '// Go net/http\nhttp.SetCookie(w, &http.Cookie{ Name: "session", Value: token, Path: "/" })\n// Java Spring\nResponseCookie.from("session", token).path("/").build()',
    fixedExample:
      '// Go net/http\nhttp.SetCookie(w, &http.Cookie{ Name: "session", Value: token, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode })',
    links: [
      "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#cookies-attributes",
      "https://cwe.mitre.org/data/definitions/614.html",
    ],
    aliases: [
      "COOKIE_MISSING_SECURE",
      "COOKIE_MISSING_HTTPONLY",
      "SEC_COOKIE_MISSING_HTTPONLY",
      "SEC_COOKIE_MISSING_SECURE",
      "SEC_COOKIE_MISSING_SAMESITE",
    ],
  },
  {
    id: "DEPENDENCY-TYPOSQUAT",
    name: "Potentially Typosquatted Dependency",
    severity: "HIGH",
    category: "Supply Chain",
    description:
      "Dependency package name has an edit distance of 1 or 2 from a popular, trusted registry package (e.g. crossenv vs cross-env), indicating possible typosquatting.",
    vulnerableExample: '// package.json\n"dependencies": {\n  "crossenv": "^7.0.3"\n}',
    fixedExample: '// package.json\n"dependencies": {\n  "cross-env": "^7.0.3"\n}',
    links: ["https://cwe.mitre.org/data/definitions/1357.html"],
    aliases: ["DEPENDENCY_TYPOSQUAT"],
  },

  // ── QNX 8.0 Build Provenance & Security ────────────────────────────────────
  {
    id: "QNX-BUILD-001",
    name: "qcc Target Selected Without Compiler Version",
    severity: "LOW",
    category: "QNX Provenance",
    description:
      "qcc compiler target specified without pinning an explicit compiler version, causing builds to depend on whichever default compiler is installed on the host.",
    vulnerableExample: "qcc -Vgcc_ntox86_64 -o binary main.c",
    fixedExample: "qcc -V12.2.0,gcc_ntox86_64 -o binary main.c",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/q/qcc.html",
    ],
    aliases: ["QNX_BUILD_001"],
  },
  {
    id: "QNX-BUILD-002",
    name: "Compiler Invoked Without Target Architecture",
    severity: "MEDIUM",
    category: "QNX Provenance",
    description:
      "Compiler command invoked without an explicit target architecture, defaulting to host architecture and breaking cross-compilation reproducibility.",
    vulnerableExample: "qcc -c main.c",
    fixedExample: "qcc -V12.2.0,gcc_ntox86_64 -c main.c",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/q/qcc.html",
    ],
    aliases: ["QNX_BUILD_002"],
  },
  {
    id: "QNX-SECRET-001",
    name: "Credential Written on QNX Command Line",
    severity: "HIGH",
    category: "QNX Security",
    description:
      "Passing passwords or license keys (-myqnx.password) on command lines exposes secrets in process tables (/proc) and shell histories.",
    vulnerableExample: "qnxsoftwarecenter_clt install package -myqnx.password=MySecretPass",
    fixedExample:
      "# Pass credentials via protected configuration file\nqnxsoftwarecenter_clt install package @/etc/qnx-auth.opts",
    links: ["https://cwe.mitre.org/data/definitions/214.html"],
    aliases: ["QNX_SECRET_001"],
  },
  {
    id: "QNX-SECRET-002",
    name: "Private Key Embedded in Build File",
    severity: "CRITICAL",
    category: "QNX Security",
    description:
      "Embedding raw cryptographic private keys directly into buildfiles or makefiles commits signing keys into source control repositories.",
    vulnerableExample:
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n-----END RSA PRIVATE KEY-----",
    fixedExample:
      "# Store private key in Hardware Security Module (HSM) or reference via environment path",
    links: ["https://cwe.mitre.org/data/definitions/312.html"],
    aliases: ["QNX_SECRET_002"],
  },
  {
    id: "QNX-SECRET-003",
    name: "Credential Value Hardcoded in Build File",
    severity: "HIGH",
    category: "QNX Security",
    description:
      "Password or authentication secret written in plain text in buildfiles, makefiles, or packaging scripts.",
    vulnerableExample: 'MYQNX_PASS = "Secr3tP@ssw0rd!"',
    fixedExample: "MYQNX_PASS ?= $(shell cat /etc/secureflow/qnx_token)",
    links: ["https://cwe.mitre.org/data/definitions/798.html"],
    aliases: ["QNX_SECRET_003"],
  },
  {
    id: "QNX-SECRET-004",
    name: "Password Hash Embedded in Image Shadow File",
    severity: "HIGH",
    category: "QNX Security",
    description:
      "Root or system user password hashes hardcoded inside QNX /etc/shadow build image definitions, exposing hashes to offline cracking.",
    vulnerableExample: "root:$6$salt$hashstring:18000:0:99999:7:::",
    fixedExample:
      "Provision user accounts and rotate passwords at boot or deployment time using secure cloud-init or hardware keystores.",
    links: ["https://cwe.mitre.org/data/definitions/256.html"],
    aliases: ["QNX_SECRET_004"],
  },
  {
    id: "QNX-BUILD-003",
    name: "QNX Software Center Install Without Package Version",
    severity: "MEDIUM",
    category: "QNX Provenance",
    description:
      "Installing QNX Software Center packages without explicitly pinning a package version causes non-reproducible builds across developer machines and build environments.",
    vulnerableExample: "qnxsoftwarecenter_clt install com.qnx.qnx800",
    fixedExample: "qnxsoftwarecenter_clt install com.qnx.qnx800/8.0.0.0023",
    links: [
      "https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.user_guide/topic/commandline_qsc.html",
    ],
    aliases: ["QNX_BUILD_003"],
  },
  {
    id: "QNX-BUILD-004",
    name: "Bootable Buildfile Does Not Name Target Architecture",
    severity: "MEDIUM",
    category: "QNX Provenance",
    description:
      "Bootable image buildfile does not declare an explicit target architecture in the bootstrap section, leading to ambiguous target image builds.",
    vulnerableExample: "[image=image.ifs]\n[+script] startup-x86.sh",
    fixedExample: "[image=image.ifs]\n[virtual=x86_64,raw +compress]\n[+script] startup-x86.sh",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html",
    ],
    aliases: ["QNX_BUILD_004"],
  },
  {
    id: "QNX-BUILD-005",
    name: "mkqnximage Virtual Target Created Without --arch",
    severity: "LOW",
    category: "QNX Provenance",
    description:
      "Creating virtual machine targets with mkqnximage without the --arch flag defaults to host architecture rather than pinned architecture.",
    vulnerableExample: "mkqnximage --type=qemu -o qemu.img",
    fixedExample: "mkqnximage --type=qemu --arch=x86_64 -o qemu.img",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html",
    ],
    aliases: ["QNX_BUILD_005"],
  },
  {
    id: "QNX-RT-001",
    name: "Dynamic Memory Allocation on Real-Time Path",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Calling malloc, calloc, or realloc inside interrupt handlers or high-priority real-time thread loops introduces non-deterministic latency and risks deadline misses.",
    vulnerableExample:
      "void *handle_interrupt() {\n  void *buffer = malloc(1024); // Non-deterministic allocation\n}",
    fixedExample:
      "// Pre-allocate buffer during driver initialization\nstatic uint8_t g_buffer[1024];\nvoid *handle_interrupt() {\n  process_event(g_buffer);\n}",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/nto_bootstrap.html",
    ],
    aliases: ["QNX_RT_001"],
  },
  {
    id: "QNX-RT-002",
    name: "Blocking Call on Real-Time Path",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Executing blocking system calls (pthread_mutex_lock, MsgSend, sleep) on time-critical or interrupt paths causes priority inversion and deadline violation.",
    vulnerableExample: "void *realtime_loop() {\n  pthread_mutex_lock(&global_lock);\n}",
    fixedExample:
      "void *realtime_loop() {\n  if (pthread_mutex_timedlock(&global_lock, &timeout) != 0) { /* handle timeout */ }\n}",
    links: [
      "https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.getting_started/topic/s1_resmgr_threads.html",
    ],
    aliases: ["QNX_RT_002"],
  },
  {
    id: "QNX-API-001",
    name: "Removed InterruptAttach API Invoked",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "InterruptAttach() was removed in QNX Neutrino 8.0 in favor of thread-based or event-based interrupt handling primitives.",
    vulnerableExample: "InterruptAttach(irq, isr_handler, NULL, 0, 0);",
    fixedExample: "InterruptAttachEvent(irq, &event, 0);\n// or InterruptAttachThread(irq, 0);",
    links: ["https://cwe.mitre.org/data/definitions/477.html"],
    aliases: ["QNX_API_001"],
  },
  {
    id: "QNX-MSG-001",
    name: "MsgReceive() Return Value Unchecked",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Ignoring the return value of MsgReceive() leads to processing uninitialized or error-state message buffers.",
    vulnerableExample: "MsgReceive(chid, &msg, sizeof(msg), NULL);\nprocess_msg(&msg);",
    fixedExample:
      "int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);\nif (rcvid == -1) { /* handle error */ }\nelse if (rcvid == 0) { /* handle pulse */ }",
    links: ["https://cwe.mitre.org/data/definitions/252.html"],
    aliases: ["QNX_MSG_001"],
  },
  {
    id: "QNX-MSG-002",
    name: "ctp->info.msglen Used in Resource Manager",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Using ctp->info.msglen instead of ctp->size does not account for combine messages, risking buffer overflow or truncated reads.",
    vulnerableExample: "int len = ctp->info.msglen;",
    fixedExample: "int len = ctp->size;",
    links: ["https://cwe.mitre.org/data/definitions/20.html"],
    aliases: ["QNX_MSG_002"],
  },
  {
    id: "QNX-IOCTL-001",
    name: "devctl Payload Read Without Size Check",
    severity: "HIGH",
    category: "QNX DDK",
    description:
      "Reading devctl ioctl message payloads without verifying the received byte length against expected struct size allows out-of-bounds memory reads or kernel panics.",
    vulnerableExample:
      "int devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg) {\n  my_data_t *data = (my_data_t *)_DEVCTL_DATA(msg->i);\n  memcpy(&local, data, sizeof(my_data_t));\n}",
    fixedExample:
      "int devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg) {\n  if (ctp->size < sizeof(msg->i) + sizeof(my_data_t)) {\n    return EBADMSG;\n  }\n  my_data_t *data = (my_data_t *)_DEVCTL_DATA(msg->i);\n}",
    links: [
      "https://cwe.mitre.org/data/definitions/20.html",
      "https://cwe.mitre.org/data/definitions/125.html",
    ],
    aliases: ["QNX_IOCTL_001"],
  },
  {
    id: "QNX-IOCTL-002",
    name: "Client-Supplied msg->i.nbytes Used for Length Check",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Trusting client-supplied msg->i.nbytes in devctl handlers without validating against actual received bytes (ctp->size).",
    vulnerableExample: "if (msg->i.nbytes > 0) {\n  memcpy(dest, data, msg->i.nbytes);\n}",
    fixedExample:
      "if (msg->i.nbytes > 0 && ctp->size >= sizeof(msg->i) + msg->i.nbytes) {\n  memcpy(dest, data, msg->i.nbytes);\n}",
    links: ["https://cwe.mitre.org/data/definitions/20.html"],
    aliases: ["QNX_IOCTL_002"],
  },
  {
    id: "QNX-MEM-001",
    name: "Device Memory Mapping Return Value Unchecked",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Failing to check return value of mmap_device_memory() or mmap_device_io() against MAP_FAILED causes null or invalid pointer dereference.",
    vulnerableExample:
      "ptr = mmap_device_memory(0, size, PROT_READ|PROT_WRITE, 0, phys_addr);\n*ptr = 0x1;",
    fixedExample:
      "ptr = mmap_device_memory(0, size, PROT_READ|PROT_WRITE, 0, phys_addr);\nif (ptr == MAP_FAILED) {\n  return -1;\n}",
    links: ["https://cwe.mitre.org/data/definitions/252.html"],
    aliases: ["QNX_MEM_001"],
  },
  {
    id: "QNX-RES-001",
    name: "Resource Acquired But Never Released",
    severity: "LOW",
    category: "QNX DDK",
    description:
      "Device handles or mapped memory regions acquired without corresponding detach, unmap, or destroy calls on termination or error paths.",
    vulnerableExample: 'int fd = open("/dev/io-net", O_RDWR);\nif (err) return -1; // leaked fd',
    fixedExample:
      'int fd = open("/dev/io-net", O_RDWR);\nif (err) {\n  close(fd);\n  return -1;\n}',
    links: ["https://cwe.mitre.org/data/definitions/772.html"],
    aliases: ["QNX_RES_001"],
  },
  {
    id: "QNX-BOUNDS-001",
    name: "Client-Supplied Length Used as Copy Size Without Bounds Check",
    severity: "HIGH",
    category: "QNX DDK",
    description:
      "Using client-supplied message length directly in copy routines without verifying against allocated destination buffer bounds.",
    vulnerableExample: "memcpy(dest, msg->data, msg->length);",
    fixedExample:
      "if (msg->length > sizeof(dest)) return EOVERFLOW;\nmemcpy(dest, msg->data, msg->length);",
    links: ["https://cwe.mitre.org/data/definitions/130.html"],
    aliases: ["QNX_BOUNDS_001"],
  },
  {
    id: "QNX-BOUNDS-002",
    name: "Arithmetic on Client-Supplied Value in Allocation Size",
    severity: "HIGH",
    category: "QNX DDK",
    description:
      "Performing multiplication or addition on untrusted client lengths inside allocation sizes without checking for integer overflow.",
    vulnerableExample: "void *buf = malloc(client_count * sizeof(item_t));",
    fixedExample:
      "if (client_count > MAX_ITEMS) return EINVAL;\nvoid *buf = malloc(client_count * sizeof(item_t));",
    links: ["https://cwe.mitre.org/data/definitions/190.html"],
    aliases: ["QNX_BOUNDS_002"],
  },
  {
    id: "QNX-BOUNDS-003",
    name: "Unbounded String Function in Driver Code",
    severity: "MEDIUM",
    category: "QNX DDK",
    description:
      "Using strcpy or sprintf instead of bounds-checked string functions (strlcpy, snprintf) in device drivers.",
    vulnerableExample: "strcpy(driver_name, input_name);",
    fixedExample: "strlcpy(driver_name, input_name, sizeof(driver_name));",
    links: ["https://cwe.mitre.org/data/definitions/120.html"],
    aliases: ["QNX_BOUNDS_003"],
  },
];

/**
 * Fast lookup map index for all rule IDs and known aliases.
 */
export const BUILTIN_RULES_MAP = new Map<string, RuleExplanation>();

for (const rule of ALL_BUILTIN_RULES) {
  BUILTIN_RULES_MAP.set(rule.id.toUpperCase(), rule);
  BUILTIN_RULES_MAP.set(rule.id.toUpperCase().replace(/[_\s]/g, "-"), rule);
  if (rule.aliases) {
    for (const alias of rule.aliases) {
      BUILTIN_RULES_MAP.set(alias.toUpperCase(), rule);
      BUILTIN_RULES_MAP.set(alias.toUpperCase().replace(/[_\s]/g, "-"), rule);
    }
  }
}

/**
 * Calculates Levenshtein distance between two strings.
 */
export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i]![j] = Math.min(dp[i - 1]![j]! + 1, dp[i]![j - 1]! + 1, dp[i - 1]![j - 1]! + cost);
    }
  }
  return dp[m]![n]!;
}

/**
 * Resolves rule suggestions for an unrecognized rule ID.
 */
export function getRuleSuggestions(queryId: string, maxSuggestions = 3): string[] {
  if (!queryId || !queryId.trim()) return [];
  const normalizedQuery = queryId.toUpperCase().replace(/[_\s]/g, "-").trim();
  const candidates: Array<{ id: string; score: number }> = [];

  for (const rule of ALL_BUILTIN_RULES) {
    const normRuleId = rule.id.toUpperCase();
    if (normRuleId === normalizedQuery) continue;

    // Substring match gets high priority
    if (normRuleId.includes(normalizedQuery) || normalizedQuery.includes(normRuleId)) {
      candidates.push({ id: rule.id, score: 0.5 });
      continue;
    }

    const dist = levenshteinDistance(normalizedQuery, normRuleId);
    const maxLen = Math.max(normalizedQuery.length, normRuleId.length);
    if (dist <= 5 || dist / maxLen <= 0.45) {
      candidates.push({ id: rule.id, score: dist });
    }
  }

  candidates.sort((a, b) => a.score - b.score);
  return candidates.slice(0, maxSuggestions).map((c) => c.id);
}

/**
 * Finds explanation metadata for a given rule ID.
 */
export function findRuleExplanation(ruleId: string): RuleExplanation | undefined {
  if (!ruleId || !ruleId.trim()) return undefined;
  const normalized = ruleId.toUpperCase().replace(/[_\s]/g, "-").trim();
  return BUILTIN_RULES_MAP.get(normalized) || BUILTIN_RULES_MAP.get(ruleId.toUpperCase().trim());
}

function indent(text: string, prefix = "   "): string {
  return text
    .split("\n")
    .map((l) => `${prefix}${l}`)
    .join("\n");
}

/**
 * Formats detailed explanation for a single rule.
 */
export function formatRuleExplanation(rule: RuleExplanation): string {
  const lines: string[] = [];
  lines.push(`\n🛡️  Rule: ${rule.id} - ${rule.name}`);
  lines.push(`⚠️  Severity: ${rule.severity}`);
  if (rule.category) {
    lines.push(`📂 Category: ${rule.category}`);
  }
  if (rule.languages && rule.languages.length > 0) {
    lines.push(`🌐 Languages: ${rule.languages.join(", ")}`);
  }
  lines.push(`\n📖 Description:\n   ${rule.description.trim()}`);
  lines.push(`\n❌ Vulnerable Example:\n${indent(rule.vulnerableExample, "   ")}`);
  lines.push(`\n✅ Fixed Example:\n${indent(rule.fixedExample, "   ")}`);
  if (rule.links && rule.links.length > 0) {
    lines.push(`\n🔗 Further Reading:`);
    for (const link of rule.links) {
      lines.push(`   • ${link}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

/**
 * Formats a list of all available rules.
 */
export function formatRuleList(rules = ALL_BUILTIN_RULES): string {
  const lines: string[] = [];
  lines.push(`\n🛡️  SecureFlow Built-in Rules (${rules.length} rules):\n`);
  lines.push(`  Rule ID                                Severity   Name`);
  lines.push(
    `  ------------------------------------   --------   -------------------------------------------`,
  );
  for (const r of rules) {
    const idPad = r.id.padEnd(38);
    const sevPad = r.severity.padEnd(10);
    const langSuffix = r.languages?.length ? ` [${r.languages.join(", ")}]` : "";
    lines.push(`  ${idPad} ${sevPad} ${r.name}${langSuffix}`);
  }
  lines.push(`\nRun "secureflow explain <RULE_ID>" for detailed explanations and fix examples.\n`);
  return lines.join("\n");
}

/**
 * Handles the secureflow explain CLI command.
 */
export function handleExplainCommand(argv: string[]): { exitCode: number; output: string } {
  const args = argv.filter((a) => a !== "explain");
  const isList = args.includes("--list") || args.includes("-l");

  if (isList || args.length === 0) {
    if (args.length === 0) {
      return {
        exitCode: 0,
        output: `${formatRuleList()}\nUsage:\n  secureflow explain <RULE_ID>       Show rule details and fix examples\n  secureflow explain --list          List all available rules\n`,
      };
    }
    return {
      exitCode: 0,
      output: formatRuleList(),
    };
  }

  const queryId = args.find((a) => !a.startsWith("-"));
  if (!queryId) {
    return {
      exitCode: 1,
      output: `❌ Please provide a rule ID to explain.\n\nUsage: secureflow explain <RULE_ID>\nRun "secureflow explain --list" to view all available rules.\n`,
    };
  }

  const rule = findRuleExplanation(queryId);
  if (rule) {
    return {
      exitCode: 0,
      output: formatRuleExplanation(rule),
    };
  }

  // Unknown rule ID - find suggestions
  const suggestions = getRuleSuggestions(queryId);
  let errorMsg = `❌ Unknown rule ID: "${queryId}".`;
  if (suggestions.length > 0) {
    errorMsg += `\n\nDid you mean:\n${suggestions.map((s) => `  • ${s}`).join("\n")}`;
  }
  errorMsg += `\n\nRun "secureflow explain --list" to view all available rules.\n`;

  return {
    exitCode: 1,
    output: errorMsg,
  };
}
