import { describe, expect, it } from "vitest";
import {
  inspectLegacyCredentials,
  LEGACY_CREDENTIAL_RULE_IDS,
  runLegacyCredentialRules,
} from "./legacy-credential-rules";
import { REDACTION_PLACEHOLDER } from "@/lib/armor/secret-masking";

describe("Legacy mail, LDAP, FTP/SFTP, rsync, and curl credential rules (#3075)", () => {
  it("detects embedded credentials across shell scripts", () => {
    const ldapPwd = "LdapDirBind2026!";
    const sftpPwd = "SftpNightlyTransfer99";
    const ftpPwd = "FtpLegacySecret88";
    const rsyncPwd = "RsyncBackupPass77!";
    const curlPwd = "CurlApiSecret66!";

    const findings = inspectLegacyCredentials([
      {
        filename: "scripts/nightly-sync.sh",
        patch: "",
        status: "added",
        content: [
          "#!/usr/bin/env bash",
          `ldapsearch -x -H ldap://dir.example.com -D "cn=admin,dc=example,dc=com" -w "${ldapPwd}"`,
          `curl -sSf -u deploy:${curlPwd} https://artifacts.example.com/build.tar.gz -o build.tar.gz`,
          `export RSYNC_PASSWORD="${rsyncPwd}"`,
          `sftp://uploader:${sftpPwd}@files.example.com/incoming/`,
          `lftp -e "mirror" ftp://svc_ftp:${ftpPwd}@legacy.example.com/pub`,
        ].join("\n"),
      },
    ]);

    expect(findings.length).toBe(5);
    const sigs = findings.flatMap((f) => f.matchedSignatures ?? []);
    expect(sigs).toContain(LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD);
    expect(sigs).toContain(LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS);
    expect(sigs).toContain(LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD);
    expect(sigs).toContain(LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS);

    for (const f of findings) {
      expect(f.severity).toBe("HIGH");
      expect(f.codeSnippet).toContain(REDACTION_PLACEHOLDER);
      for (const secret of [ldapPwd, sftpPwd, ftpPwd, rsyncPwd, curlPwd]) {
        expect(f.codeSnippet).not.toContain(secret);
        expect(f.description).not.toContain(secret);
      }
    }
  });

  it("detects smtplib, LDAP bind, SFTP URL, rsync, and curl credentials in Python", () => {
    const smtpPwd = "PythonSmtpPass2026!";
    const ldapPwd = "PythonLdapBindSecret1!";
    const ftpPwd = "PythonFtpUrlPass22";
    const rsyncPwd = "PythonRsyncPass33";
    const curlPwd = "PythonCurlPass44";

    const findings = inspectLegacyCredentials([
      {
        filename: "jobs/notify_and_sync.py",
        patch: "",
        status: "added",
        content: [
          "import smtplib, ldap, subprocess",
          "server = smtplib.SMTP('smtp.example.com', 587)",
          `server.login('alerts@example.com', '${smtpPwd}')`,
          "conn = ldap.initialize('ldap://ldap.example.com')",
          `conn.simple_bind_s('cn=svc,dc=example,dc=com', '${ldapPwd}')`,
          `URI = "sftp://backup:${ftpPwd}@sftp.example.com/backups"`,
          `subprocess.run(["rsync", "-avz", "/data", "dest/"], env={"RSYNC_PASSWORD": "${rsyncPwd}"})`,
          `subprocess.run(f"curl -u svc:${curlPwd} https://api.example.com/hook", shell=True)`,
        ].join("\n"),
      },
    ]);

    const sigs = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS)).toBe(true);

    for (const f of findings) {
      expect(f.codeSnippet).toContain(REDACTION_PLACEHOLDER);
      for (const secret of [smtpPwd, ldapPwd, ftpPwd, rsyncPwd, curlPwd]) {
        expect(f.codeSnippet).not.toContain(secret);
      }
    }
  });

  it("detects nodemailer, ldapjs bind, ftp:// URL, RSYNC_PASSWORD, and curl -u in Node.js", () => {
    const mailPwd = "NodeMailerSecret99!";
    const ldapPwd = "NodeLdapBindPass88!";
    const ftpPwd = "NodeFtpTransfer77!";
    const rsyncPwd = "NodeRsyncPass66!";
    const curlPwd = "NodeCurlPass55!";

    const findings = inspectLegacyCredentials([
      {
        filename: "src/legacy-mailer.ts",
        patch: "",
        status: "added",
        content: [
          "import nodemailer from 'nodemailer';",
          "import ldap from 'ldapjs';",
          "import { execSync } from 'node:child_process';",
          "const transporter = nodemailer.createTransport({",
          "  host: 'smtp.example.com',",
          "  auth: {",
          "    user: 'mailer@example.com',",
          `    pass: '${mailPwd}',`,
          "  },",
          "});",
          "const client = ldap.createClient({ url: 'ldap://ldap.example.com' });",
          `client.bind('cn=app,dc=example,dc=com', '${ldapPwd}', () => {});`,
          `const mirror = "ftp://bot:${ftpPwd}@ftp.example.com/outbox";`,
          `execSync('RSYNC_PASSWORD=${rsyncPwd} rsync -a ./dist remote:/var/www');`,
          `execSync('curl --user bot:${curlPwd} https://upload.example.com');`,
        ].join("\n"),
      },
    ]);

    const sigs = new Set(findings.flatMap((f) => f.matchedSignatures ?? []));
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.MAIL_CREDENTIALS)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.LDAP_BIND_PASSWORD)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.FTP_URL_CREDENTIALS)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.RSYNC_PASSWORD)).toBe(true);
    expect(sigs.has(LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS)).toBe(true);

    for (const f of findings) {
      expect(f.codeSnippet).toContain(REDACTION_PLACEHOLDER);
      for (const secret of [mailPwd, ldapPwd, ftpPwd, rsyncPwd, curlPwd]) {
        expect(f.codeSnippet).not.toContain(secret);
      }
    }
  });

  it("ignores environment lookups, variable references, and placeholders (false-positive suite)", () => {
    const safeFindings = runLegacyCredentialRules([
      {
        filename: "scripts/safe-shell.sh",
        patch: "",
        content: [
          "#!/usr/bin/env bash",
          'ldapsearch -x -H ldap://dir.example.com -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PASSWORD"',
          "ldapsearch -x -H ldap://dir.example.com -W",
          'curl -sSf -u "$API_USER:$API_TOKEN" https://api.example.com',
          'curl -sSf -u "${SVC_USER}:${SVC_PASS}" https://api.example.com',
          'export RSYNC_PASSWORD="$RSYNC_PASSWORD"',
          "rsync -avz --password-file=/etc/rsync.secret ./dist backup@host::repo",
          "sftp://uploader:${SFTP_PASS}@files.example.com/incoming/",
          "ftp_url = f'ftp://{ftp_user}:{ftp_pass}@legacy.example.com/pub'",
        ].join("\n"),
      },
      {
        filename: "jobs/safe_python.py",
        patch: "",
        content: [
          "import os, smtplib, ldap, subprocess",
          "server = smtplib.SMTP('smtp.example.com', 587)",
          "server.login(smtp_user, smtp_password)",
          "server.login(os.environ['SMTP_USER'], os.getenv('SMTP_PASS'))",
          "conn.simple_bind_s(bind_dn, os.environ['LDAP_PASSWORD'])",
          'subprocess.run(["rsync", "-avz", "/data", "dest/"], env={"RSYNC_PASSWORD": os.environ["RSYNC_PASSWORD"]})',
          'ftp_url = "ftp://anonymous:changeme@ftp.example.com/pub"',
        ].join("\n"),
      },
      {
        filename: "src/safe-node.ts",
        patch: "",
        content: [
          "const transporter = nodemailer.createTransport({",
          "  host: process.env.SMTP_HOST,",
          "  auth: {",
          "    user: process.env.SMTP_USER,",
          "    pass: process.env.SMTP_PASSWORD,",
          "  },",
          "});",
          "client.bind(process.env.LDAP_DN!, ldapPassword, cb);",
        ].join("\n"),
      },
    ]);

    expect(safeFindings).toEqual([]);
  });

  it("respects family and per-rule disable controls", () => {
    const sample = [
      {
        filename: "deploy.sh",
        patch: "",
        content: "curl -u admin:HardcodedCurlSecret123! https://example.com\n",
      },
    ];

    expect(runLegacyCredentialRules(sample, { enabled: false })).toEqual([]);
    expect(
      runLegacyCredentialRules(sample, {
        disabledRules: [LEGACY_CREDENTIAL_RULE_IDS.CURL_CREDENTIALS],
      }),
    ).toEqual([]);
  });
});
