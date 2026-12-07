import React, { useCallback, useEffect, useState } from "react";
import { invoke } from "@forge/bridge";
import {
  Box,
  Button,
  DynamicTable,
  EmptyState,
  ErrorMessage,
  Form,
  FormFooter,
  Heading,
  HelperMessage,
  Inline,
  Label,
  Link,
  LoadingButton,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Tag,
  TagGroup,
  Text,
  Textfield,
} from "@forge/react";

function gateAppearance(gate) {
  switch (gate) {
    case "BLOCK_AND_REMEDIATE":
      return "removed";
    case "HOLD_FOR_REVIEW":
      return "warning";
    case "CLEAR_TO_PROCEED":
      return "success";
    default:
      return "inprogress";
  }
}

function severityAppearance(severity) {
  switch (String(severity || "").toUpperCase()) {
    case "CRITICAL":
    case "HIGH":
      return "removed";
    case "MEDIUM":
      return "warning";
    case "LOW":
      return "success";
    default:
      return "default";
  }
}

function isPlainObject(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function filterValidItems(list) {
  return Array.isArray(list) ? list.filter(isPlainObject) : [];
}

/**
 * UI Kit error boundary preventing rendering exceptions in child panels from
 * breaking Jira or Confluence host views.
 */
export class PanelErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: "" };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error instanceof Error ? error.message : "Unexpected UI rendering error.",
    };
  }

  render() {
    if (this.state.hasError) {
      const surfaceLabel =
        this.props.product === "confluence" ? "Confluence byline" : "Jira issue panel";
      return (
        <SectionMessage appearance="error" title={`SecureFlow ${surfaceLabel} error`}>
          <Stack space="space.100">
            <Text>
              {this.state.errorMessage ||
                "An unexpected error occurred while rendering SecureFlow context."}
            </Text>
            <Button
              appearance="subtle"
              onClick={() => this.setState({ hasError: false, errorMessage: "" })}
            >
              Retry Panel
            </Button>
          </Stack>
        </SectionMessage>
      );
    }
    return this.props.children;
  }
}

/**
 * Shared UI Kit view rendering connected Teamwork Graph entities (goals,
 * related Jira work items, Confluence decision docs, deployments, contributors)
 * alongside live SecureFlow security findings and gate recommendations.
 */
export default function ContextGraphView({ product = "jira", resolverMethod = "getIssueContext" }) {
  const [loading, setLoading] = useState(true);
  const [pushing, setPushing] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [forceTabsView, setForceTabsView] = useState(false);
  const [data, setData] = useState(null);
  const [loadError, setLoadError] = useState("");
  const [pushFeedback, setPushFeedback] = useState(null);

  const [apiUrlInput, setApiUrlInput] = useState("");
  const [apiTokenInput, setApiTokenInput] = useState("");
  const [queryKeyInput, setQueryKeyInput] = useState("");
  const [repoIdInput, setRepoIdInput] = useState("");
  const [configStatus, setConfigStatus] = useState(null);

  const applyResponse = useCallback((res) => {
    if (!isPlainObject(res)) {
      setLoadError("Received an empty or malformed response from SecureFlow resolver.");
      return;
    }
    if (res.ok === false && !isPlainObject(res.teamworkGraph)) {
      setLoadError(res.error || "Failed to load SecureFlow context.");
      return;
    }
    setData(res);
    setLoadError(res.ok === false && res.error ? res.error : "");
    if (isPlainObject(res.config)) {
      setApiUrlInput((prev) => prev || res.config.baseUrl || "");
      setQueryKeyInput((prev) => prev || res.config.queryKey || "");
      setRepoIdInput((prev) => prev || res.config.repositoryId || "");
    }
  }, []);

  const refreshContext = useCallback(() => {
    setLoading(true);
    setLoadError("");
    invoke(resolverMethod)
      .then((res) => applyResponse(res))
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : "Failed to load Teamwork Graph context.");
      })
      .finally(() => setLoading(false));
  }, [resolverMethod, applyResponse]);

  useEffect(() => {
    let active = true;
    invoke(resolverMethod)
      .then((res) => {
        if (active) applyResponse(res);
      })
      .catch((err) => {
        if (active) {
          setLoadError(
            err instanceof Error ? err.message : "Failed to load Teamwork Graph context.",
          );
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [resolverMethod, applyResponse]);

  const handlePushContext = async () => {
    setPushing(true);
    setPushFeedback(null);
    try {
      const result = await invoke("pushContextNode", {
        entityRef: data?.target || "",
      });
      if (!isPlainObject(result)) {
        setPushFeedback({
          ok: false,
          errors: ["Received malformed response while pushing context to Atlassian."],
        });
        return;
      }
      setPushFeedback(result);
      if (result.ok || (Array.isArray(result.pushedTargets) && result.pushedTargets.length > 0)) {
        refreshContext();
      }
    } catch (err) {
      setPushFeedback({
        ok: false,
        errors: [err instanceof Error ? err.message : "Push failed."],
      });
    } finally {
      setPushing(false);
    }
  };

  const handleSaveConfig = async () => {
    setSavingConfig(true);
    setConfigStatus(null);
    try {
      const res = await invoke("saveConfig", {
        baseUrl: apiUrlInput,
        apiToken: apiTokenInput,
        queryKey: queryKeyInput,
        repositoryId: repoIdInput,
      });
      if (!isPlainObject(res)) {
        setConfigStatus({ ok: false, error: "Received malformed settings save response." });
        return;
      }
      setConfigStatus(res);
      if (res.ok) {
        setApiTokenInput("");
        refreshContext();
      }
    } catch (err) {
      setConfigStatus({
        ok: false,
        error: err instanceof Error ? err.message : "Failed to save settings.",
      });
    } finally {
      setSavingConfig(false);
    }
  };

  if (loading && !data) {
    return (
      <Inline space="space.100" alignBlock="center">
        <Spinner size="medium" />
        <Text>Loading Atlassian Teamwork Graph &amp; SecureFlow context...</Text>
      </Inline>
    );
  }

  if (loadError && !data) {
    return (
      <SectionMessage appearance="error" title="Unable to load SecureFlow context">
        <Stack space="space.100">
          <Text>{loadError}</Text>
          <Button appearance="subtle" onClick={refreshContext}>
            Retry
          </Button>
        </Stack>
      </SectionMessage>
    );
  }

  const graph = isPlainObject(data?.teamworkGraph) ? data.teamworkGraph : {};
  const findingsState = isPlainObject(data?.securityFindings) ? data.securityFindings : {};
  const analysis = isPlainObject(data?.analysis) ? data.analysis : {};
  const diagnostics = isPlainObject(graph.diagnostics) ? graph.diagnostics : {};
  const goals = filterValidItems(graph.goals);
  const relatedIssues = filterValidItems(graph.relatedIssues);
  const decisionDocs = filterValidItems(graph.decisionDocs);
  const deployments = filterValidItems(graph.deployments);
  const contributors = filterValidItems(graph.contributors);
  const findings = filterValidItems(findingsState.findings);
  const analysisReasons = Array.isArray(analysis.reasons)
    ? analysis.reasons.filter((reason) => typeof reason === "string" && reason.trim().length > 0)
    : [];
  const analysisNextSteps = Array.isArray(analysis.nextSteps)
    ? analysis.nextSteps.filter((step) => typeof step === "string" && step.trim().length > 0)
    : [];
  const partialFailures = Array.isArray(diagnostics.partialFailures)
    ? diagnostics.partialFailures.filter(Boolean)
    : [];
  const missingScopes = Array.isArray(diagnostics.missingScopes)
    ? diagnostics.missingScopes.filter(Boolean)
    : [];

  const hasGraphFailure =
    graph.status === "error" ||
    graph.status === "partial" ||
    graph.status === "rate_limited" ||
    graph.status === "permission_denied" ||
    partialFailures.length > 0 ||
    missingScopes.length > 0;
  const hasFindingsIssue = ["error", "rate_limited", "permission_denied"].includes(
    findingsState.status,
  );
  const hasMissingTargetContext = Boolean(
    data && !data.target && !graph.entityRef && !graph.entityAri,
  );

  const isEmptyGraph =
    !forceTabsView &&
    !hasGraphFailure &&
    !hasFindingsIssue &&
    !loadError &&
    (graph.status === "empty" || !graph.status) &&
    findings.length === 0 &&
    goals.length === 0 &&
    relatedIssues.length === 0 &&
    decisionDocs.length === 0 &&
    deployments.length === 0;

  return (
    <Stack space="space.200">
      {/* Header bar with gate recommendation and quick actions */}
      <Inline spread="space-between" alignBlock="center">
        <Inline space="space.100" alignBlock="center">
          <Heading size="small">SecureFlow &amp; Teamwork Graph</Heading>
          <Lozenge appearance={gateAppearance(analysis.recommendedGate)}>
            {analysis.recommendedGate || "REQUIRE_REVIEW"}
          </Lozenge>
          <Tag text={`Risk ${analysis.riskScore ?? 0}/100 (${analysis.riskLevel || "LOW"})`} />
        </Inline>
        <Inline space="space.100">
          <Button appearance="subtle" onClick={refreshContext} isDisabled={loading}>
            Refresh
          </Button>
          <LoadingButton appearance="primary" isLoading={pushing} onClick={handlePushContext}>
            Push Context to Graph
          </LoadingButton>
        </Inline>
      </Inline>

      {loadError && (
        <SectionMessage appearance="error" title="Unable to refresh SecureFlow context">
          <Stack space="space.100">
            <Text>{loadError}</Text>
            <Button appearance="subtle" onClick={refreshContext}>
              Retry
            </Button>
          </Stack>
        </SectionMessage>
      )}

      {hasMissingTargetContext && (
        <SectionMessage appearance="information" title="Missing issue or page context">
          <Text>
            No Jira issue key or Confluence page ID was provided by the host context. Open this
            panel from an active issue or page to stream Teamwork Graph and scan context.
          </Text>
        </SectionMessage>
      )}

      {/* Rate limit / missing permission / partial degradation / error alerts */}
      {(graph.status === "rate_limited" || diagnostics.rateLimited === true) && (
        <SectionMessage appearance="warning" title="Atlassian Teamwork Graph rate limit reached">
          <Text>
            Retry in {diagnostics.retryAfterSeconds ?? 5}s. Partial Jira or finding context is shown
            when available.
          </Text>
        </SectionMessage>
      )}

      {(graph.status === "permission_denied" || missingScopes.length > 0) && (
        <SectionMessage appearance="warning" title="Missing Teamwork Graph or product permissions">
          <Text>
            Some graph edges could not be queried under your account or app scopes. Missing scopes:{" "}
            {missingScopes.join(", ") || "user authorization required"}.
          </Text>
        </SectionMessage>
      )}

      {(graph.status === "error" || graph.status === "partial" || partialFailures.length > 0) &&
        graph.status !== "rate_limited" &&
        graph.status !== "permission_denied" && (
          <SectionMessage
            appearance={graph.status === "error" ? "error" : "warning"}
            title={
              graph.status === "error"
                ? "Teamwork Graph context unavailable"
                : "Partial Teamwork Graph context loaded"
            }
          >
            <Text>
              {partialFailures.join(" ") ||
                "One or more upstream Teamwork Graph or product requests failed. Displayed context may be incomplete."}
            </Text>
          </SectionMessage>
        )}

      {hasFindingsIssue && (
        <SectionMessage appearance="warning" title="SecureFlow findings unavailable">
          <Text>
            {findingsState.message ||
              `SecureFlow findings lookup reported "${findingsState.status}". Check Settings or retry shortly.`}
          </Text>
        </SectionMessage>
      )}

      {pushFeedback && (
        <SectionMessage
          appearance={pushFeedback.ok ? "confirmation" : "warning"}
          title={
            pushFeedback.ok
              ? "Security context synchronized to Atlassian"
              : "Context push completed with warnings"
          }
        >
          <Text>
            Targets updated:{" "}
            {Array.isArray(pushFeedback.pushedTargets) && pushFeedback.pushedTargets.length > 0
              ? pushFeedback.pushedTargets.join(", ")
              : "none"}
            .{" "}
            {(Array.isArray(pushFeedback.errors)
              ? pushFeedback.errors.filter(Boolean).join(" ")
              : "") ||
              pushFeedback.error ||
              ""}
          </Text>
        </SectionMessage>
      )}

      {isEmptyGraph ? (
        <EmptyState
          header={`No connected Teamwork Graph edges yet (${product === "confluence" ? "Confluence" : "Jira"})`}
          description="Link related Jira issues, Confluence architecture docs, PRs/deployments, or configure your SecureFlow API connection in Settings to surface risk signals before teams act."
          primaryAction={
            <Button appearance="primary" onClick={refreshContext}>
              Re-query Teamwork Graph
            </Button>
          }
          secondaryAction={
            <Button appearance="subtle" onClick={() => setForceTabsView(true)}>
              Configure Settings
            </Button>
          }
        />
      ) : (
        <Tabs id={`secureflow-${product}-tabs`}>
          <TabList>
            <Tab>Recommendations</Tab>
            <Tab>
              Context (
              {relatedIssues.length + decisionDocs.length + deployments.length + goals.length})
            </Tab>
            <Tab>Security Findings ({findings.length})</Tab>
            <Tab>Settings</Tab>
          </TabList>

          {/* Tab 1: Context-driven Recommendations & Contributors */}
          <TabPanel>
            <Stack space="space.150">
              <SectionMessage
                appearance={
                  analysis.recommendedGate === "BLOCK_AND_REMEDIATE"
                    ? "error"
                    : analysis.recommendedGate === "CLEAR_TO_PROCEED"
                      ? "confirmation"
                      : "information"
                }
                title={`Workflow Verdict: ${analysis.recommendedGate || "REQUIRE_REVIEW"}`}
              >
                <Stack space="space.075">
                  {analysisReasons.length > 0 ? (
                    analysisReasons.map((reason, idx) => (
                      <Text key={`reason-${idx}`}>• {reason}</Text>
                    ))
                  ) : (
                    <Text>No specific risk signals were reported for this context.</Text>
                  )}
                </Stack>
              </SectionMessage>

              {analysisNextSteps.length > 0 && (
                <Box>
                  <Stack space="space.075">
                    <Heading size="xsmall">Recommended Actions Before Acting</Heading>
                    {analysisNextSteps.map((step, idx) => (
                      <Text key={`step-${idx}`}>
                        {idx + 1}. {step}
                      </Text>
                    ))}
                  </Stack>
                </Box>
              )}

              {contributors.length > 0 && (
                <Box>
                  <Stack space="space.075">
                    <Heading size="xsmall">Connected Contributors &amp; Teams</Heading>
                    <TagGroup>
                      {contributors.map((c, idx) => (
                        <Tag
                          key={`${c.id || idx}-${c.role || "contributor"}`}
                          text={`${c.displayName || c.id || "Contributor"} (${c.role || "Contributor"})`}
                        />
                      ))}
                    </TagGroup>
                  </Stack>
                </Box>
              )}
            </Stack>
          </TabPanel>

          {/* Tab 2: Related Jira Issues, Decision Docs, Deployments & Goals */}
          <TabPanel>
            <Stack space="space.200">
              <Box>
                <Stack space="space.075">
                  <Heading size="xsmall">Related Jira Issues ({relatedIssues.length})</Heading>
                  {relatedIssues.length > 0 ? (
                    <DynamicTable
                      head={{
                        cells: [
                          { key: "key", content: "Key" },
                          { key: "rel", content: "Relationship" },
                          { key: "status", content: "Status" },
                          { key: "summary", content: "Summary" },
                        ],
                      }}
                      rows={relatedIssues.map((item, idx) => ({
                        key: `issue-${item.key || item.id || idx}-${idx}`,
                        cells: [
                          { key: "key", content: <Strong>{item.key || "UNKNOWN"}</Strong> },
                          { key: "rel", content: item.relationship || "Linked" },
                          {
                            key: "status",
                            content: <Lozenge>{item.status || "Unknown"}</Lozenge>,
                          },
                          { key: "summary", content: item.summary || "-" },
                        ],
                      }))}
                    />
                  ) : (
                    <Text>No linked Jira issues found in Teamwork Graph.</Text>
                  )}
                </Stack>
              </Box>

              <Box>
                <Stack space="space.075">
                  <Heading size="xsmall">Confluence Decision Docs ({decisionDocs.length})</Heading>
                  {decisionDocs.length > 0 ? (
                    <DynamicTable
                      head={{
                        cells: [
                          { key: "title", content: "Document" },
                          { key: "source", content: "Source" },
                          { key: "link", content: "Link" },
                        ],
                      }}
                      rows={decisionDocs.map((doc, idx) => ({
                        key: `doc-${doc.id || idx}-${idx}`,
                        cells: [
                          {
                            key: "title",
                            content: <Strong>{doc.title || "Untitled Document"}</Strong>,
                          },
                          { key: "source", content: doc.source || "teamwork_graph" },
                          {
                            key: "link",
                            content: doc.url ? (
                              <Link href={doc.url} openNewTab>
                                Open Doc
                              </Link>
                            ) : (
                              "-"
                            ),
                          },
                        ],
                      }))}
                    />
                  ) : (
                    <Text>No linked Confluence decision docs discovered yet.</Text>
                  )}
                </Stack>
              </Box>

              <Box>
                <Stack space="space.075">
                  <Heading size="xsmall">
                    Recent Deployments &amp; PR Artifacts ({deployments.length})
                  </Heading>
                  {deployments.length > 0 ? (
                    <DynamicTable
                      head={{
                        cells: [
                          { key: "name", content: "Deployment / PR" },
                          { key: "env", content: "Environment" },
                          { key: "state", content: "State" },
                        ],
                      }}
                      rows={deployments.map((dep, idx) => ({
                        key: `dep-${dep.id || idx}-${idx}`,
                        cells: [
                          {
                            key: "name",
                            content: dep.url ? (
                              <Link href={dep.url} openNewTab>
                                {dep.name || "Artifact"}
                              </Link>
                            ) : (
                              dep.name || "Artifact"
                            ),
                          },
                          { key: "env", content: dep.environment || "unmapped" },
                          {
                            key: "state",
                            content: (
                              <Lozenge
                                appearance={
                                  String(dep.state || "")
                                    .toLowerCase()
                                    .includes("fail")
                                    ? "removed"
                                    : "default"
                                }
                              >
                                {dep.state || "unknown"}
                              </Lozenge>
                            ),
                          },
                        ],
                      }))}
                    />
                  ) : (
                    <Text>No recent deployments or PR artifacts found in Teamwork Graph.</Text>
                  )}
                </Stack>
              </Box>

              {goals.length > 0 && (
                <Box>
                  <Stack space="space.075">
                    <Heading size="xsmall">Organizational Goals ({goals.length})</Heading>
                    <TagGroup>
                      {goals.map((g, idx) => (
                        <Tag
                          key={g.id || `goal-${idx}`}
                          text={`${g.name || "Goal"} (${g.status || "Active"})`}
                        />
                      ))}
                    </TagGroup>
                  </Stack>
                </Box>
              )}
            </Stack>
          </TabPanel>

          {/* Tab 3: Live SecureFlow Findings */}
          <TabPanel>
            <Stack space="space.150">
              {findingsState.status === "unconfigured" && (
                <SectionMessage appearance="information" title="Connect your SecureFlow deployment">
                  <Text>
                    {findingsState.message ||
                      "Save your SecureFlow API URL and token in Settings to stream findings."}
                  </Text>
                </SectionMessage>
              )}
              {(findingsState.status === "permission_denied" ||
                findingsState.status === "rate_limited" ||
                findingsState.status === "error") && (
                <SectionMessage appearance="warning" title="SecureFlow findings unavailable">
                  <Text>
                    {findingsState.message ||
                      `SecureFlow findings lookup failed (${findingsState.status}).`}
                  </Text>
                </SectionMessage>
              )}
              {findings.length > 0 ? (
                <DynamicTable
                  head={{
                    cells: [
                      { key: "severity", content: "Severity" },
                      { key: "type", content: "Type" },
                      { key: "location", content: "Location" },
                      { key: "repo", content: "Repository" },
                    ],
                  }}
                  rows={findings.map((f, idx) => ({
                    key: `finding-${f.id || idx}-${idx}`,
                    cells: [
                      {
                        key: "severity",
                        content: (
                          <Lozenge appearance={severityAppearance(f.severity)}>
                            {f.severity || "INFO"}
                          </Lozenge>
                        ),
                      },
                      { key: "type", content: f.type || "FINDING" },
                      { key: "location", content: f.fileLocation || "-" },
                      { key: "repo", content: f.repositoryFullName || "-" },
                    ],
                  }))}
                />
              ) : (
                (findingsState.status === "empty" || !findingsState.status) && (
                  <Text>
                    {findingsState.status === "empty"
                      ? "No open SecureFlow findings match this entity."
                      : "Security findings status is unavailable or not yet configured."}
                  </Text>
                )
              )}
            </Stack>
          </TabPanel>

          {/* Tab 4: SecureFlow & Teamwork Graph Settings */}
          <TabPanel>
            <Form onSubmit={handleSaveConfig}>
              <Stack space="space.150">
                <Box>
                  <Label labelFor="secureflow-url">SecureFlow API Base URL</Label>
                  <Textfield
                    id="secureflow-url"
                    name="baseUrl"
                    value={apiUrlInput}
                    placeholder="https://secure-flow-six.vercel.app"
                    onChange={(e) => setApiUrlInput(e?.target?.value ?? "")}
                  />
                  <HelperMessage>
                    HTTPS URL of your SecureFlow instance exposing /api/findings.
                  </HelperMessage>
                </Box>

                <Box>
                  <Label labelFor="secureflow-token">Personal API Token</Label>
                  <Textfield
                    id="secureflow-token"
                    name="apiToken"
                    type="password"
                    value={apiTokenInput}
                    placeholder="sft_..."
                    onChange={(e) => setApiTokenInput(e?.target?.value ?? "")}
                  />
                  <HelperMessage>
                    Stored encrypted via Forge KVS secrets. Needs findings:read scope.
                  </HelperMessage>
                </Box>

                <Box>
                  <Label labelFor="twg-query-key">
                    Optional Persisted Teamwork Graph Query Key
                  </Label>
                  <Textfield
                    id="twg-query-key"
                    name="queryKey"
                    value={queryKeyInput}
                    placeholder="custom-query-key"
                    onChange={(e) => setQueryKeyInput(e?.target?.value ?? "")}
                  />
                </Box>

                <Box>
                  <Label labelFor="secureflow-repo-id">Optional Repository Filter ID</Label>
                  <Textfield
                    id="secureflow-repo-id"
                    name="repositoryId"
                    value={repoIdInput}
                    placeholder="cuid..."
                    onChange={(e) => setRepoIdInput(e?.target?.value ?? "")}
                  />
                </Box>

                {configStatus && !configStatus.ok && (
                  <ErrorMessage>{configStatus.error || "Failed to save settings."}</ErrorMessage>
                )}
                {configStatus?.ok && (
                  <SectionMessage appearance="confirmation" title="Settings saved" />
                )}

                <FormFooter>
                  <LoadingButton appearance="primary" type="submit" isLoading={savingConfig}>
                    Save Integration Settings
                  </LoadingButton>
                </FormFooter>
              </Stack>
            </Form>
          </TabPanel>
        </Tabs>
      )}
    </Stack>
  );
}
