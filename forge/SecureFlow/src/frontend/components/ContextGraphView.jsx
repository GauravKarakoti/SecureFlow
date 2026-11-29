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

/**
 * Shared UI Kit view rendering connected Teamwork Graph entities (goals,
 * related Jira work items, Confluence decision docs, deployments, contributors)
 * alongside live SecureFlow security findings and gate recommendations.
 */
export default function ContextGraphView({ product = "jira", resolverMethod = "getIssueContext" }) {
  const [loading, setLoading] = useState(true);
  const [pushing, setPushing] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [data, setData] = useState(null);
  const [loadError, setLoadError] = useState("");
  const [pushFeedback, setPushFeedback] = useState(null);

  const [apiUrlInput, setApiUrlInput] = useState("");
  const [apiTokenInput, setApiTokenInput] = useState("");
  const [queryKeyInput, setQueryKeyInput] = useState("");
  const [repoIdInput, setRepoIdInput] = useState("");
  const [configStatus, setConfigStatus] = useState(null);

  const applyResponse = useCallback((res) => {
    setData(res);
    setLoadError("");
    if (res?.config) {
      setApiUrlInput((prev) => prev || res.config.baseUrl || "");
      setQueryKeyInput((prev) => prev || res.config.queryKey || "");
      setRepoIdInput((prev) => prev || res.config.repositoryId || "");
    }
  }, []);

  const refreshContext = useCallback(() => {
    setLoading(true);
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
      setPushFeedback(result);
      refreshContext();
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
      setConfigStatus(res);
      if (res?.ok) {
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

  if (loadError) {
    return (
      <SectionMessage appearance="error" title="Unable to load SecureFlow context">
        <Text>{loadError}</Text>
        <Button appearance="subtle" onClick={refreshContext}>
          Retry
        </Button>
      </SectionMessage>
    );
  }

  const graph = data?.teamworkGraph ?? {};
  const findingsState = data?.securityFindings ?? {};
  const analysis = data?.analysis ?? {};
  const diagnostics = graph.diagnostics ?? {};
  const goals = Array.isArray(graph.goals) ? graph.goals : [];
  const relatedIssues = Array.isArray(graph.relatedIssues) ? graph.relatedIssues : [];
  const decisionDocs = Array.isArray(graph.decisionDocs) ? graph.decisionDocs : [];
  const deployments = Array.isArray(graph.deployments) ? graph.deployments : [];
  const contributors = Array.isArray(graph.contributors) ? graph.contributors : [];
  const findings = Array.isArray(findingsState.findings) ? findingsState.findings : [];

  const isEmptyGraph =
    graph.status === "empty" &&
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

      {/* Rate limit / missing permission / partial degradation alerts */}
      {graph.status === "rate_limited" && (
        <SectionMessage appearance="warning" title="Atlassian Teamwork Graph rate limit reached">
          <Text>
            Retry in {diagnostics.retryAfterSeconds ?? 5}s. Partial Jira or finding context is shown
            when available.
          </Text>
        </SectionMessage>
      )}

      {(graph.status === "permission_denied" || diagnostics.missingScopes?.length > 0) && (
        <SectionMessage appearance="warning" title="Missing Teamwork Graph or product permissions">
          <Text>
            Some graph edges could not be queried under your account or app scopes. Missing scopes:{" "}
            {diagnostics.missingScopes?.join(", ") || "user authorization required"}.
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
            Targets updated: {pushFeedback.pushedTargets?.join(", ") || "none"}.{" "}
            {pushFeedback.errors?.join(" ") || ""}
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
                  {(analysis.reasons || []).map((reason, idx) => (
                    <Text key={`reason-${idx}`}>• {reason}</Text>
                  ))}
                </Stack>
              </SectionMessage>

              {analysis.nextSteps?.length > 0 && (
                <Box>
                  <Stack space="space.075">
                    <Heading size="xsmall">Recommended Actions Before Acting</Heading>
                    {analysis.nextSteps.map((step, idx) => (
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
                      {contributors.map((c) => (
                        <Tag
                          key={`${c.id}-${c.role}`}
                          text={`${c.displayName || c.id} (${c.role || "Contributor"})`}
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
                        key: `issue-${item.key}-${idx}`,
                        cells: [
                          { key: "key", content: <Strong>{item.key}</Strong> },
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
                        key: `doc-${doc.id}-${idx}`,
                        cells: [
                          { key: "title", content: <Strong>{doc.title}</Strong> },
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
                        key: `dep-${dep.id}-${idx}`,
                        cells: [
                          {
                            key: "name",
                            content: dep.url ? (
                              <Link href={dep.url} openNewTab>
                                {dep.name}
                              </Link>
                            ) : (
                              dep.name
                            ),
                          },
                          { key: "env", content: dep.environment || "unmapped" },
                          {
                            key: "state",
                            content: (
                              <Lozenge
                                appearance={
                                  String(dep.state).toLowerCase().includes("fail")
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
                      {goals.map((g) => (
                        <Tag key={g.id} text={`${g.name} (${g.status || "Active"})`} />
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
                  <Text>{findingsState.message}</Text>
                </SectionMessage>
              )}
              {(findingsState.status === "permission_denied" ||
                findingsState.status === "rate_limited" ||
                findingsState.status === "error") && (
                <SectionMessage appearance="warning" title="SecureFlow findings unavailable">
                  <Text>{findingsState.message}</Text>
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
                    key: `finding-${f.id || idx}`,
                    cells: [
                      {
                        key: "severity",
                        content: (
                          <Lozenge appearance={severityAppearance(f.severity)}>
                            {f.severity}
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
                findingsState.status === "empty" && (
                  <Text>No open SecureFlow findings match this entity.</Text>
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
                    onChange={(e) => setApiUrlInput(e.target.value)}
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
                    onChange={(e) => setApiTokenInput(e.target.value)}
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
                    onChange={(e) => setQueryKeyInput(e.target.value)}
                  />
                </Box>

                <Box>
                  <Label labelFor="secureflow-repo-id">Optional Repository Filter ID</Label>
                  <Textfield
                    id="secureflow-repo-id"
                    name="repositoryId"
                    value={repoIdInput}
                    placeholder="cuid..."
                    onChange={(e) => setRepoIdInput(e.target.value)}
                  />
                </Box>

                {configStatus && !configStatus.ok && (
                  <ErrorMessage>{configStatus.error}</ErrorMessage>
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
