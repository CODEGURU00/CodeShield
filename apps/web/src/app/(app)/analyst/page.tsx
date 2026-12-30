"use client";

import { Bot, Send, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import type { AiAnalysis, AnalystStatus, ApiEnvelope, Project } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge, SeverityBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Select } from "@/components/ui/input";

export default function AnalystPage() {
  const queryClient = useQueryClient();
  const [question, setQuestion] = useState("");
  const [projectId, setProjectId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [selectedAnalysis, setSelectedAnalysis] = useState<AiAnalysis | null>(null);

  const statusQuery = useQuery({
    queryKey: ["analyst-status"],
    queryFn: () => apiRequest<ApiEnvelope<AnalystStatus>>("/analyst/status"),
  });

  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiRequest<ApiEnvelope<Project[]>>("/projects"),
  });

  const historyQuery = useQuery({
    queryKey: ["analyst-history"],
    queryFn: () => apiRequest<ApiEnvelope<AiAnalysis[]>>("/analyst/history?limit=30"),
  });

  const askMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<AiAnalysis>>("/analyst/query", {
        method: "POST",
        body: {
          question: question.trim(),
          project_id: projectId || null,
        },
      }),
    onSuccess: (res) => {
      setError(null);
      setQuestion("");
      setSelectedAnalysis(res.data);
      queryClient.invalidateQueries({ queryKey: ["analyst-history"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Analyst query failed."),
  });

  const status = statusQuery.data?.data;
  const projects = projectsQuery.data?.data ?? [];
  const history = historyQuery.data?.data ?? [];
  const active = selectedAnalysis ?? history[0] ?? null;

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (question.trim().length < 3) {
      setError("Enter a question of at least 3 characters.");
      return;
    }
    setError(null);
    askMutation.mutate();
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Security Analyst"
        description="Evidence-grounded security Q&A backed by OSV records, SBOM data, and deterministic scan findings."
        badge={
          status ? (
            <Badge variant={status.mode === "llm" ? "success" : "warning"}>
              {status.mode === "llm" ? `LLM: ${status.provider}` : "Deterministic Fallback Mode"}
            </Badge>
          ) : null
        }
      />

      {status ? (
        <Alert variant={status.mode === "llm" ? "info" : "warning"} title={status.mode === "llm" ? "LLM Analyst Active" : "Deterministic Mode (no LLM API key configured)"}>
          {status.notice} Outputs are schema-validated and require human review before taking consequential action.
        </Alert>
      ) : null}

      {error ? <Alert variant="error">{error}</Alert> : null}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card>
            <CardHeader>
              <CardTitle>Ask about your supply-chain risk</CardTitle>
              <CardDescription>
                Examples: &ldquo;Which findings are most urgent?&rdquo;, &ldquo;Summarize secrets detected&rdquo;, &ldquo;Explain lodash vulnerabilities&rdquo;.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleSubmit} className="space-y-3">
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Select
                    aria-label="Scope question to project"
                    className="sm:w-52 text-xs"
                    value={projectId}
                    onChange={(e) => setProjectId(e.target.value)}
                  >
                    <option value="">All projects (Org scope)</option>
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </Select>
                  <Input
                    aria-label="Security analyst question"
                    value={question}
                    onChange={(e) => setQuestion(e.target.value)}
                    placeholder="Ask about vulnerabilities, packages, CVEs, or remediation priorities…"
                    maxLength={500}
                    required
                  />
                  <Button type="submit" disabled={askMutation.isPending} className="shrink-0">
                    {askMutation.isPending ? <Spinner className="h-4 w-4" /> : <Send className="h-4 w-4" />}
                    Ask
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {active ? (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <CardTitle className="flex items-center gap-2">
                    <Bot className="h-4 w-4 text-primary" />
                    {active.question || "Finding Analysis"}
                  </CardTitle>
                  <div className="flex items-center gap-2">
                    <Badge variant={active.mode === "llm" ? "success" : "warning"}>{active.mode}</Badge>
                    <Badge variant="outline">{active.scope}</Badge>
                    {active.analysis.confidence ? (
                      <Badge variant="secondary">confidence: {String(active.analysis.confidence)}</Badge>
                    ) : null}
                  </div>
                </div>
                <CardDescription>
                  Provider: {active.provider} · {formatDateTime(active.created_at)}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 text-xs">
                {active.analysis.summary ? (
                  <div className="rounded-md border border-border bg-muted/25 p-3 leading-relaxed text-foreground">
                    {active.analysis.summary}
                  </div>
                ) : null}

                {Array.isArray(active.analysis.recommendations) && active.analysis.recommendations.length > 0 ? (
                  <div>
                    <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-foreground">
                      <ShieldCheck className="h-3.5 w-3.5 text-primary" /> Recommendations (Human review required)
                    </div>
                    <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                      {active.analysis.recommendations.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {Array.isArray(active.analysis.unknowns) && active.analysis.unknowns.length > 0 ? (
                  <div>
                    <div className="mb-1.5 font-semibold text-amber-400">Unknowns / Evidence Gaps</div>
                    <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                      {active.analysis.unknowns.map((u, i) => (
                        <li key={i}>{u}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {active.evidence_map && Object.keys(active.evidence_map).length > 0 ? (
                  <div className="border-t border-border pt-3">
                    <div className="mb-2 font-semibold text-foreground">Matched Evidence References</div>
                    <div className="space-y-1.5">
                      {Object.entries(active.evidence_map).map(([evId, ref]) => (
                        <div key={evId} className="flex items-center justify-between gap-2 rounded border border-border bg-muted/20 px-3 py-2">
                          <div className="min-w-0">
                            {ref.finding_id ? (
                              <Link href={`/findings/${ref.finding_id}`} className="font-medium text-primary hover:underline truncate block">
                                {ref.title || ref.finding_id}
                              </Link>
                            ) : (
                              <span className="font-medium">{ref.title || evId}</span>
                            )}
                            <span className="font-mono text-[10px] text-muted-foreground">
                              {ref.advisory_id || ref.package_name || evId}
                            </span>
                          </div>
                          {ref.risk_severity ? <SeverityBadge severity={ref.risk_severity} /> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : (
            <EmptyState
              icon={<Bot className="h-7 w-7" />}
              title="No analyst conversations yet"
              description="Ask a question above to query persisted scan evidence without fabricating CVEs or unverified claims."
            />
          )}
        </div>

        <Card className="h-fit">
          <CardHeader>
            <CardTitle>Analysis History</CardTitle>
            <CardDescription>Recent organization Q&amp;A and finding analyses.</CardDescription>
          </CardHeader>
          <CardContent>
            {historyQuery.isLoading ? (
              <div className="flex items-center justify-center py-8">
                <Spinner />
              </div>
            ) : history.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">No history yet.</p>
            ) : (
              <div className="space-y-1.5">
                {history.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedAnalysis(item)}
                    className={`w-full rounded-md border px-3 py-2 text-left text-xs transition-colors ${
                      active?.id === item.id
                        ? "border-primary/50 bg-primary/10"
                        : "border-border hover:bg-accent/40"
                    }`}
                  >
                    <div className="line-clamp-2 font-medium text-foreground">
                      {item.question || "Finding analysis"}
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[10px] text-muted-foreground">
                      <span>{item.scope} · {item.mode}</span>
                      <span>{formatDateTime(item.created_at)}</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
