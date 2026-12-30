"use client";

import { ArrowLeft, Bot, KeyRound, ShieldAlert, Wrench } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import type { AiAnalysis, ApiEnvelope, FindingDetail, FindingStatus, Remediation, RiskFactorDetail } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, PageHeader, Spinner } from "@/components/ui/feedback";
import { Select } from "@/components/ui/input";

function extractFactor(rf: FindingDetail["risk_factors"], key: string, shortKey: string): RiskFactorDetail | null {
  const nested = rf.factors?.[key] || rf.factors?.[shortKey];
  if (nested && typeof nested === "object") return nested;
  const direct = rf[key];
  if (direct && typeof direct === "object") return direct as RiskFactorDetail;
  return null;
}

function FactorBar({
  label,
  weight,
  detail,
}: {
  label: string;
  weight: string;
  detail: RiskFactorDetail | null;
}) {
  const rawScore = typeof detail?.value === "number" ? detail.value : typeof detail?.score === "number" ? detail.score : null;
  const score = rawScore != null ? Math.round(rawScore * 10) / 10 : null;
  const isUnknown = Boolean(detail?.unknown);
  const pct = rawScore != null ? Math.min(100, Math.max(0, rawScore)) : 0;

  return (
    <div className="space-y-1.5 rounded-md border border-border bg-muted/25 p-3">
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-2">
          <span className="font-medium text-foreground">{label}</span>
          <span className="font-mono text-[10px] text-muted-foreground">{weight}</span>
          {isUnknown ? <Badge variant="warning">unknown</Badge> : null}
        </div>
        <span className="font-mono font-semibold text-foreground">{score != null ? `${score}/100` : "—"}</span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-secondary">
        <div
          className={`h-full rounded-full ${
            isUnknown ? "bg-amber-500/80" : pct >= 80 ? "bg-red-500" : pct >= 60 ? "bg-orange-500" : pct >= 35 ? "bg-amber-400" : "bg-sky-400"
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="flex flex-wrap justify-between gap-1 text-[11px] text-muted-foreground">
        <span>{detail?.source ? `Source: ${detail.source}` : "No source recorded"}</span>
        {detail?.detail ? <span>{detail.detail}</span> : null}
      </div>
    </div>
  );
}

export default function FindingDetailPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const queryClient = useQueryClient();
  const findingId = params.id;
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const findingQuery = useQuery({
    queryKey: ["finding", findingId],
    queryFn: () => apiRequest<ApiEnvelope<FindingDetail>>(`/findings/${findingId}`),
  });

  const statusMutation = useMutation({
    mutationFn: (next: FindingStatus) =>
      apiRequest<ApiEnvelope<FindingDetail>>(`/findings/${findingId}`, {
        method: "PATCH",
        body: { status: next },
      }),
    onSuccess: () => {
      setError(null);
      setNotice("Finding triage status updated.");
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["findings"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not update status."),
  });

  const analyzeMutation = useMutation({
    mutationFn: () => apiRequest<ApiEnvelope<AiAnalysis>>(`/findings/${findingId}/analyze`, { method: "POST" }),
    onSuccess: (res) => {
      setError(null);
      setNotice(`Analysis completed in ${res.data.mode} mode.`);
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Analysis failed."),
  });

  const remediateMutation = useMutation({
    mutationFn: () => apiRequest<ApiEnvelope<Remediation>>(`/findings/${findingId}/remediate`, { method: "POST" }),
    onSuccess: (res) => {
      setError(null);
      queryClient.invalidateQueries({ queryKey: ["finding", findingId] });
      queryClient.invalidateQueries({ queryKey: ["remediations"] });
      router.push(`/remediation?id=${res.data.id}`);
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not propose remediation."),
  });

  if (findingQuery.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner /> Loading finding details…
      </div>
    );
  }

  if (findingQuery.isError || !findingQuery.data) {
    return <Alert variant="error">{(findingQuery.error as Error)?.message || "Finding not found."}</Alert>;
  }

  const finding = findingQuery.data.data;
  const rf = finding.risk_factors || {};
  const analysis = finding.latest_analysis;
  const remediation = finding.latest_remediation;

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/findings" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3.5 w-3.5" /> Findings
        </Link>
        <span>/</span>
        <span className="font-mono">{finding.id.slice(0, 8)}</span>
      </div>

      <PageHeader
        title={finding.title}
        description={`${finding.repository_name || "Repository"} · ${finding.project_name || "Project"} · First seen ${formatDateTime(finding.first_seen_at)}`}
        badge={
          <>
            <SeverityBadge severity={finding.risk_severity} label={`risk-v1: ${finding.risk_score != null ? Math.round(finding.risk_score) : "—"} (${finding.risk_severity})`} />
            <Badge variant="outline">{finding.finding_type}</Badge>
            <StatusBadge status={finding.status} />
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select
              aria-label="Update finding status"
              className="h-8 w-40 text-xs"
              value={finding.status}
              disabled={statusMutation.isPending}
              onChange={(e) => statusMutation.mutate(e.target.value as FindingStatus)}
            >
              <option value="open">Open</option>
              <option value="in_review">In Review</option>
              <option value="resolved">Resolved</option>
              <option value="accepted_risk">Accepted Risk</option>
              <option value="false_positive">False Positive</option>
            </Select>
            <Button variant="outline" size="sm" disabled={analyzeMutation.isPending} onClick={() => analyzeMutation.mutate()}>
              {analyzeMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Bot className="h-3.5 w-3.5" />}
              Analyze
            </Button>
            {finding.finding_type === "vulnerability" ? (
              <Button size="sm" disabled={remediateMutation.isPending} onClick={() => remediateMutation.mutate()}>
                {remediateMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Wrench className="h-3.5 w-3.5" />}
                Propose Fix
              </Button>
            ) : null}
          </div>
        }
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Deterministic Risk Breakdown ({rf.model_version || "risk-v1"})</CardTitle>
            <CardDescription>
              {rf.formula || "R = 0.35·S + 0.25·E + 0.20·X + 0.20·C"} — missing evidence is marked unknown (50), never assumed safe.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <FactorBar label="Severity (S)" weight="35%" detail={extractFactor(rf, "severity", "S")} />
              <FactorBar label="Exploitability / EPSS (E)" weight="25%" detail={extractFactor(rf, "exploitability", "E")} />
              <FactorBar label="Exposure Context (X)" weight="20%" detail={extractFactor(rf, "exposure", "X")} />
              <FactorBar label="Criticality (C)" weight="20%" detail={extractFactor(rf, "criticality", "C")} />
            </div>
            {finding.risk_explanation ? (
              <p className="rounded-md border border-border bg-muted/20 p-3 text-xs leading-relaxed text-muted-foreground">
                {finding.risk_explanation}
              </p>
            ) : null}
            {Array.isArray(rf.flags) && rf.flags.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {rf.flags.map((flag) => (
                  <Badge key={flag} variant="warning">
                    {flag}
                  </Badge>
                ))}
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Finding Metadata</CardTitle>
            <CardDescription>Original advisory severity is preserved separately from CodeShield priority.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Advisory Severity</span>
              <span className="font-medium uppercase">{finding.severity_label || "unknown"}</span>
            </div>
            <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">CVSS Base Score</span>
              <span className="font-mono">{finding.cvss_score != null ? finding.cvss_score.toFixed(1) : "unknown"}</span>
            </div>
            <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Advisory ID</span>
              <span className="font-mono">{finding.advisory_id || "—"}</span>
            </div>
            {finding.package_name ? (
              <>
                <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
                  <span className="text-muted-foreground">Package</span>
                  <span className="font-mono">
                    {finding.package_name}@{finding.package_version || "unknown"}
                  </span>
                </div>
                <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
                  <span className="text-muted-foreground">Ecosystem</span>
                  <span>{finding.package_ecosystem}</span>
                </div>
                <div className="flex justify-between gap-2 border-b border-border/60 pb-2">
                  <span className="text-muted-foreground">Fixed Versions</span>
                  <span className="font-mono text-right">
                    {finding.fixed_versions.length > 0 ? finding.fixed_versions.slice(0, 4).join(", ") : "unknown"}
                  </span>
                </div>
              </>
            ) : null}
            {finding.aliases.length > 0 ? (
              <div className="pt-1">
                <div className="mb-1 text-muted-foreground">Aliases</div>
                <div className="flex flex-wrap gap-1">
                  {finding.aliases.map((alias) => (
                    <Badge key={alias} variant="outline" className="font-mono text-[10px]">
                      {alias}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      </div>

      {finding.finding_type === "secret" && finding.secret ? (
        <Alert variant="warning" title="Secret detection (redacted — never auto-revoked)">
          <div className="mt-1 space-y-1 font-mono text-[11px]">
            <div className="flex items-center gap-2">
              <KeyRound className="h-3.5 w-3.5" />
              Rule: <strong>{String(finding.secret.rule_id || "secret")}</strong>
            </div>
            <div>
              Location: {String(finding.secret.file_path || finding.secret.file || "unknown")}
              {finding.secret.line ? `:${String(finding.secret.line)}` : ""}
            </div>
            <div>Masked preview: {String(finding.secret.match || "[REDACTED]")}</div>
          </div>
          <p className="mt-2 text-xs">
            Raw secrets are redacted by Gitleaks and never stored or sent to LLM prompts. Rotate this credential manually and remove it from git history.
          </p>
        </Alert>
      ) : null}

      {finding.description ? (
        <Card>
          <CardHeader>
            <CardTitle>Advisory / Finding Description</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="whitespace-pre-wrap text-xs leading-relaxed text-muted-foreground">{finding.description}</p>
          </CardContent>
        </Card>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-2 space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-primary" /> Evidence-Grounded Analysis
              </CardTitle>
              <CardDescription>Validated JSON explanation grounded in stored OSV, EPSS, and scan evidence.</CardDescription>
            </div>
            {analysis ? (
              <Badge variant={analysis.mode === "llm" ? "success" : "warning"}>
                {analysis.mode}
              </Badge>
            ) : null}
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {!analysis ? (
              <div className="space-y-3 py-4 text-center text-muted-foreground">
                <p>No analysis generated yet for this finding.</p>
                <Button size="sm" variant="outline" disabled={analyzeMutation.isPending} onClick={() => analyzeMutation.mutate()}>
                  {analyzeMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Bot className="h-3.5 w-3.5" />}
                  Generate Analysis
                </Button>
              </div>
            ) : (
              <>
                {analysis.analysis.notice ? <Alert variant="info">{String(analysis.analysis.notice)}</Alert> : null}
                {analysis.analysis.summary ? (
                  <div>
                    <div className="mb-1 font-semibold text-foreground">Summary</div>
                    <p className="leading-relaxed text-muted-foreground">{analysis.analysis.summary}</p>
                  </div>
                ) : null}
                {analysis.analysis.impact ? (
                  <div>
                    <div className="mb-1 font-semibold text-foreground">Potential Impact</div>
                    <p className="leading-relaxed text-muted-foreground">{analysis.analysis.impact}</p>
                  </div>
                ) : null}
                {Array.isArray(analysis.analysis.recommendations) && analysis.analysis.recommendations.length > 0 ? (
                  <div>
                    <div className="mb-1 font-semibold text-foreground">Recommendations (human review required)</div>
                    <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                      {analysis.analysis.recommendations.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {Array.isArray(analysis.analysis.unknowns) && analysis.analysis.unknowns.length > 0 ? (
                  <div>
                    <div className="mb-1 font-semibold text-foreground">Evidence Gaps / Unknowns</div>
                    <ul className="list-disc space-y-1 pl-4 text-amber-400/90">
                      {analysis.analysis.unknowns.map((u, i) => (
                        <li key={i}>{u}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {analysis.citations.length > 0 ? (
                  <div className="border-t border-border pt-3">
                    <div className="mb-1.5 font-semibold text-foreground">Citations ({analysis.citations.length})</div>
                    <div className="flex flex-wrap gap-1.5">
                      {analysis.citations.map((c, idx) => (
                        <Badge key={idx} variant="outline" className="text-[10px]">
                          {c.source || c.title || c.evidence_id || "evidence"}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-primary" /> Remediation Status
            </CardTitle>
            <CardDescription>Compatibility validation and security rescanning are tracked separately.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {remediation ? (
              <>
                <div className="flex items-center justify-between">
                  <StatusBadge status={remediation.status} />
                  <span className="font-mono text-muted-foreground">
                    {remediation.current_version || "?"} → {remediation.target_version || "none"}
                  </span>
                </div>
                {remediation.validation_error ? (
                  <Alert variant="error">{remediation.validation_error}</Alert>
                ) : null}
                <Link href={`/remediation?id=${remediation.id}`}>
                  <Button variant="outline" size="sm" className="w-full">
                    Open Remediation Review
                  </Button>
                </Link>
              </>
            ) : finding.finding_type === "vulnerability" ? (
              <div className="space-y-3 py-4 text-center text-muted-foreground">
                <p>No remediation proposal has been created for this vulnerability yet.</p>
                <Button size="sm" disabled={remediateMutation.isPending} onClick={() => remediateMutation.mutate()}>
                  {remediateMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Wrench className="h-3.5 w-3.5" />}
                  Propose Upgrade
                </Button>
              </div>
            ) : (
              <p className="py-4 text-xs text-muted-foreground">
                Secret findings cannot be automatically patched. Rotate the exposed credential and purge it from version control history.
              </p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
