"use client";

import { CheckCircle2, Download, GitPullRequest, RefreshCw, ShieldCheck, Wrench, XCircle } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiDownloadBlob, ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, Remediation } from "@/lib/types";
import { formatDateTime, triggerBlobDownload } from "@/lib/utils";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Select } from "@/components/ui/input";

function RemediationContent() {
  const searchParams = useSearchParams();
  const queryClient = useQueryClient();
  const { activeRole } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";

  const [statusFilter, setStatusFilter] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get("id"));
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const listQuery = useQuery({
    queryKey: ["remediations", statusFilter],
    queryFn: () => {
      const params = new URLSearchParams({ limit: "50" });
      if (statusFilter) params.set("status", statusFilter);
      return apiRequest<ApiEnvelope<Remediation[]>>(`/remediations?${params.toString()}`);
    },
    refetchInterval: (q) => {
      const items = q.state.data?.data ?? [];
      return items.some((r) => r.status === "queued" || r.status === "validating") ? 2500 : false;
    },
  });

  const items = listQuery.data?.data ?? [];
  useEffect(() => {
    if (!selectedId && items.length > 0) {
      setSelectedId(items[0].id);
    }
  }, [selectedId, items]);

  const active = items.find((item) => item.id === selectedId) ?? items[0] ?? null;

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ["remediations"] });
    queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
  };

  const validateMutation = useMutation({
    mutationFn: (id: string) => apiRequest<ApiEnvelope<Remediation>>(`/remediations/${id}/validate`, { method: "POST" }),
    onSuccess: () => {
      setError(null);
      setNotice("Re-validation queued via Celery worker.");
      invalidate();
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not re-validate."),
  });

  const approveMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest<ApiEnvelope<Remediation>>(`/remediations/${id}/approve`, {
        method: "POST",
        body: { note: note.trim() },
      }),
    onSuccess: () => {
      setError(null);
      setNote("");
      setNotice("Remediation approved. You can now download the patch or open a pull request (when GitHub is configured).");
      invalidate();
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Approval failed."),
  });

  const rejectMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest<ApiEnvelope<Remediation>>(`/remediations/${id}/reject`, {
        method: "POST",
        body: { note: note.trim() },
      }),
    onSuccess: () => {
      setError(null);
      setNote("");
      setNotice("Remediation rejected.");
      invalidate();
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Rejection failed."),
  });

  const prMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest<ApiEnvelope<Remediation>>(`/remediations/${id}/pull-request`, {
        method: "POST",
        body: {},
      }),
    onSuccess: (res) => {
      setError(null);
      setNotice(`Pull request opened: ${res.data.pull_request?.url || "recorded"}`);
      invalidate();
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not open pull request."),
  });

  async function handleDownloadPatch(id: string) {
    setError(null);
    try {
      const { blob, filename } = await apiDownloadBlob(`/remediations/${id}/patch`);
      triggerBlobDownload(filename || `codeshield-remediation-${id.slice(0, 8)}.patch`, blob);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Patch download failed.");
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Remediation"
        description="Isolated upgrade proposals with separate compatibility validation and security rescanning. Human approval is always enforced."
        actions={
          <Select
            aria-label="Filter remediations by status"
            className="h-8 w-48 text-xs"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="queued">Queued</option>
            <option value="validating">Validating</option>
            <option value="ready_for_review">Ready for Review</option>
            <option value="needs_review">Needs Review</option>
            <option value="approved">Approved</option>
            <option value="pull_request_opened">PR Opened</option>
            <option value="rejected">Rejected</option>
            <option value="failed">Failed</option>
          </Select>
        }
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      {listQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading remediation proposals…
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={<Wrench className="h-7 w-7" />}
          title="No remediation proposals yet"
          description="Open a vulnerability finding and click Propose Fix to generate an isolated, validated upgrade proposal."
          action={
            <Link href="/findings">
              <Button>Browse Findings</Button>
            </Link>
          }
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="h-fit">
            <CardHeader>
              <CardTitle>Proposals ({items.length})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(item.id);
                    setError(null);
                    setNotice(null);
                  }}
                  className={`w-full rounded-md border p-3 text-left text-xs transition-colors ${
                    active?.id === item.id ? "border-primary/50 bg-primary/10" : "border-border hover:bg-accent/40"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-foreground">{item.package_name || item.strategy}</span>
                    <StatusBadge status={item.status} />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-muted-foreground">
                    {item.current_version || "?"} → {item.target_version || "none"}
                  </div>
                  <div className="mt-1 text-[10px] text-muted-foreground">{formatDateTime(item.created_at)}</div>
                </button>
              ))}
            </CardContent>
          </Card>

          {active ? (
            <div className="space-y-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <CardTitle className="flex items-center gap-2 font-mono">
                        {active.package_name || "Remediation"}: {active.current_version || "?"} → {active.target_version || "none"}
                      </CardTitle>
                      <CardDescription>
                        Ecosystem: {active.ecosystem || "—"} · Manifest: {active.manifest_path || "pending"} ·{" "}
                        <Link href={`/findings/${active.finding_id}`} className="text-primary hover:underline">
                          View finding →
                        </Link>
                      </CardDescription>
                    </div>
                    <StatusBadge status={active.status} />
                  </div>
                </CardHeader>
                <CardContent className="space-y-4 text-xs">
                  {active.validation_error ? <Alert variant="error">{active.validation_error}</Alert> : null}

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-md border border-border bg-muted/25 p-3 space-y-1.5">
                      <div className="flex items-center justify-between font-semibold">
                        <span>Compatibility Check</span>
                        <Badge variant={active.compatibility?.status === "passed" ? "success" : "muted"}>
                          {String(active.compatibility?.status || "pending")}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-muted-foreground">
                        Dependency resolution with lifecycle scripts disabled. A passing build alone never proves security.
                      </p>
                      {Object.keys(active.compatibility || {}).length > 0 ? (
                        <pre className="max-h-40 overflow-auto rounded bg-black/30 p-2 font-mono text-[10px]">
                          {JSON.stringify(active.compatibility, null, 2)}
                        </pre>
                      ) : null}
                    </div>

                    <div className="rounded-md border border-border bg-muted/25 p-3 space-y-1.5">
                      <div className="flex items-center justify-between font-semibold">
                        <span className="flex items-center gap-1.5">
                          <ShieldCheck className="h-3.5 w-3.5 text-primary" /> Security Rescan
                        </span>
                        <Badge variant={active.security_rescan?.status === "passed" ? "success" : "muted"}>
                          {String(active.security_rescan?.status || "pending")}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-muted-foreground">
                        Independent SBOM + OSV rescan verifying whether the target advisory is resolved.
                      </p>
                      {Object.keys(active.security_rescan || {}).length > 0 ? (
                        <pre className="max-h-40 overflow-auto rounded bg-black/30 p-2 font-mono text-[10px]">
                          {JSON.stringify(active.security_rescan, null, 2)}
                        </pre>
                      ) : null}
                    </div>
                  </div>

                  {active.patch?.unified_diff ? (
                    <div>
                      <div className="mb-1.5 font-semibold text-foreground">Unified Patch Diff</div>
                      <pre className="max-h-64 overflow-auto rounded-md border border-border bg-black/40 p-3 font-mono text-[11px] leading-relaxed">
                        {active.patch.unified_diff}
                      </pre>
                    </div>
                  ) : null}

                  <div className="space-y-3 border-t border-border pt-4">
                    {isAdmin && ["ready_for_review", "needs_review"].includes(active.status) ? (
                      <div className="space-y-2">
                        <Input
                          aria-label="Reviewer decision note"
                          placeholder="Optional review note (recorded in audit log)…"
                          value={note}
                          onChange={(e) => setNote(e.target.value)}
                          maxLength={500}
                        />
                        <div className="flex flex-wrap gap-2">
                          {active.status === "ready_for_review" ? (
                            <Button
                              size="sm"
                              disabled={approveMutation.isPending}
                              onClick={() => approveMutation.mutate(active.id)}
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              Approve Fix
                            </Button>
                          ) : null}
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={rejectMutation.isPending}
                            onClick={() => rejectMutation.mutate(active.id)}
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject
                          </Button>
                        </div>
                      </div>
                    ) : null}

                    {!isAdmin && active.status === "ready_for_review" ? (
                      <Alert variant="info">Only an Owner or Admin can approve or reject remediation proposals.</Alert>
                    ) : null}

                    <div className="flex flex-wrap gap-2">
                      {["needs_review", "failed"].includes(active.status) ? (
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={validateMutation.isPending}
                          onClick={() => validateMutation.mutate(active.id)}
                        >
                          <RefreshCw className="h-3.5 w-3.5" />
                          Re-validate
                        </Button>
                      ) : null}
                      {["approved", "pull_request_opened"].includes(active.status) ? (
                        <Button variant="outline" size="sm" onClick={() => handleDownloadPatch(active.id)}>
                          <Download className="h-3.5 w-3.5" />
                          Download Patch
                        </Button>
                      ) : null}
                      {isAdmin && active.status === "approved" && !active.pull_request ? (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={prMutation.isPending}
                          onClick={() => prMutation.mutate(active.id)}
                        >
                          <GitPullRequest className="h-3.5 w-3.5" />
                          Open Pull Request
                        </Button>
                      ) : null}
                    </div>

                    {active.pull_request?.url ? (
                      <Alert variant="success" title="Pull request opened (never auto-merged)">
                        <a href={active.pull_request.url} target="_blank" rel="noreferrer" className="underline">
                          {active.pull_request.url}
                        </a>
                      </Alert>
                    ) : null}
                  </div>
                </CardContent>
              </Card>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

export default function RemediationPage() {
  return (
    <Suspense
      fallback={
        <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading remediations…
        </div>
      }
    >
      <RemediationContent />
    </Suspense>
  );
}
