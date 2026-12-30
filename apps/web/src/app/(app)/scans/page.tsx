"use client";

import { Play, RefreshCw, ScanSearch } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import type { ApiEnvelope, Repository, ScanDetail } from "@/lib/types";
import { formatDateTime, formatDuration } from "@/lib/utils";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Select } from "@/components/ui/input";

export default function ScansPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedRepo, setSelectedRepo] = useState("");
  const [error, setError] = useState<string | null>(null);

  const reposQuery = useQuery({
    queryKey: ["repositories"],
    queryFn: () => apiRequest<ApiEnvelope<Repository[]>>("/repositories"),
  });

  const scansQuery = useQuery({
    queryKey: ["scans", statusFilter],
    queryFn: () => {
      const params = new URLSearchParams({ limit: "50" });
      if (statusFilter) params.set("status", statusFilter);
      return apiRequest<ApiEnvelope<ScanDetail[]>>(`/scans?${params.toString()}`);
    },
    refetchInterval: (q) => {
      const items = q.state.data?.data ?? [];
      return items.some((s) => s.status === "queued" || s.status === "running") ? 2500 : false;
    },
  });

  const repos = reposQuery.data?.data ?? [];
  const scans = scansQuery.data?.data ?? [];

  useEffect(() => {
    if (!selectedRepo && repos.length > 0) {
      setSelectedRepo(repos[0].id);
    }
  }, [selectedRepo, repos]);

  const startScan = useMutation({
    mutationFn: (repositoryId: string) =>
      apiRequest<ApiEnvelope<ScanDetail>>("/scans", {
        method: "POST",
        body: { repository_id: repositoryId },
      }),
    onSuccess: (res) => {
      setError(null);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      router.push(`/scans/${res.data.id}`);
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Could not queue scan.");
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        description="Immutable audit trail of asynchronous security scans processed via Redis and Celery."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {repos.length > 0 ? (
              <>
                <Select
                  aria-label="Repository to scan"
                  className="h-8 w-48 text-xs"
                  value={selectedRepo}
                  onChange={(e) => setSelectedRepo(e.target.value)}
                >
                  {repos.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </Select>
                <Button size="sm" disabled={!selectedRepo || startScan.isPending} onClick={() => startScan.mutate(selectedRepo)}>
                  {startScan.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  Run Scan
                </Button>
              </>
            ) : null}
            <Button variant="outline" size="sm" onClick={() => scansQuery.refetch()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
          </div>
        }
      />

      {error ? <Alert variant="error">{error}</Alert> : null}

      <div className="flex items-center gap-2">
        <Select
          aria-label="Filter scans by status"
          className="h-8 w-44 text-xs"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="">All statuses</option>
          <option value="queued">Queued</option>
          <option value="running">Running</option>
          <option value="completed">Completed</option>
          <option value="failed">Failed</option>
        </Select>
        <span className="text-xs text-muted-foreground">
          {scansQuery.data?.meta?.total ?? scans.length} total scans
        </span>
      </div>

      {scansQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading scans…
        </div>
      ) : scans.length === 0 ? (
        <EmptyState
          icon={<ScanSearch className="h-7 w-7" />}
          title="No scans recorded"
          description="Import a repository and trigger your first scan to inspect packages, vulnerabilities, secrets, and licenses."
          action={
            <Link href="/repositories">
              <Button>Go to Repositories</Button>
            </Link>
          }
        />
      ) : (
        <Card>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                  <tr>
                    <th className="px-4 py-3 font-medium">Repository</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Severity Breakdown</th>
                    <th className="px-4 py-3 font-medium">Packages</th>
                    <th className="px-4 py-3 font-medium">Duration</th>
                    <th className="px-4 py-3 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {scans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-accent/25">
                      <td className="px-4 py-3">
                        <Link href={`/scans/${scan.id}`} className="font-medium text-foreground hover:text-primary hover:underline">
                          {scan.repository_name || scan.repository_id.slice(0, 8)}
                        </Link>
                        <div className="font-mono text-[10px] text-muted-foreground">{scan.id.slice(0, 8)}…</div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={scan.status} />
                        {scan.error_code ? (
                          <div className="mt-1 font-mono text-[10px] text-red-400">{scan.error_code}</div>
                        ) : null}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {(["critical", "high", "medium", "low"] as const).map((level) => {
                            const count = scan.severity_counts?.[level] || 0;
                            if (!count) return null;
                            return <SeverityBadge key={level} severity={level} label={`${count} ${level}`} />;
                          })}
                          {scan.finding_count === 0 ? (
                            <span className="text-muted-foreground">0 findings</span>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-muted-foreground">{scan.package_count}</td>
                      <td className="px-4 py-3 text-muted-foreground">{formatDuration(scan.duration_ms)}</td>
                      <td className="px-4 py-3 text-muted-foreground">{formatDateTime(scan.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
