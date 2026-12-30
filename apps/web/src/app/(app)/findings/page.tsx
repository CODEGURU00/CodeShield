"use client";

import { ChevronLeft, ChevronRight, Search, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api";
import type { ApiEnvelope, FindingSummary, Repository } from "@/lib/types";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Select } from "@/components/ui/input";

const PAGE_SIZE = 25;

export default function FindingsPage() {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [findingType, setFindingType] = useState("");
  const [repositoryId, setRepositoryId] = useState("");
  const [sort, setSort] = useState("risk_desc");
  const [includeHistory, setIncludeHistory] = useState(false);
  const [offset, setOffset] = useState(0);

  const reposQuery = useQuery({
    queryKey: ["repositories"],
    queryFn: () => apiRequest<ApiEnvelope<Repository[]>>("/repositories"),
  });

  const findingsQuery = useQuery({
    queryKey: ["findings", search, severity, status, findingType, repositoryId, sort, includeHistory, offset],
    queryFn: () => {
      const params = new URLSearchParams({
        sort,
        limit: String(PAGE_SIZE),
        offset: String(offset),
      });
      if (search.trim()) params.set("q", search.trim());
      if (severity) params.set("severity", severity);
      if (status) params.set("status", status);
      if (findingType) params.set("finding_type", findingType);
      if (repositoryId) params.set("repository_id", repositoryId);
      if (includeHistory) params.set("include_history", "true");
      return apiRequest<ApiEnvelope<FindingSummary[]>>(`/findings?${params.toString()}`);
    },
  });

  const repos = reposQuery.data?.data ?? [];
  const findings = findingsQuery.data?.data ?? [];
  const total = findingsQuery.data?.meta?.total ?? findings.length;

  function resetPage(fn: () => void) {
    fn();
    setOffset(0);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Findings"
        description="Search, filter, and prioritize dependency vulnerabilities and redacted secrets. Advisory CVSS stays separate from risk-v1 contextual priority."
      />

      <Card className="p-4">
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-6">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              aria-label="Search findings"
              className="pl-9 text-xs"
              placeholder="Search title, package, CVE, GHSA…"
              value={search}
              onChange={(e) => resetPage(() => setSearch(e.target.value))}
            />
          </div>
          <Select aria-label="Filter by severity" className="text-xs" value={severity} onChange={(e) => resetPage(() => setSeverity(e.target.value))}>
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
          <Select aria-label="Filter by type" className="text-xs" value={findingType} onChange={(e) => resetPage(() => setFindingType(e.target.value))}>
            <option value="">All types</option>
            <option value="vulnerability">Vulnerability</option>
            <option value="secret">Secret</option>
          </Select>
          <Select aria-label="Filter by status" className="text-xs" value={status} onChange={(e) => resetPage(() => setStatus(e.target.value))}>
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="in_review">In Review</option>
            <option value="resolved">Resolved</option>
            <option value="accepted_risk">Accepted Risk</option>
            <option value="false_positive">False Positive</option>
          </Select>
          <Select aria-label="Sort findings" className="text-xs" value={sort} onChange={(e) => resetPage(() => setSort(e.target.value))}>
            <option value="risk_desc">Risk: High → Low</option>
            <option value="risk_asc">Risk: Low → High</option>
            <option value="cvss_desc">CVSS: High → Low</option>
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </Select>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <Select
              aria-label="Filter by repository"
              className="h-8 w-52 text-xs"
              value={repositoryId}
              onChange={(e) => resetPage(() => setRepositoryId(e.target.value))}
            >
              <option value="">All repositories</option>
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </Select>
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
              <input
                type="checkbox"
                checked={includeHistory}
                onChange={(e) => resetPage(() => setIncludeHistory(e.target.checked))}
                className="rounded border-border accent-primary"
              />
              Include superseded scan history
            </label>
          </div>
          <div className="text-xs text-muted-foreground">{total} matching findings</div>
        </div>
      </Card>

      {findingsQuery.isError ? (
        <Alert variant="error">{(findingsQuery.error as Error)?.message || "Could not load findings."}</Alert>
      ) : findingsQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading findings…
        </div>
      ) : findings.length === 0 ? (
        <EmptyState
          icon={<ShieldAlert className="h-7 w-7" />}
          title="No findings match these filters"
          description="Run a security scan on a repository or adjust your filters above."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">Finding</th>
                  <th className="px-4 py-3 font-medium">Package / Secret</th>
                  <th className="px-4 py-3 font-medium">Repository</th>
                  <th className="px-4 py-3 font-medium">Advisory CVSS</th>
                  <th className="px-4 py-3 font-medium">risk-v1 Priority</th>
                  <th className="px-4 py-3 font-medium">Fix</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {findings.map((f) => (
                  <tr key={f.id} className="hover:bg-accent/25">
                    <td className="px-4 py-3 max-w-xs">
                      <Link href={`/findings/${f.id}`} className="font-medium text-foreground hover:text-primary hover:underline block truncate">
                        {f.title}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <Badge variant="outline">{f.finding_type}</Badge>
                        {f.advisory_id ? (
                          <span className="font-mono text-[10px] text-muted-foreground">{f.advisory_id}</span>
                        ) : null}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                      {f.package_name ? (
                        <>
                          <div className="text-foreground">{f.package_name}</div>
                          <div>
                            {f.package_ecosystem} · {f.package_version || "unknown"}
                          </div>
                        </>
                      ) : f.secret ? (
                        <>
                          <div className="text-foreground">{f.secret.rule_id || "secret"}</div>
                          <div>
                            {f.secret.file_path || f.secret.file || "unknown"}
                            {f.secret.line ? `:${f.secret.line}` : ""}
                          </div>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="px-4 py-3 text-muted-foreground">
                      <div>{f.repository_name || "—"}</div>
                      <div className="text-[10px]">{f.project_name || ""}</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-muted-foreground">
                      {f.cvss_score != null ? (
                        <span>
                          {f.cvss_score.toFixed(1)}
                          {f.severity_label ? ` (${f.severity_label})` : ""}
                        </span>
                      ) : (
                        f.severity_label || "unknown"
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-foreground">
                          {f.risk_score != null ? Math.round(f.risk_score) : "—"}
                        </span>
                        <SeverityBadge severity={f.risk_severity} />
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                      {f.finding_type === "secret"
                        ? "Rotate key"
                        : f.fixed_versions.length > 0
                          ? f.fixed_versions[0]
                          : "unknown"}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={f.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {total > PAGE_SIZE ? (
            <div className="flex items-center justify-between border-t border-border px-4 py-3 text-xs text-muted-foreground">
              <span>
                Showing {offset + 1}–{Math.min(offset + PAGE_SIZE, total)} of {total}
              </span>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
                  <ChevronLeft className="h-3.5 w-3.5" /> Prev
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          ) : null}
        </Card>
      )}
    </div>
  );
}
