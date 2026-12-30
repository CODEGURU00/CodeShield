"use client";

import { Download, FilePlus2, FileText } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiDownloadBlob, ApiClientError, apiRequest } from "@/lib/api";
import type { ApiEnvelope, FindingSummary, Project, ScanDetail, SecurityReport } from "@/lib/types";
import { formatBytes, formatDateTime, shortHash, triggerBlobDownload } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Label, Select } from "@/components/ui/input";

export default function ReportsPage() {
  const queryClient = useQueryClient();
  const [reportType, setReportType] = useState<"scan_summary" | "project_report" | "finding_report">("scan_summary");
  const [format, setFormat] = useState<"pdf" | "json">("pdf");
  const [targetId, setTargetId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const reportsQuery = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiRequest<ApiEnvelope<SecurityReport[]>>("/reports?limit=50"),
  });
  const scansQuery = useQuery({
    queryKey: ["scans-for-reports"],
    queryFn: () => apiRequest<ApiEnvelope<ScanDetail[]>>("/scans?status=completed&limit=50"),
  });
  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiRequest<ApiEnvelope<Project[]>>("/projects"),
  });
  const findingsQuery = useQuery({
    queryKey: ["findings-for-reports"],
    queryFn: () => apiRequest<ApiEnvelope<FindingSummary[]>>("/findings?limit=50"),
  });

  const scans = scansQuery.data?.data ?? [];
  const projects = projectsQuery.data?.data ?? [];
  const findings = findingsQuery.data?.data ?? [];
  const reports = reportsQuery.data?.data ?? [];

  useEffect(() => {
    if (reportType === "scan_summary") setTargetId(scans[0]?.id || "");
    else if (reportType === "project_report") setTargetId(projects[0]?.id || "");
    else setTargetId(findings[0]?.id || "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reportType, scans.length, projects.length, findings.length]);

  const generateMutation = useMutation({
    mutationFn: () => {
      const body: Record<string, string> = { type: reportType, format };
      if (reportType === "scan_summary") body.scan_id = targetId;
      if (reportType === "project_report") body.project_id = targetId;
      if (reportType === "finding_report") body.finding_id = targetId;
      return apiRequest<ApiEnvelope<SecurityReport>>("/reports", {
        method: "POST",
        body,
      });
    },
    onSuccess: (res) => {
      setError(null);
      setNotice(`Generated ${res.data.format.toUpperCase()} report "${res.data.filename}".`);
      queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not generate report."),
  });

  async function handleDownload(report: SecurityReport) {
    setError(null);
    try {
      const { blob, filename } = await apiDownloadBlob(`/reports/${report.id}/download`);
      triggerBlobDownload(filename || report.filename, blob);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Download failed.");
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!targetId) {
      setError("Select a target entity first.");
      return;
    }
    setError(null);
    setNotice(null);
    generateMutation.mutate();
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Reports"
        description="Export deterministic executive summaries, vulnerability reports, dependency inventories, secret counts, and license reviews as JSON or PDF."
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <Card>
        <CardHeader>
          <CardTitle>Generate Report</CardTitle>
          <CardDescription>Every report stores its SHA-256 integrity hash alongside the generated file.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="grid gap-4 md:grid-cols-4">
            <div className="space-y-1.5">
              <Label htmlFor="report-type">Report scope</Label>
              <Select
                id="report-type"
                value={reportType}
                onChange={(e) => setReportType(e.target.value as typeof reportType)}
              >
                <option value="scan_summary">Scan Summary</option>
                <option value="project_report">Project Report</option>
                <option value="finding_report">Single Finding</option>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="report-format">Format</Label>
              <Select id="report-format" value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>
                <option value="pdf">PDF</option>
                <option value="json">JSON</option>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="report-target">Target</Label>
              <Select id="report-target" value={targetId} onChange={(e) => setTargetId(e.target.value)} required>
                {reportType === "scan_summary" &&
                  (scans.length === 0 ? (
                    <option value="">No completed scans yet</option>
                  ) : (
                    scans.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.repository_name || s.id.slice(0, 8)} ({s.finding_count} findings)
                      </option>
                    ))
                  ))}
                {reportType === "project_report" &&
                  (projects.length === 0 ? (
                    <option value="">No projects yet</option>
                  ) : (
                    projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))
                  ))}
                {reportType === "finding_report" &&
                  (findings.length === 0 ? (
                    <option value="">No findings yet</option>
                  ) : (
                    findings.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.title.slice(0, 56)}
                      </option>
                    ))
                  ))}
              </Select>
            </div>
            <div className="flex items-end">
              <Button type="submit" className="w-full" disabled={generateMutation.isPending || !targetId}>
                {generateMutation.isPending ? <Spinner /> : <FilePlus2 className="h-4 w-4" />}
                Generate
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {reportsQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading reports…
        </div>
      ) : reports.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-7 w-7" />}
          title="No reports generated yet"
          description="Select a completed scan, project, or finding above to generate a downloadable JSON or PDF report."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">Filename</th>
                  <th className="px-4 py-3 font-medium">Scope</th>
                  <th className="px-4 py-3 font-medium">Format</th>
                  <th className="px-4 py-3 font-medium">SHA-256</th>
                  <th className="px-4 py-3 font-medium">Size</th>
                  <th className="px-4 py-3 font-medium">Created</th>
                  <th className="px-4 py-3 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {reports.map((report) => (
                  <tr key={report.id} className="hover:bg-accent/25">
                    <td className="px-4 py-3 font-mono text-[11px] font-medium text-foreground">{report.filename}</td>
                    <td className="px-4 py-3">
                      <Badge variant="outline">{report.type.replaceAll("_", " ")}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge variant="secondary" className="uppercase">
                        {report.format}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 font-mono text-[10px] text-muted-foreground">{shortHash(report.sha256, 14)}…</td>
                    <td className="px-4 py-3 text-muted-foreground">{formatBytes(report.size_bytes)}</td>
                    <td className="px-4 py-3 text-muted-foreground">{formatDateTime(report.created_at)}</td>
                    <td className="px-4 py-3 text-right">
                      <Button variant="outline" size="sm" onClick={() => handleDownload(report)}>
                        <Download className="h-3.5 w-3.5" />
                        Download
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
