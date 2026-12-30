"use client";

import { ArrowLeft, Download, FileJson, RefreshCw } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiRequest } from "@/lib/api";
import type {
  ApiEnvelope,
  FindingSummary,
  PackageRecord,
  SbomRecord,
  ScanDetail,
  ScanLog,
} from "@/lib/types";
import { downloadTextFile, formatDateTime, formatDuration, shortHash } from "@/lib/utils";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, PageHeader, Spinner } from "@/components/ui/feedback";

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const scanId = params.id;
  const [tab, setTab] = useState<"findings" | "packages" | "sbom" | "logs">("findings");
  const [exportError, setExportError] = useState<string | null>(null);

  const scanQuery = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => apiRequest<ApiEnvelope<ScanDetail>>(`/scans/${scanId}`),
    refetchInterval: (q) => {
      const status = q.state.data?.data?.status;
      return status === "queued" || status === "running" ? 2000 : false;
    },
  });

  const logsQuery = useQuery({
    queryKey: ["scan-logs", scanId],
    queryFn: () => apiRequest<ApiEnvelope<ScanLog[]>>(`/scans/${scanId}/logs`),
    refetchInterval: () => {
      const status = scanQuery.data?.data?.status;
      return status === "queued" || status === "running" ? 2000 : false;
    },
  });

  const scanStatus = scanQuery.data?.data?.status;

  const findingsQuery = useQuery({
    queryKey: ["scan-findings", scanId, scanStatus],
    queryFn: () => apiRequest<ApiEnvelope<FindingSummary[]>>(`/scans/${scanId}/findings?limit=200`),
    enabled: Boolean(scanStatus) && (tab === "findings" || scanStatus === "completed"),
  });

  const packagesQuery = useQuery({
    queryKey: ["scan-packages", scanId, scanStatus],
    queryFn: () => apiRequest<ApiEnvelope<PackageRecord[]>>(`/scans/${scanId}/packages?limit=500`),
    enabled: tab === "packages" && scanStatus === "completed",
  });

  const sbomQuery = useQuery({
    queryKey: ["scan-sbom", scanId, scanStatus],
    queryFn: () => apiRequest<ApiEnvelope<SbomRecord>>(`/scans/${scanId}/sbom?include_document=true`),
    enabled: tab === "sbom" && scanStatus === "completed",
  });

  if (scanQuery.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner /> Loading scan…
      </div>
    );
  }

  if (scanQuery.isError || !scanQuery.data) {
    return <Alert variant="error">{(scanQuery.error as Error)?.message || "Scan not found."}</Alert>;
  }

  const scan = scanQuery.data.data;
  const logs = logsQuery.data?.data ?? [];
  const findings = findingsQuery.data?.data ?? [];
  const packages = packagesQuery.data?.data ?? [];
  const sbom = sbomQuery.data?.data;
  const inProgress = scan.status === "queued" || scan.status === "running";

  async function handleDownloadSbom() {
    setExportError(null);
    try {
      const res = sbom
        ? { data: sbom }
        : await apiRequest<ApiEnvelope<SbomRecord>>(`/scans/${scanId}/sbom?include_document=true`);
      downloadTextFile(
        `codeshield-sbom-${scanId.slice(0, 8)}.json`,
        JSON.stringify(res.data.document || res.data, null, 2),
      );
    } catch (err) {
      setExportError((err as Error)?.message || "SBOM export failed.");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/scans" className="inline-flex items-center gap-1 hover:text-foreground">
          <ArrowLeft className="h-3.5 w-3.5" /> Scans
        </Link>
        <span>/</span>
        <span className="font-mono">{scan.id.slice(0, 8)}</span>
      </div>

      <PageHeader
        title={scan.repository_name || `Scan ${scan.id.slice(0, 8)}`}
        description={`Trigger: ${scan.trigger} · Created ${formatDateTime(scan.created_at)} · Duration ${formatDuration(scan.duration_ms)}`}
        badge={<StatusBadge status={scan.status} />}
        actions={
          <>
            {scan.status === "completed" ? (
              <Button variant="outline" size="sm" onClick={handleDownloadSbom}>
                <Download className="h-3.5 w-3.5" />
                Export CycloneDX
              </Button>
            ) : null}
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                scanQuery.refetch();
                logsQuery.refetch();
                findingsQuery.refetch();
                if (tab === "packages") packagesQuery.refetch();
                if (tab === "sbom") sbomQuery.refetch();
              }}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${inProgress ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </>
        }
      />

      {exportError ? <Alert variant="error">{exportError}</Alert> : null}

      {inProgress ? (
        <Alert variant="info" title="Scan is running asynchronously">
          Live polling every 2 seconds. Untrusted repository files are being analyzed in an isolated workspace by the Celery worker.
        </Alert>
      ) : null}

      {scan.status === "failed" ? (
        <Alert variant="error" title={`Scan failed (${scan.error_code || "ERROR"})`}>
          {scan.error_message || "One or more required scanner stages failed."}
        </Alert>
      ) : null}

      {scan.warnings.length > 0 ? (
        <Alert variant="warning" title="Scan warnings">
          <ul className="list-disc space-y-1 pl-4">
            {scan.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Alert>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">Packages Identified</div>
            <div className="mt-1 text-2xl font-bold">{scan.package_count}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">Total Findings</div>
            <div className="mt-1 text-2xl font-bold">{scan.finding_count}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">Critical / High</div>
            <div className="mt-1 text-2xl font-bold">
              <span className="text-red-400">{scan.severity_counts?.critical || 0}</span>
              <span className="mx-1 text-muted-foreground">/</span>
              <span className="text-orange-400">{scan.severity_counts?.high || 0}</span>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-xs text-muted-foreground">Duration</div>
            <div className="mt-1 text-2xl font-bold">{formatDuration(scan.duration_ms)}</div>
          </CardContent>
        </Card>
      </div>

      {Object.keys(scan.scanner_versions).length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>Scanner Provenance &amp; Execution Mode</CardTitle>
            <CardDescription>Every stage records whether the primary binary or a documented fallback ran.</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid gap-3 md:grid-cols-3">
              {Object.entries(scan.scanner_versions).map(([stage, info]) => (
                <div key={stage} className="rounded-md border border-border bg-muted/30 p-3 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold uppercase tracking-wide">{stage}</span>
                    <StatusBadge status={String(info.mode || "unknown")} />
                  </div>
                  <div className="text-muted-foreground">
                    Producer: <span className="font-mono text-foreground">{String(info.producer || "—")}</span>
                  </div>
                  {info.version ? (
                    <div className="text-muted-foreground">
                      Version: <span className="font-mono text-foreground">{String(info.version)}</span>
                    </div>
                  ) : null}
                  {info.fallback_reason ? (
                    <div className="text-[11px] text-amber-400">{String(info.fallback_reason)}</div>
                  ) : null}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      ) : null}

      <div className="flex flex-wrap gap-1 border-b border-border pb-2">
        {(
          [
            ["findings", `Findings (${scan.finding_count})`],
            ["packages", `Packages (${scan.package_count})`],
            ["sbom", "SBOM"],
            ["logs", `Logs (${logs.length})`],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              tab === key ? "bg-primary/15 text-primary" : "text-muted-foreground hover:bg-accent hover:text-foreground"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "findings" ? (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">Finding</th>
                  <th className="px-4 py-3 font-medium">Type</th>
                  <th className="px-4 py-3 font-medium">Package / Location</th>
                  <th className="px-4 py-3 font-medium">CVSS</th>
                  <th className="px-4 py-3 font-medium">risk-v1</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {findings.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-muted-foreground">
                      {inProgress ? "Scan still running…" : "No findings recorded for this scan."}
                    </td>
                  </tr>
                ) : (
                  findings.map((f) => (
                    <tr key={f.id} className="hover:bg-accent/25">
                      <td className="px-4 py-3">
                        <Link href={`/findings/${f.id}`} className="font-medium text-foreground hover:text-primary hover:underline">
                          {f.title}
                        </Link>
                        {f.advisory_id ? (
                          <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">{f.advisory_id}</div>
                        ) : null}
                      </td>
                      <td className="px-4 py-3">
                        <Badge variant="outline">{f.finding_type}</Badge>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-muted-foreground">
                        {f.package_name
                          ? `${f.package_name}${f.package_version ? `@${f.package_version}` : ""}`
                          : f.secret?.file_path || f.secret?.file || "—"}
                      </td>
                      <td className="px-4 py-3 font-mono">{f.cvss_score != null ? f.cvss_score.toFixed(1) : "unknown"}</td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-semibold">{f.risk_score != null ? Math.round(f.risk_score) : "—"}</span>
                          <SeverityBadge severity={f.risk_severity} />
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={f.status} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {tab === "packages" ? (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">Ecosystem</th>
                  <th className="px-4 py-3 font-medium">Package</th>
                  <th className="px-4 py-3 font-medium">Version</th>
                  <th className="px-4 py-3 font-medium">Scope</th>
                  <th className="px-4 py-3 font-medium">License</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {packagesQuery.isLoading ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">
                      <Spinner />
                    </td>
                  </tr>
                ) : packages.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">
                      No packages recorded.
                    </td>
                  </tr>
                ) : (
                  packages.map((pkg) => (
                    <tr key={pkg.id} className="hover:bg-accent/25">
                      <td className="px-4 py-2.5">
                        <Badge variant="outline">{pkg.ecosystem}</Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono font-medium">{pkg.name}</td>
                      <td className="px-4 py-2.5 font-mono text-muted-foreground">{pkg.version || "unknown"}</td>
                      <td className="px-4 py-2.5 text-muted-foreground">
                        {pkg.direct === true ? "direct" : pkg.direct === false ? "transitive" : "unknown"}
                        {pkg.scope ? ` · ${pkg.scope}` : ""}
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={
                              pkg.license_category === "strong_copyleft"
                                ? "critical"
                                : pkg.license_category === "weak_copyleft"
                                  ? "warning"
                                  : pkg.license_category === "permissive"
                                    ? "success"
                                    : "muted"
                            }
                          >
                            {pkg.license_category.replaceAll("_", " ")}
                          </Badge>
                          {pkg.licenses.length > 0 ? (
                            <span className="font-mono text-[10px] text-muted-foreground">{pkg.licenses.join(", ")}</span>
                          ) : null}
                          {pkg.license_review_required ? <Badge variant="warning">review</Badge> : null}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {tab === "sbom" ? (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle className="flex items-center gap-2">
                <FileJson className="h-4 w-4 text-primary" /> CycloneDX SBOM
              </CardTitle>
              <CardDescription>
                {sbom ? `Spec ${sbom.spec_version} · ${sbom.package_count} components · SHA-256 ${shortHash(sbom.sha256, 16)}…` : "No SBOM available yet."}
              </CardDescription>
            </div>
            {sbom ? (
              <Button variant="outline" size="sm" onClick={handleDownloadSbom}>
                <Download className="h-3.5 w-3.5" /> Download JSON
              </Button>
            ) : null}
          </CardHeader>
          <CardContent>
            {sbomQuery.isLoading ? (
              <div className="flex items-center gap-2 py-8 text-xs text-muted-foreground">
                <Spinner /> Loading SBOM document…
              </div>
            ) : sbom ? (
              <pre className="max-h-[480px] overflow-auto rounded-md border border-border bg-muted/40 p-3 font-mono text-[11px] leading-relaxed">
                {JSON.stringify(sbom.document || sbom, null, 2)}
              </pre>
            ) : (
              <p className="py-8 text-center text-xs text-muted-foreground">Complete this scan to generate an SBOM.</p>
            )}
          </CardContent>
        </Card>
      ) : null}

      {tab === "logs" ? (
        <Card>
          <CardContent className="p-4">
            {logs.length === 0 ? (
              <p className="py-6 text-center text-xs text-muted-foreground">No execution logs emitted yet.</p>
            ) : (
              <div className="max-h-[420px] space-y-1.5 overflow-auto rounded-md border border-border bg-black/40 p-3 font-mono text-[11px]">
                {logs.map((entry) => (
                  <div key={entry.id} className="flex gap-3">
                    <span className="shrink-0 text-muted-foreground">{formatDateTime(entry.created_at)}</span>
                    <span
                      className={`shrink-0 uppercase ${
                        entry.level === "error"
                          ? "text-red-400"
                          : entry.level === "warning"
                            ? "text-amber-400"
                            : "text-emerald-400"
                      }`}
                    >
                      [{entry.level}]
                    </span>
                    <span className="text-foreground/90">{entry.message}</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
