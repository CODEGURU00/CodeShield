"use client";

import {
  AlertTriangle,
  ArrowRight,
  FolderGit2,
  FolderKanban,
  Package,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Wrench,
} from "lucide-react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "@/lib/api";
import type { ApiEnvelope, DashboardSummary } from "@/lib/types";
import { formatDuration, formatRelativeTime } from "@/lib/utils";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
};

const LICENSE_COLORS: Record<string, string> = {
  permissive: "#10b981",
  weak_copyleft: "#eab308",
  strong_copyleft: "#ef4444",
  unknown: "#64748b",
};

function MetricCard({
  label,
  value,
  sublabel,
  icon: Icon,
  accent,
}: {
  label: string;
  value: number | string;
  sublabel: string;
  icon: React.ComponentType<{ className?: string }>;
  accent?: string;
}) {
  return (
    <Card>
      <CardContent className="p-5">
        <div className="flex items-start justify-between gap-2">
          <div className="space-y-1">
            <div className="text-xs font-medium text-muted-foreground">{label}</div>
            <div className={`text-2xl font-bold tracking-tight ${accent || "text-foreground"}`}>{value}</div>
            <div className="text-[11px] text-muted-foreground">{sublabel}</div>
          </div>
          <div className="rounded-lg border border-border bg-muted/50 p-2 text-muted-foreground">
            <Icon className="h-4 w-4" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export default function DashboardPage() {
  const query = useQuery({
    queryKey: ["dashboard-summary"],
    queryFn: () => apiRequest<ApiEnvelope<DashboardSummary>>("/dashboard/summary"),
    refetchInterval: (q) => {
      const s = q.state.data?.data?.scans;
      return s && (s.running > 0 || s.queued > 0) ? 4000 : false;
    },
  });

  if (query.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner /> Loading security posture…
      </div>
    );
  }

  if (query.isError) {
    return (
      <Alert variant="error" title="Could not load dashboard summary">
        {(query.error as Error)?.message || "API request failed."}
      </Alert>
    );
  }

  const summary = query.data!.data;

  const severityChartData = (["critical", "high", "medium", "low"] as const).map((level) => ({
    name: level.charAt(0).toUpperCase() + level.slice(1),
    level,
    count: summary.findings.by_severity[level] || 0,
  }));

  const licenseChartData = Object.entries(summary.packages.license_categories).map(([category, count]) => ({
    name: category.replaceAll("_", " "),
    category,
    value: count,
  }));

  const remediationTotal = Object.values(summary.remediations.by_status).reduce((sum, n) => sum + n, 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Overview"
        description={`Live posture for ${summary.organization.name}. Every metric is computed directly from persisted scan records.`}
        actions={
          <>
            <Link href="/repositories">
              <Button variant="outline" size="sm">
                <Upload className="h-3.5 w-3.5" />
                Import Repository
              </Button>
            </Link>
            <Link href="/scans">
              <Button size="sm">
                <ScanSearch className="h-3.5 w-3.5" />
                Run Scan
              </Button>
            </Link>
          </>
        }
      />

      {!summary.has_any_data ? (
        <EmptyState
          icon={<ShieldCheck className="h-8 w-8 text-primary" />}
          title="No security data yet"
          description="CodeShield never populates dashboards with fabricated numbers. Create a project, upload a repository ZIP (or connect GitHub), and run your first scan to see real SBOM, vulnerability, secret, and license results."
          action={
            <>
              <Link href="/projects">
                <Button variant="outline">
                  <FolderKanban className="h-4 w-4" />
                  Create project
                </Button>
              </Link>
              <Link href="/repositories">
                <Button>
                  <Upload className="h-4 w-4" />
                  Import repository ZIP
                </Button>
              </Link>
            </>
          }
        />
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Critical Findings"
          value={summary.findings.by_severity.critical || 0}
          sublabel="risk-v1 score 80–100"
          icon={AlertTriangle}
          accent={(summary.findings.by_severity.critical || 0) > 0 ? "text-red-400" : undefined}
        />
        <MetricCard
          label="High-Risk Findings"
          value={summary.findings.by_severity.high || 0}
          sublabel={`${summary.findings.open} open across ${summary.findings.current_total} current`}
          icon={ShieldAlert}
          accent={(summary.findings.by_severity.high || 0) > 0 ? "text-orange-400" : undefined}
        />
        <MetricCard
          label="Tracked Packages"
          value={summary.packages.total}
          sublabel={`${summary.packages.license_review_required} license reviews required`}
          icon={Package}
        />
        <MetricCard
          label="Remediation Queue"
          value={remediationTotal}
          sublabel={`${summary.remediations.pending_review} awaiting human review`}
          icon={Wrench}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Findings by Contextual Priority (risk-v1)</CardTitle>
            <CardDescription>
              Deterministic distribution across current findings — advisory CVSS remains separate inside each finding.
            </CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {summary.findings.current_total === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                No current findings recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityChartData} margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" vertical={false} />
                  <XAxis dataKey="name" tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 12 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "hsl(var(--popover))",
                      borderColor: "hsl(var(--border))",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {severityChartData.map((entry) => (
                      <Cell key={entry.level} fill={SEVERITY_COLORS[entry.level]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>License Breakdown</CardTitle>
            <CardDescription>From latest completed scan per repository (informational, not legal advice).</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {licenseChartData.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-muted-foreground">
                Complete a scan to populate license categories.
              </div>
            ) : (
              <div className="flex h-full flex-col">
                <div className="min-h-0 flex-1">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={licenseChartData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={48}
                        outerRadius={76}
                        paddingAngle={3}
                      >
                        {licenseChartData.map((entry) => (
                          <Cell key={entry.category} fill={LICENSE_COLORS[entry.category] || "#64748b"} />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "hsl(var(--popover))",
                          borderColor: "hsl(var(--border))",
                          borderRadius: "8px",
                          fontSize: "12px",
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="mt-2 flex flex-wrap justify-center gap-x-3 gap-y-1 text-[11px]">
                  {licenseChartData.map((entry) => (
                    <span key={entry.category} className="flex items-center gap-1.5 text-muted-foreground">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: LICENSE_COLORS[entry.category] || "#64748b" }}
                      />
                      <span className="capitalize">{entry.name}</span>: <strong className="text-foreground">{entry.value}</strong>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Top Risk Findings</CardTitle>
              <CardDescription>Highest risk-v1 scores across active repositories.</CardDescription>
            </div>
            <Link href="/findings" className="text-xs font-medium text-primary hover:underline flex items-center gap-1">
              View all <ArrowRight className="h-3 w-3" />
            </Link>
          </CardHeader>
          <CardContent>
            {summary.findings.top.length === 0 ? (
              <p className="py-8 text-center text-xs text-muted-foreground">No findings detected yet.</p>
            ) : (
              <div className="divide-y divide-border">
                {summary.findings.top.map((item) => (
                  <Link
                    key={item.id}
                    href={`/findings/${item.id}`}
                    className="flex items-center justify-between gap-3 py-3 transition-colors hover:bg-accent/40 rounded px-2 -mx-2"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-foreground">{item.title}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                        <span>{item.repository_name}</span>
                        {item.package_name ? (
                          <span className="font-mono">
                            {item.package_name}
                            {item.package_version ? `@${item.package_version}` : ""}
                          </span>
                        ) : null}
                        {item.advisory_id ? <Badge variant="outline">{item.advisory_id}</Badge> : null}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="font-mono text-xs font-semibold">{Math.round(item.risk_score)}</span>
                      <SeverityBadge severity={item.risk_severity} />
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0">
            <div>
              <CardTitle>Recent Scans</CardTitle>
              <CardDescription>
                {summary.scans.total} total · {summary.scans.completed} completed · {summary.scans.failed} failed
              </CardDescription>
            </div>
            <Link href="/scans" className="text-xs font-medium text-primary hover:underline flex items-center gap-1">
              History <ArrowRight className="h-3 w-3" />
            </Link>
          </CardHeader>
          <CardContent>
            {summary.recent_scans.length === 0 ? (
              <p className="py-8 text-center text-xs text-muted-foreground">No scans have been executed yet.</p>
            ) : (
              <div className="divide-y divide-border">
                {summary.recent_scans.map((scan) => (
                  <Link
                    key={scan.id}
                    href={`/scans/${scan.id}`}
                    className="flex items-center justify-between gap-3 py-3 transition-colors hover:bg-accent/40 rounded px-2 -mx-2"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-xs font-medium text-foreground">
                          {scan.repository_name || "Repository"}
                        </span>
                        <StatusBadge status={scan.status} />
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground">
                        {scan.project_name} · {formatRelativeTime(scan.created_at)} · {formatDuration(scan.duration_ms)}
                      </div>
                    </div>
                    <div className="shrink-0 text-right text-[11px] text-muted-foreground">
                      <div>
                        <strong className="text-foreground">{scan.finding_count}</strong> findings
                      </div>
                      <div>{scan.package_count} pkgs</div>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="flex items-center justify-between p-4">
            <div className="flex items-center gap-3">
              <FolderKanban className="h-4 w-4 text-primary" />
              <div>
                <div className="text-xs font-medium">Projects</div>
                <div className="text-[11px] text-muted-foreground">{summary.projects.total} active</div>
              </div>
            </div>
            <Link href="/projects" className="text-xs text-primary hover:underline">
              Manage
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="flex items-center justify-between p-4">
            <div className="flex items-center gap-3">
              <FolderGit2 className="h-4 w-4 text-primary" />
              <div>
                <div className="text-xs font-medium">Repositories</div>
                <div className="text-[11px] text-muted-foreground">{summary.repositories.total} imported</div>
              </div>
            </div>
            <Link href="/repositories" className="text-xs text-primary hover:underline">
              Manage
            </Link>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="flex items-center justify-between p-4">
            <div className="flex items-center gap-3">
              <Wrench className="h-4 w-4 text-primary" />
              <div>
                <div className="text-xs font-medium">Remediation</div>
                <div className="text-[11px] text-muted-foreground">
                  {summary.remediations.pending_review} ready for review
                </div>
              </div>
            </div>
            <Link href="/remediation" className="text-xs text-primary hover:underline">
              Review
            </Link>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
