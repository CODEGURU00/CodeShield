"use client";

import { FolderGit2, GitBranch, Play, Trash2, Upload } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, IntegrationsStatus, Project, Repository, ScanDetail } from "@/lib/types";
import { formatBytes, formatRelativeTime, shortHash } from "@/lib/utils";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Label, Select } from "@/components/ui/input";

export default function RepositoriesPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const { activeRole } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";

  const [tab, setTab] = useState<"zip" | "github">("zip");
  const [projectId, setProjectId] = useState("");
  const [repoName, setRepoName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [ghFullName, setGhFullName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiRequest<ApiEnvelope<Project[]>>("/projects"),
  });
  const reposQuery = useQuery({
    queryKey: ["repositories"],
    queryFn: () => apiRequest<ApiEnvelope<Repository[]>>("/repositories"),
  });
  const integrationsQuery = useQuery({
    queryKey: ["integrations-status"],
    queryFn: () => apiRequest<ApiEnvelope<IntegrationsStatus>>("/integrations"),
  });

  const projects = projectsQuery.data?.data ?? [];
  const repos = reposQuery.data?.data ?? [];
  const github = integrationsQuery.data?.data.github;

  useEffect(() => {
    if (!projectId && projects.length > 0) {
      setProjectId(projects[0].id);
    }
  }, [projectId, projects]);

  const zipMutation = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Choose a .zip archive first.");
      const form = new FormData();
      form.append("project_id", projectId);
      form.append("name", repoName.trim());
      form.append("file", file);
      return apiRequest<ApiEnvelope<Repository>>("/repositories/import", {
        method: "POST",
        body: form,
      });
    },
    onSuccess: (res) => {
      setRepoName("");
      setFile(null);
      setError(null);
      setNotice(`Imported "${res.data.name}" (SHA-256: ${shortHash(res.data.archive_sha256, 12)}…). Ready to scan.`);
      queryClient.invalidateQueries({ queryKey: ["repositories"] });
      queryClient.invalidateQueries({ queryKey: ["projects"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => {
      setError(err instanceof ApiClientError || err instanceof Error ? err.message : "ZIP import failed.");
    },
  });

  const githubMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<Repository>>("/repositories/import-github", {
        method: "POST",
        body: {
          project_id: projectId,
          name: repoName.trim(),
          full_name: ghFullName.trim(),
        },
      }),
    onSuccess: (res) => {
      setRepoName("");
      setGhFullName("");
      setError(null);
      setNotice(`Imported "${res.data.name}" from GitHub.`);
      queryClient.invalidateQueries({ queryKey: ["repositories"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "GitHub import failed.");
    },
  });

  const scanMutation = useMutation({
    mutationFn: (repositoryId: string) =>
      apiRequest<ApiEnvelope<ScanDetail>>("/scans", {
        method: "POST",
        body: { repository_id: repositoryId },
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      queryClient.invalidateQueries({ queryKey: ["repositories"] });
      router.push(`/scans/${res.data.id}`);
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Could not queue scan.");
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/repositories/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setNotice("Repository removed.");
      queryClient.invalidateQueries({ queryKey: ["repositories"] });
      queryClient.invalidateQueries({ queryKey: ["projects"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Could not delete repository.");
    },
  });

  function handleZipSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    zipMutation.mutate();
  }

  function handleGitHubSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    githubMutation.mutate();
  }

  const projectMap = new Map(projects.map((p) => [p.id, p.name]));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Repositories"
        description="Import untrusted source archives securely via ZIP upload or GitHub App, then trigger asynchronous scans."
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle>Import Repository</CardTitle>
              <CardDescription>
                Archives are validated against traversal/zip-bomb attacks and never executed. Supports npm, pip/Poetry, and Cargo.
              </CardDescription>
            </div>
            <div className="inline-flex rounded-md border border-border bg-muted p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setTab("zip")}
                className={`rounded px-3 py-1 font-medium transition-colors ${
                  tab === "zip" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                ZIP Upload
              </button>
              <button
                type="button"
                onClick={() => setTab("github")}
                className={`rounded px-3 py-1 font-medium transition-colors ${
                  tab === "github" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
                }`}
              >
                GitHub App
              </button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {projects.length === 0 ? (
            <Alert variant="warning" title="Create a project first">
              Repositories must belong to a project.{" "}
              <Link href="/projects" className="font-medium underline">
                Go to Projects →
              </Link>
            </Alert>
          ) : tab === "zip" ? (
            <form onSubmit={handleZipSubmit} className="grid gap-4 md:grid-cols-4">
              <div className="space-y-1.5">
                <Label htmlFor="zip-project">Project</Label>
                <Select id="zip-project" value={projectId} onChange={(e) => setProjectId(e.target.value)} required>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="zip-name">Repository name</Label>
                <Input
                  id="zip-name"
                  value={repoName}
                  onChange={(e) => setRepoName(e.target.value)}
                  placeholder="billing-service"
                  required
                  maxLength={140}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="zip-file">Repository ZIP (.zip, max 50 MiB)</Label>
                <Input
                  id="zip-file"
                  type="file"
                  accept=".zip,application/zip"
                  onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                  required
                  className="py-1.5 text-xs file:mr-2 file:rounded file:border-0 file:bg-secondary file:px-2 file:py-1 file:text-xs file:text-foreground"
                />
              </div>
              <div className="flex items-end">
                <Button type="submit" className="w-full" disabled={zipMutation.isPending || !file}>
                  {zipMutation.isPending ? <Spinner /> : <Upload className="h-4 w-4" />}
                  Upload &amp; Import
                </Button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              {!github?.app_configured ? (
                <Alert variant="warning" title="GitHub App is not configured">
                  {github?.notice ||
                    "Set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY, and GITHUB_WEBHOOK_SECRET on the API server to enable GitHub import."}{" "}
                  <Link href="/settings/integrations" className="font-medium underline">
                    View integration status →
                  </Link>
                </Alert>
              ) : null}
              <form onSubmit={handleGitHubSubmit} className="grid gap-4 md:grid-cols-4">
                <div className="space-y-1.5">
                  <Label htmlFor="gh-project">Project</Label>
                  <Select id="gh-project" value={projectId} onChange={(e) => setProjectId(e.target.value)} required>
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="gh-name">Display name</Label>
                  <Input
                    id="gh-name"
                    value={repoName}
                    onChange={(e) => setRepoName(e.target.value)}
                    placeholder="web-app"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="gh-full-name">GitHub owner/repo</Label>
                  <Input
                    id="gh-full-name"
                    value={ghFullName}
                    onChange={(e) => setGhFullName(e.target.value)}
                    placeholder="acme/web-app"
                    required
                  />
                </div>
                <div className="flex items-end">
                  <Button
                    type="submit"
                    className="w-full"
                    disabled={githubMutation.isPending || !github?.app_configured}
                  >
                    {githubMutation.isPending ? <Spinner /> : <GitBranch className="h-4 w-4" />}
                    Import from GitHub
                  </Button>
                </div>
              </form>
            </div>
          )}
        </CardContent>
      </Card>

      {reposQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading repositories…
        </div>
      ) : repos.length === 0 ? (
        <EmptyState
          icon={<FolderGit2 className="h-7 w-7" />}
          title="No repositories imported"
          description="Upload a ZIP archive above to run SBOM generation, OSV vulnerability scanning, Gitleaks secret detection, and license analysis."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/40 text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">Repository</th>
                  <th className="px-4 py-3 font-medium">Project</th>
                  <th className="px-4 py-3 font-medium">Source</th>
                  <th className="px-4 py-3 font-medium">Archive</th>
                  <th className="px-4 py-3 font-medium">Latest Scan</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {repos.map((repo) => (
                  <tr key={repo.id} className="hover:bg-accent/25">
                    <td className="px-4 py-3">
                      <div className="font-medium text-foreground">{repo.name}</div>
                      {repo.provider_full_name ? (
                        <div className="font-mono text-[11px] text-muted-foreground">{repo.provider_full_name}</div>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 text-muted-foreground">{projectMap.get(repo.project_id) || "—"}</td>
                    <td className="px-4 py-3">
                      <Badge variant="outline">{repo.source_type}</Badge>
                    </td>
                    <td className="px-4 py-3 text-muted-foreground">
                      <div>{formatBytes(repo.archive_size_bytes)}</div>
                      <div className="font-mono text-[10px]">{shortHash(repo.archive_sha256, 12)}</div>
                    </td>
                    <td className="px-4 py-3">
                      {repo.latest_scan ? (
                        <Link href={`/scans/${repo.latest_scan.id}`} className="inline-flex items-center gap-2 hover:underline">
                          <StatusBadge status={repo.latest_scan.status} />
                          <span className="text-[11px] text-muted-foreground">
                            {formatRelativeTime(repo.latest_scan.created_at)}
                          </span>
                        </Link>
                      ) : (
                        <span className="text-muted-foreground">Not scanned</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex justify-end gap-2">
                        <Button
                          size="sm"
                          disabled={!repo.has_archive || scanMutation.isPending}
                          onClick={() => scanMutation.mutate(repo.id)}
                        >
                          <Play className="h-3.5 w-3.5" />
                          Scan
                        </Button>
                        {isAdmin ? (
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-8 w-8 text-muted-foreground hover:text-destructive"
                            title="Delete repository"
                            aria-label={`Delete ${repo.name}`}
                            disabled={deleteMutation.isPending}
                            onClick={() => {
                              if (window.confirm(`Delete repository "${repo.name}"? (Blocked if scan history exists.)`)) {
                                deleteMutation.mutate(repo.id);
                              }
                            }}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        ) : null}
                      </div>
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
