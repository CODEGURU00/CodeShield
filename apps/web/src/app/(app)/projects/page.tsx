"use client";

import { Download, FolderKanban, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, Project, SbomRecord } from "@/lib/types";
import { downloadTextFile, formatRelativeTime, shortHash } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, EmptyState, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Label, Textarea } from "@/components/ui/input";

export default function ProjectsPage() {
  const queryClient = useQueryClient();
  const { activeRole } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiRequest<ApiEnvelope<Project[]>>("/projects"),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<Project>>("/projects", {
        method: "POST",
        body: { name: name.trim(), description: description.trim() },
      }),
    onSuccess: (res) => {
      setName("");
      setDescription("");
      setError(null);
      setNotice(`Project "${res.data.name}" created.`);
      queryClient.invalidateQueries({ queryKey: ["projects"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Failed to create project.");
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/projects/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setNotice("Project deleted.");
      queryClient.invalidateQueries({ queryKey: ["projects"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Could not delete project.");
    },
  });

  async function handleExportSbom(project: Project) {
    setError(null);
    setDownloadingId(project.id);
    try {
      const res = await apiRequest<ApiEnvelope<SbomRecord>>(`/projects/${project.id}/sbom`);
      const doc = res.data.document || res.data;
      const slug = project.name.toLowerCase().replace(/[^a-z0-9]+/g, "-");
      downloadTextFile(`${slug}-cyclonedx-sbom.json`, JSON.stringify(doc, null, 2));
      setNotice(`Exported CycloneDX SBOM (SHA-256: ${shortHash(res.data.sha256, 12)}…) for ${project.name}.`);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "No SBOM available for this project yet.");
    } finally {
      setDownloadingId(null);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setNotice(null);
    setError(null);
    if (!name.trim()) return;
    createMutation.mutate();
  }

  const projects = projectsQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Projects"
        description="Group repositories by service or product and export the latest CycloneDX SBOM."
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <Card>
        <CardHeader>
          <CardTitle>Create Project</CardTitle>
          <CardDescription>Projects belong strictly to your active organization.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="grid gap-4 md:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="project-name">Project name</Label>
              <Input
                id="project-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Payments API"
                required
                maxLength={120}
              />
            </div>
            <div className="space-y-1.5 md:col-span-2">
              <Label htmlFor="project-desc">Description</Label>
              <div className="flex gap-2">
                <Textarea
                  id="project-desc"
                  className="min-h-[36px] h-9 py-1.5"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Core billing and webhook service"
                  maxLength={2000}
                />
                <Button type="submit" disabled={createMutation.isPending} className="shrink-0">
                  {createMutation.isPending ? <Spinner /> : <Plus className="h-4 w-4" />}
                  Create
                </Button>
              </div>
            </div>
          </form>
        </CardContent>
      </Card>

      {projectsQuery.isLoading ? (
        <div className="flex h-40 items-center justify-center gap-2 text-sm text-muted-foreground">
          <Spinner /> Loading projects…
        </div>
      ) : projects.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-7 w-7" />}
          title="No projects yet"
          description="Create your first project above, then import a repository ZIP or connect GitHub."
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {projects.map((project) => (
            <Card key={project.id} className="flex flex-col">
              <CardHeader>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <CardTitle className="truncate">{project.name}</CardTitle>
                    <CardDescription className="mt-1 line-clamp-2">
                      {project.description || "No description provided."}
                    </CardDescription>
                  </div>
                  {isAdmin ? (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 shrink-0 text-muted-foreground hover:text-destructive"
                      title="Delete project"
                      aria-label={`Delete ${project.name}`}
                      disabled={deleteMutation.isPending}
                      onClick={() => {
                        if (window.confirm(`Delete project "${project.name}" and its repositories/scans?`)) {
                          deleteMutation.mutate(project.id);
                        }
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  ) : null}
                </div>
              </CardHeader>
              <CardContent className="mt-auto space-y-4">
                <div className="flex flex-wrap gap-2 text-[11px]">
                  <Badge variant="outline">{project.counts?.repositories ?? 0} repos</Badge>
                  <Badge variant={(project.counts?.critical_findings ?? 0) > 0 ? "critical" : "muted"}>
                    {project.counts?.critical_findings ?? 0} critical
                  </Badge>
                  <Badge variant={(project.counts?.high_findings ?? 0) > 0 ? "high" : "muted"}>
                    {project.counts?.high_findings ?? 0} high
                  </Badge>
                  <Badge variant="secondary">{project.counts?.open_findings ?? 0} open</Badge>
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
                  <span className="text-[11px] text-muted-foreground">
                    Updated {formatRelativeTime(project.updated_at)}
                  </span>
                  <div className="flex gap-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={downloadingId === project.id}
                      onClick={() => handleExportSbom(project)}
                    >
                      {downloadingId === project.id ? <Spinner className="h-3 w-3" /> : <Download className="h-3.5 w-3.5" />}
                      SBOM
                    </Button>
                    <Link href={`/repositories?project_id=${project.id}`}>
                      <Button variant="secondary" size="sm">
                        Repos
                      </Button>
                    </Link>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
