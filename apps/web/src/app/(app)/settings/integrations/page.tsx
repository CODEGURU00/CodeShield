"use client";

import { Bot, Github, Mail, Plug, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, IntegrationsStatus } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Label } from "@/components/ui/input";

export default function IntegrationsPage() {
  const queryClient = useQueryClient();
  const { activeRole } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";

  const [probe, setProbe] = useState(false);
  const [installationId, setInstallationId] = useState("");
  const [accountLogin, setAccountLogin] = useState("");
  const [accessToken, setAccessToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["integrations-status", probe],
    queryFn: () => apiRequest<ApiEnvelope<IntegrationsStatus>>(`/integrations${probe ? "?probe=true" : ""}`),
  });

  const addMutation = useMutation({
    mutationFn: () =>
      apiRequest("/integrations/github/installations", {
        method: "POST",
        body: {
          installation_id: installationId.trim(),
          account_login: accountLogin.trim(),
          access_token: accessToken.trim(),
        },
      }),
    onSuccess: () => {
      setInstallationId("");
      setAccountLogin("");
      setAccessToken("");
      setError(null);
      setNotice("GitHub installation saved (token encrypted at rest with Fernet and never returned).");
      queryClient.invalidateQueries({ queryKey: ["integrations-status"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not save installation."),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/integrations/github/installations/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setNotice("GitHub installation removed.");
      queryClient.invalidateQueries({ queryKey: ["integrations-status"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not remove installation."),
  });

  function handleSave(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    addMutation.mutate();
  }

  if (query.isLoading) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner /> Loading integrations…
      </div>
    );
  }

  if (query.isError || !query.data) {
    return <Alert variant="error">{(query.error as Error)?.message || "Could not load integration status."}</Alert>;
  }

  const data = query.data.data;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Integrations"
        description="Inspect real configuration states for GitHub App, LLM providers, SMTP delivery, and security scanner binaries."
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setProbe(true);
              queryClient.invalidateQueries({ queryKey: ["integrations-status", true] });
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Probe Scanner Binaries
          </Button>
        }
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="flex items-center gap-2">
                <Github className="h-4 w-4 text-primary" /> GitHub App
              </CardTitle>
              <Badge variant={data.github.app_configured ? "success" : "warning"}>
                {data.github.app_configured ? "Configured" : "Not Configured"}
              </Badge>
            </div>
            <CardDescription>{data.github.notice}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {data.github.missing_configuration.length > 0 ? (
              <div>
                <div className="mb-1 text-muted-foreground">Missing server environment variables:</div>
                <div className="flex flex-wrap gap-1.5">
                  {data.github.missing_configuration.map((key) => (
                    <Badge key={key} variant="outline" className="font-mono text-[10px]">
                      {key}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="grid grid-cols-3 gap-2 pt-2 text-[11px]">
              <div className="rounded border border-border p-2">
                <div className="text-muted-foreground">Repo Import</div>
                <div className="font-medium">{data.github.capabilities.import_private_repository ? "Ready" : "Disabled"}</div>
              </div>
              <div className="rounded border border-border p-2">
                <div className="text-muted-foreground">Pull Requests</div>
                <div className="font-medium">{data.github.capabilities.open_pull_request ? "Ready" : "Disabled"}</div>
              </div>
              <div className="rounded border border-border p-2">
                <div className="text-muted-foreground">Webhooks</div>
                <div className="font-medium">{data.github.capabilities.webhook_events ? "Ready" : "Disabled"}</div>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-primary" /> AI Analyst Provider
              </CardTitle>
              <Badge variant={data.llm.configured ? "success" : "warning"}>
                {data.llm.mode}
              </Badge>
            </div>
            <CardDescription>{data.llm.notice}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            <div className="flex justify-between border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Configured Provider</span>
              <span className="font-mono">{data.llm.provider}</span>
            </div>
            <div className="flex justify-between border-b border-border/60 pb-2">
              <span className="text-muted-foreground">Model</span>
              <span className="font-mono">{data.llm.model || "—"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Deterministic Fallback</span>
              <span className="text-emerald-400 font-medium">Always available</span>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-primary" /> Security Scanners
            </CardTitle>
            <Badge variant={data.scanners.checked ? "success" : "muted"}>
              {data.scanners.checked ? "Live probed" : "Config only"}
            </Badge>
          </div>
          <CardDescription>{data.scanners.note}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid gap-3 md:grid-cols-3">
            {Object.entries(data.scanners.binaries).map(([name, info]) => (
              <div key={name} className="rounded-md border border-border bg-muted/25 p-3 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold">{name}</span>
                  <StatusBadge
                    status={
                      info.available === true
                        ? "ok"
                        : info.available === false
                          ? "error"
                          : info.configured
                            ? "configured"
                            : "muted"
                    }
                  />
                </div>
                {info.version ? <div className="font-mono text-[10px] text-muted-foreground">{String(info.version)}</div> : null}
                {info.path ? <div className="truncate font-mono text-[10px] text-muted-foreground">{String(info.path)}</div> : null}
                {info.error ? <div className="text-[11px] text-amber-400">{String(info.error)}</div> : null}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <Mail className="h-4 w-4 text-primary" /> Email / SMTP
            </CardTitle>
            <Badge variant={data.email.smtp_configured ? "success" : "warning"}>
              {data.email.smtp_configured ? "Configured" : "Not Configured"}
            </Badge>
          </div>
          <CardDescription>{data.email.notice}</CardDescription>
        </CardHeader>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Plug className="h-4 w-4 text-primary" /> GitHub Installations ({data.github.installations.length})
          </CardTitle>
          <CardDescription>Tokens are Fernet-encrypted before persistence and never returned to the browser.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {data.github.installations.length > 0 ? (
            <div className="divide-y divide-border text-xs">
              {data.github.installations.map((inst) => (
                <div key={inst.id} className="flex items-center justify-between gap-2 py-2.5">
                  <div>
                    <div className="font-medium text-foreground">{inst.account_login}</div>
                    <div className="font-mono text-[10px] text-muted-foreground">
                      ID: {inst.installation_id} · Updated {formatDateTime(inst.updated_at)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge status={inst.status} />
                    {isAdmin ? (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-muted-foreground hover:text-destructive"
                        onClick={() => deleteMutation.mutate(inst.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          ) : null}

          {isAdmin ? (
            <form onSubmit={handleSave} className="grid gap-3 border-t border-border pt-4 md:grid-cols-4">
              <div className="space-y-1">
                <Label htmlFor="inst-id">Installation ID</Label>
                <Input id="inst-id" value={installationId} onChange={(e) => setInstallationId(e.target.value)} required />
              </div>
              <div className="space-y-1">
                <Label htmlFor="inst-login">Account login</Label>
                <Input id="inst-login" value={accountLogin} onChange={(e) => setAccountLogin(e.target.value)} placeholder="acme-org" required />
              </div>
              <div className="space-y-1">
                <Label htmlFor="inst-token">Installation token</Label>
                <Input id="inst-token" type="password" value={accessToken} onChange={(e) => setAccessToken(e.target.value)} required minLength={8} />
              </div>
              <div className="flex items-end">
                <Button type="submit" className="w-full" disabled={addMutation.isPending}>
                  {addMutation.isPending ? <Spinner /> : null}
                  Save Installation
                </Button>
              </div>
            </form>
          ) : (
            <Alert variant="info">Only Owners and Admins can manage GitHub installations.</Alert>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
