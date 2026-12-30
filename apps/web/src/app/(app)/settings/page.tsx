"use client";

import { Building2, LogOut, Plus, Save, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, AuditLog, Organization, SessionInfo } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Label } from "@/components/ui/input";

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const { activeOrg, activeRole, refreshOrganizations, selectOrganization } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";

  const [orgName, setOrgName] = useState(activeOrg?.name || "");
  const [newOrgName, setNewOrgName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setOrgName(activeOrg?.name || "");
  }, [activeOrg?.name]);

  const sessionsQuery = useQuery({
    queryKey: ["sessions"],
    queryFn: () => apiRequest<ApiEnvelope<SessionInfo[]>>("/auth/sessions", { orgScoped: false }),
  });

  const auditQuery = useQuery({
    queryKey: ["audit-logs", activeOrg?.id],
    queryFn: () => apiRequest<ApiEnvelope<AuditLog[]>>("/organizations/current/audit-logs?limit=30"),
    enabled: isAdmin,
  });

  const renameMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<Organization>>("/organizations/current", {
        method: "PATCH",
        body: { name: orgName.trim() },
      }),
    onSuccess: async () => {
      setError(null);
      setNotice("Organization name updated.");
      await refreshOrganizations();
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not rename organization."),
  });

  const createOrgMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<Organization>>("/organizations", {
        method: "POST",
        body: { name: newOrgName.trim() },
        orgScoped: false,
      }),
    onSuccess: async (res) => {
      setNewOrgName("");
      setError(null);
      setNotice(`Created organization "${res.data.name}".`);
      await refreshOrganizations();
      selectOrganization(res.data.id);
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not create organization."),
  });

  const revokeSessionMutation = useMutation({
    mutationFn: (sessionId: string) =>
      apiRequest<void>(`/auth/sessions/${sessionId}`, { method: "DELETE", orgScoped: false }),
    onSuccess: () => {
      setNotice("Session revoked.");
      queryClient.invalidateQueries({ queryKey: ["sessions"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not revoke session."),
  });

  function handleRename(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    renameMutation.mutate();
  }

  function handleCreateOrg(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    createOrgMutation.mutate();
  }

  const sessions = sessionsQuery.data?.data ?? [];
  const audits = auditQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Manage organization profile, workspace switching, active sessions, and security audit logs."
        actions={
          <div className="flex gap-2">
            <Link href="/settings/integrations">
              <Button variant="outline" size="sm">
                Integrations
              </Button>
            </Link>
            <Link href="/settings/team">
              <Button variant="outline" size="sm">
                Team &amp; Roles
              </Button>
            </Link>
          </div>
        }
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-primary" /> Organization Profile
            </CardTitle>
            <CardDescription>
              Slug: <span className="font-mono">{activeOrg?.slug}</span> · Your role:{" "}
              <strong className="capitalize">{activeRole}</strong>
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleRename} className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="org-name">Organization name</Label>
                <Input
                  id="org-name"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  disabled={!isAdmin}
                  required
                  minLength={2}
                  maxLength={120}
                />
              </div>
              {isAdmin ? (
                <Button type="submit" size="sm" disabled={renameMutation.isPending}>
                  {renameMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                  Save Changes
                </Button>
              ) : (
                <p className="text-[11px] text-muted-foreground">Only Owners and Admins can rename this organization.</p>
              )}
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Create Another Organization</CardTitle>
            <CardDescription>Keep separate startups, clients, or environments completely isolated.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleCreateOrg} className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="new-org-name">New organization name</Label>
                <Input
                  id="new-org-name"
                  value={newOrgName}
                  onChange={(e) => setNewOrgName(e.target.value)}
                  placeholder="Client Workspace"
                  required
                  minLength={2}
                  maxLength={120}
                />
              </div>
              <Button type="submit" variant="outline" size="sm" disabled={createOrgMutation.isPending}>
                {createOrgMutation.isPending ? <Spinner className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                Create &amp; Switch
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-primary" /> Active Sessions
          </CardTitle>
          <CardDescription>Revoking a session immediately invalidates its access and refresh tokens.</CardDescription>
        </CardHeader>
        <CardContent>
          {sessionsQuery.isLoading ? (
            <Spinner />
          ) : sessions.length === 0 ? (
            <p className="text-xs text-muted-foreground">No active sessions returned.</p>
          ) : (
            <div className="divide-y divide-border text-xs">
              {sessions.map((s) => (
                <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <div className="font-mono text-[11px] text-foreground">{s.ip_address || "unknown IP"}</div>
                    <div className="truncate text-[11px] text-muted-foreground max-w-lg">
                      {s.user_agent || "Browser session"} · Expires {formatDateTime(s.expires_at)}
                    </div>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={revokeSessionMutation.isPending}
                    onClick={() => revokeSessionMutation.mutate(s.id)}
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    Revoke
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Audit Log</CardTitle>
          <CardDescription>Security-sensitive actions recorded across this organization (Owner/Admin only).</CardDescription>
        </CardHeader>
        <CardContent>
          {!isAdmin ? (
            <Alert variant="info">Audit logs are restricted to Owners and Admins.</Alert>
          ) : auditQuery.isLoading ? (
            <Spinner />
          ) : audits.length === 0 ? (
            <p className="text-xs text-muted-foreground">No audit events recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border text-[11px] uppercase text-muted-foreground">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Action</th>
                    <th className="py-2 pr-4 font-medium">Actor</th>
                    <th className="py-2 pr-4 font-medium">Target</th>
                    <th className="py-2 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {audits.map((entry) => (
                    <tr key={entry.id}>
                      <td className="py-2.5 pr-4">
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {entry.action}
                        </Badge>
                      </td>
                      <td className="py-2.5 pr-4 text-muted-foreground">{entry.actor_email || "system"}</td>
                      <td className="py-2.5 pr-4 font-mono text-[10px] text-muted-foreground">
                        {entry.target_type}:{entry.target_id ? entry.target_id.slice(0, 8) : "—"}
                      </td>
                      <td className="py-2.5 text-muted-foreground">{formatDateTime(entry.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
