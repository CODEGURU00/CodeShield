"use client";

import { MailPlus, Trash2, Users } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import type { ApiEnvelope, Invitation, OrgMember, RoleName } from "@/lib/types";
import { formatDateTime } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, PageHeader, Spinner } from "@/components/ui/feedback";
import { Input, Label, Select } from "@/components/ui/input";

export default function TeamPage() {
  const queryClient = useQueryClient();
  const { activeRole, refreshOrganizations, selectOrganization } = useAuth();
  const isAdmin = activeRole === "owner" || activeRole === "admin";
  const isOwner = activeRole === "owner";

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "developer">("developer");
  const [acceptToken, setAcceptToken] = useState("");
  const [lastToken, setLastToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const membersQuery = useQuery({
    queryKey: ["org-members"],
    queryFn: () => apiRequest<ApiEnvelope<OrgMember[]>>("/organizations/current/members"),
  });

  const invitationsQuery = useQuery({
    queryKey: ["org-invitations"],
    queryFn: () => apiRequest<ApiEnvelope<Invitation[]>>("/organizations/current/invitations"),
    enabled: isAdmin,
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<Invitation>>("/organizations/current/invitations", {
        method: "POST",
        body: { email: inviteEmail.trim(), role: inviteRole },
      }),
    onSuccess: (res) => {
      setInviteEmail("");
      setError(null);
      setLastToken(res.data.token || null);
      setNotice(`Invitation created for ${res.data.email}.`);
      queryClient.invalidateQueries({ queryKey: ["org-invitations"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not create invitation."),
  });

  const roleMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: RoleName }) =>
      apiRequest(`/organizations/current/members/${id}`, {
        method: "PATCH",
        body: { role },
      }),
    onSuccess: () => {
      setNotice("Member role updated.");
      queryClient.invalidateQueries({ queryKey: ["org-members"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not update member role."),
  });

  const removeMemberMutation = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/organizations/current/members/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setNotice("Member removed.");
      queryClient.invalidateQueries({ queryKey: ["org-members"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not remove member."),
  });

  const revokeInviteMutation = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/organizations/current/invitations/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setNotice("Invitation revoked.");
      queryClient.invalidateQueries({ queryKey: ["org-invitations"] });
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not revoke invitation."),
  });

  const acceptMutation = useMutation({
    mutationFn: () =>
      apiRequest<ApiEnvelope<{ id: string; name: string }>>("/invitations/accept", {
        method: "POST",
        body: { token: acceptToken.trim() },
        orgScoped: false,
      }),
    onSuccess: async (res) => {
      setAcceptToken("");
      setError(null);
      setNotice(`Joined organization "${res.data.name}".`);
      await refreshOrganizations();
      selectOrganization(res.data.id);
    },
    onError: (err) => setError(err instanceof ApiClientError ? err.message : "Could not accept invitation."),
  });

  function handleInvite(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setLastToken(null);
    inviteMutation.mutate();
  }

  function handleAccept(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    acceptMutation.mutate();
  }

  const members = membersQuery.data?.data ?? [];
  const invitations = invitationsQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Team & Roles"
        description="Role-based access control: Owner (full control), Admin (approvals, invites, settings), Developer (scan, triage, propose)."
      />

      {error ? <Alert variant="error">{error}</Alert> : null}
      {notice ? <Alert variant="success">{notice}</Alert> : null}
      {lastToken ? (
        <Alert variant="warning" title="One-time invitation token (SMTP not configured)">
          Share this token directly with the invited user:
          <code className="mt-1 block break-all rounded bg-background/60 p-2 font-mono text-[11px]">{lastToken}</code>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Users className="h-4 w-4 text-primary" /> Organization Members ({members.length})
          </CardTitle>
        </CardHeader>
        <CardContent>
          {membersQuery.isLoading ? (
            <Spinner />
          ) : (
            <div className="divide-y divide-border text-xs">
              {members.map((member) => (
                <div key={member.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div>
                    <div className="font-medium text-foreground">
                      {member.full_name} {member.is_self ? <Badge variant="outline">you</Badge> : null}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      {member.email} · Joined {formatDateTime(member.joined_at)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {isAdmin ? (
                      <Select
                        aria-label={`Role for ${member.email}`}
                        className="h-8 w-32 text-xs"
                        value={member.role}
                        disabled={!isOwner && member.role === "owner"}
                        onChange={(e) => roleMutation.mutate({ id: member.id, role: e.target.value as RoleName })}
                      >
                        {isOwner ? <option value="owner">owner</option> : null}
                        <option value="admin">admin</option>
                        <option value="developer">developer</option>
                      </Select>
                    ) : (
                      <Badge variant="outline">{member.role}</Badge>
                    )}
                    {isAdmin && !member.is_self ? (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-8 w-8 text-muted-foreground hover:text-destructive"
                        onClick={() => removeMemberMutation.mutate(member.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {isAdmin ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <MailPlus className="h-4 w-4 text-primary" /> Invite Team Member
            </CardTitle>
            <CardDescription>Invitations expire in 7 days and can only be accepted by the matching email address.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleInvite} className="grid gap-3 md:grid-cols-4">
              <div className="space-y-1 md:col-span-2">
                <Label htmlFor="invite-email">Email</Label>
                <Input
                  id="invite-email"
                  type="email"
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder="engineer@startup.dev"
                  required
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="invite-role">Role</Label>
                <Select
                  id="invite-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as "admin" | "developer")}
                >
                  <option value="developer">Developer</option>
                  <option value="admin">Admin</option>
                </Select>
              </div>
              <div className="flex items-end">
                <Button type="submit" className="w-full" disabled={inviteMutation.isPending}>
                  {inviteMutation.isPending ? <Spinner /> : <MailPlus className="h-4 w-4" />}
                  Create Invite
                </Button>
              </div>
            </form>

            {invitations.length > 0 ? (
              <div className="divide-y divide-border border-t border-border pt-3 text-xs">
                {invitations.map((inv) => (
                  <div key={inv.id} className="flex items-center justify-between gap-2 py-2.5">
                    <div>
                      <div className="font-medium">{inv.email}</div>
                      <div className="text-[11px] text-muted-foreground">
                        {inv.role} · Expires {formatDateTime(inv.expires_at)}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {inv.accepted_at ? (
                        <Badge variant="success">Accepted</Badge>
                      ) : (
                        <>
                          <Badge variant="warning">Pending</Badge>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-7 w-7 text-muted-foreground hover:text-destructive"
                            onClick={() => revokeInviteMutation.mutate(inv.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>Accept Invitation Token</CardTitle>
          <CardDescription>Join another organization if a teammate shared an invitation token with you.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleAccept} className="flex flex-col gap-2 sm:flex-row">
            <Input
              aria-label="Invitation token"
              value={acceptToken}
              onChange={(e) => setAcceptToken(e.target.value)}
              placeholder="csinv_..."
              required
              minLength={20}
            />
            <Button type="submit" variant="outline" disabled={acceptMutation.isPending}>
              {acceptMutation.isPending ? <Spinner /> : null}
              Accept Invite
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
