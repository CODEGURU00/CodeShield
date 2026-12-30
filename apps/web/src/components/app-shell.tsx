"use client";

import {
  Bot,
  Building2,
  ChevronRight,
  FileText,
  FolderGit2,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plus,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  Wrench,
  X,
  Plug,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { apiRequest, ApiClientError } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { useTheme } from "@/lib/theme-context";
import type { ApiEnvelope, HealthResponse, Organization } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card";
import { Alert, Spinner } from "./ui/feedback";
import { Input, Label } from "./ui/input";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", label: "Projects", icon: FolderKanban },
  { href: "/repositories", label: "Repositories", icon: FolderGit2 },
  { href: "/scans", label: "Scans", icon: ScanSearch },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/analyst", label: "AI Analyst", icon: Bot },
  { href: "/remediation", label: "Remediation", icon: Wrench },
  { href: "/reports", label: "Reports", icon: FileText },
];

const SETTINGS_ITEMS = [
  { href: "/settings", label: "General", icon: Settings, exact: true },
  { href: "/settings/integrations", label: "Integrations", icon: Plug, exact: false },
  { href: "/settings/team", label: "Team", icon: Users, exact: false },
];

function CreateOrgGate({ onCreated }: { onCreated: (org: Organization) => void }) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const { logout } = useAuth();
  const router = useRouter();

  const createMutation = useMutation({
    mutationFn: (orgName: string) =>
      apiRequest<ApiEnvelope<Organization>>("/organizations", {
        method: "POST",
        body: { name: orgName },
        orgScoped: false,
      }),
    onSuccess: (res) => {
      onCreated(res.data);
    },
    onError: (err) => {
      setError(err instanceof ApiClientError ? err.message : "Failed to create organization.");
    },
  });

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (name.trim().length < 2) {
      setError("Organization name must be at least 2 characters.");
      return;
    }
    createMutation.mutate(name.trim());
  }

  return (
    <div className="bg-grid-subtle flex min-h-screen items-center justify-center p-4">
      <Card className="w-full max-w-md border-border/80 bg-card/95 backdrop-blur">
        <CardHeader className="space-y-2">
          <div className="flex items-center gap-2 text-primary">
            <Building2 className="h-5 w-5" />
            <span className="text-xs font-semibold uppercase tracking-wider">Workspace Setup</span>
          </div>
          <CardTitle className="text-lg">Create your first organization</CardTitle>
          <CardDescription>
            Every project, repository, scan, finding, and report in CodeShield is isolated per organization.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            {error ? <Alert variant="error">{error}</Alert> : null}
            <div className="space-y-1.5">
              <Label htmlFor="first-org-name">Organization name</Label>
              <Input
                id="first-org-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Acme SaaS Security"
                required
                minLength={2}
                maxLength={120}
              />
            </div>
            <div className="flex items-center justify-between gap-2 pt-1">
              <Button
                variant="ghost"
                size="sm"
                onClick={async () => {
                  await logout();
                  router.push("/login");
                }}
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign out
              </Button>
              <Button type="submit" disabled={createMutation.isPending}>
                {createMutation.isPending ? <Spinner /> : <Plus className="h-4 w-4" />}
                Create organization
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, organizations, activeOrg, activeRole, isLoading, isAuthenticated, logout, selectOrganization, refreshOrganizations } =
    useAuth();
  const { theme, toggleTheme } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: async () => {
      const res = await fetch("/health", { cache: "no-store" });
      const body = (await res.json()) as { data: HealthResponse };
      return body.data;
    },
    refetchInterval: 60_000,
    retry: false,
  });

  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.replace("/login");
    }
  }, [isLoading, isAuthenticated, router]);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  if (isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <Spinner />
          Loading CodeShield…
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return null;
  }

  if (!activeOrg) {
    return (
      <CreateOrgGate
        onCreated={async (org) => {
          await refreshOrganizations();
          selectOrganization(org.id);
        }}
      />
    );
  }

  const health = healthQuery.data;
  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center justify-between border-b border-border px-4">
        <Link href="/dashboard" className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-primary/30">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="leading-none">
            <div className="text-sm font-semibold tracking-tight text-foreground">CodeShield</div>
            <div className="text-[10px] text-muted-foreground">Supply Chain Security</div>
          </div>
        </Link>
        <button
          type="button"
          className="rounded-md p-1 text-muted-foreground hover:bg-accent lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="border-b border-border px-3 py-3">
        <label htmlFor="org-switcher" className="mb-1 block px-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Organization
        </label>
        <select
          id="org-switcher"
          aria-label="Switch organization"
          value={activeOrg.id}
          onChange={(e) => selectOrganization(e.target.value)}
          className="h-8 w-full rounded-md border border-input bg-background px-2 text-xs font-medium text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {organizations.map((org) => (
            <option key={org.id} value={org.id}>
              {org.name} ({org.role})
            </option>
          ))}
        </select>
      </div>

      <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-3" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
                active
                  ? "bg-primary/15 text-primary"
                  : "text-muted-foreground hover:bg-accent hover:text-foreground",
              )}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="flex-1">{item.label}</span>
              {active ? <ChevronRight className="h-3.5 w-3.5 opacity-70" /> : null}
            </Link>
          );
        })}

        <div className="pt-4">
          <div className="mb-1 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
            Settings
          </div>
          {SETTINGS_ITEMS.map((item) => {
            const active = item.exact
              ? pathname === item.href
              : pathname === item.href || pathname.startsWith(`${item.href}/`);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
                  active
                    ? "bg-primary/15 text-primary"
                    : "text-muted-foreground hover:bg-accent hover:text-foreground",
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </div>
      </nav>

      <div className="border-t border-border p-3 space-y-2.5">
        {health ? (
          <div className="rounded-md border border-border/70 bg-muted/40 px-2.5 py-2 text-[11px] space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">API</span>
              <span className={cn("font-medium", health.status === "ok" ? "text-emerald-500" : "text-amber-500")}>
                {health.status === "ok" ? "Healthy" : "Degraded"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Analyst</span>
              <Badge variant={health.llm_mode === "llm" ? "success" : "warning"}>
                {health.llm_mode === "llm" ? "LLM Active" : "Deterministic"}
              </Badge>
            </div>
          </div>
        ) : null}

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            <div className="truncate text-xs font-medium text-foreground">{user?.full_name}</div>
            <div className="truncate text-[10px] text-muted-foreground">
              {user?.email} · {activeRole}
            </div>
          </div>
          <Button
            variant="ghost"
            size="icon"
            title="Sign out"
            aria-label="Sign out"
            onClick={async () => {
              await logout();
              router.push("/login");
            }}
          >
            <LogOut className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-background">
      {/* Desktop sidebar */}
      <aside className="hidden w-60 shrink-0 border-r border-border bg-card/70 lg:block sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 h-full w-64 border-r border-border bg-card">{sidebarContent}</aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-border bg-background/85 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-md p-1.5 text-muted-foreground hover:bg-accent lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden items-center gap-2 text-xs text-muted-foreground sm:flex">
              <span className="font-medium text-foreground">{activeOrg.name}</span>
              <span>·</span>
              <Badge variant="outline" className="uppercase">
                {activeRole}
              </Badge>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Link href="/repositories">
              <Button variant="outline" size="sm">
                <Plus className="h-3.5 w-3.5" />
                Import repo
              </Button>
            </Link>
            <Button
              variant="ghost"
              size="icon"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
            >
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 lg:p-6">{children}</main>
      </div>
    </div>
  );
}
