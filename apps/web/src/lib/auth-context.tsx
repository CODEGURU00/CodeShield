"use client";

import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import {
  apiRequest,
  refreshSession,
  registerAuthClearedHandler,
  setAccessToken,
  setActiveOrgId,
} from "./api";
import type { ApiEnvelope, AuthPayload, Organization, RoleName, User } from "./types";

const ORG_PREF_KEY = "codeshield.activeOrgId";

interface AuthContextValue {
  user: User | null;
  organizations: Organization[];
  activeOrg: Organization | null;
  activeRole: RoleName | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  login: (email: string, password: string) => Promise<AuthPayload>;
  register: (fullName: string, email: string, password: string) => Promise<AuthPayload>;
  logout: () => Promise<void>;
  selectOrganization: (orgId: string) => void;
  refreshOrganizations: () => Promise<Organization[]>;
  applyAuthPayload: (payload: AuthPayload) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function chooseOrg(orgs: Organization[], preferredId?: string | null): Organization | null {
  if (orgs.length === 0) return null;
  if (preferredId) {
    const match = orgs.find((o) => o.id === preferredId);
    if (match) return match;
  }
  return orgs[0];
}

function readStoredOrgId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(ORG_PREF_KEY);
  } catch {
    return null;
  }
}

function writeStoredOrgId(id: string | null) {
  if (typeof window === "undefined") return;
  try {
    if (id) window.localStorage.setItem(ORG_PREF_KEY, id);
    else window.localStorage.removeItem(ORG_PREF_KEY);
  } catch {
    // Ignore storage errors (private browsing)
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeOrgIdState, setActiveOrgIdState] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const clearAuth = useCallback(() => {
    setAccessToken(null);
    setActiveOrgId(null);
    setUser(null);
    setOrganizations([]);
    setActiveOrgIdState(null);
    queryClient.clear();
  }, [queryClient]);

  const applyAuthPayload = useCallback((payload: AuthPayload) => {
    setAccessToken(payload.access_token);
    setUser(payload.user);
    setOrganizations(payload.organizations);
    const chosen = chooseOrg(payload.organizations, readStoredOrgId());
    const nextOrgId = chosen?.id ?? null;
    setActiveOrgId(nextOrgId);
    setActiveOrgIdState(nextOrgId);
    writeStoredOrgId(nextOrgId);
  }, []);

  useEffect(() => {
    registerAuthClearedHandler(clearAuth);
    return () => registerAuthClearedHandler(null);
  }, [clearAuth]);

  useEffect(() => {
    let active = true;
    (async () => {
      const payload = await refreshSession();
      if (!active) return;
      if (payload) {
        applyAuthPayload(payload);
      } else {
        clearAuth();
      }
      setIsLoading(false);
    })();
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      const payload = await apiRequest<AuthPayload>("/auth/login", {
        method: "POST",
        body: { email, password },
        orgScoped: false,
        skipAuth: true,
        skipRefresh: true,
      });
      queryClient.clear();
      applyAuthPayload(payload);
      return payload;
    },
    [applyAuthPayload, queryClient],
  );

  const register = useCallback(
    async (fullName: string, email: string, password: string) => {
      const payload = await apiRequest<AuthPayload>("/auth/register", {
        method: "POST",
        body: { full_name: fullName, email, password },
        orgScoped: false,
        skipAuth: true,
        skipRefresh: true,
      });
      queryClient.clear();
      applyAuthPayload(payload);
      return payload;
    },
    [applyAuthPayload, queryClient],
  );

  const logout = useCallback(async () => {
    try {
      await apiRequest<void>("/auth/logout", {
        method: "POST",
        orgScoped: false,
        skipRefresh: true,
      });
    } catch {
      // Clear local state regardless of server logout response
    }
    clearAuth();
  }, [clearAuth]);

  const selectOrganization = useCallback(
    (orgId: string) => {
      setActiveOrgId(orgId);
      setActiveOrgIdState(orgId);
      writeStoredOrgId(orgId);
      queryClient.invalidateQueries();
    },
    [queryClient],
  );

  const refreshOrganizations = useCallback(async () => {
    const res = await apiRequest<ApiEnvelope<Organization[]>>("/organizations", {
      orgScoped: false,
    });
    const list = res.data;
    setOrganizations(list);
    const chosen = chooseOrg(list, activeOrgIdState || readStoredOrgId());
    const nextOrgId = chosen?.id ?? null;
    setActiveOrgId(nextOrgId);
    setActiveOrgIdState(nextOrgId);
    writeStoredOrgId(nextOrgId);
    return list;
  }, [activeOrgIdState]);

  const activeOrg = useMemo(
    () => organizations.find((o) => o.id === activeOrgIdState) ?? organizations[0] ?? null,
    [organizations, activeOrgIdState],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      organizations,
      activeOrg,
      activeRole: activeOrg?.role ?? null,
      isLoading,
      isAuthenticated: Boolean(user),
      login,
      register,
      logout,
      selectOrganization,
      refreshOrganizations,
      applyAuthPayload,
    }),
    [user, organizations, activeOrg, isLoading, login, register, logout, selectOrganization, refreshOrganizations, applyAuthPayload],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
