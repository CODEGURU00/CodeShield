"use client";

import { ArrowRight, KeyRound, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { ApiClientError, apiRequest } from "@/lib/api";
import { useAuth } from "@/lib/auth-context";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert, Spinner } from "@/components/ui/feedback";
import { Input, Label } from "@/components/ui/input";

export default function LoginPage() {
  const router = useRouter();
  const { login, isAuthenticated, isLoading } = useAuth();

  const [mode, setMode] = useState<"login" | "forgot" | "reset">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [devResetToken, setDevResetToken] = useState<string | null>(null);

  useEffect(() => {
    if (!isLoading && isAuthenticated) {
      router.replace("/dashboard");
    }
  }, [isLoading, isAuthenticated, router]);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(email.trim(), password);
      router.replace("/dashboard");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not sign in.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleForgot(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setDevResetToken(null);
    setSubmitting(true);
    try {
      const res = await apiRequest<{ status: string; message: string; reset_token?: string; delivery?: string }>(
        "/auth/password-reset/request",
        {
          method: "POST",
          body: { email: email.trim() },
          orgScoped: false,
          skipAuth: true,
          skipRefresh: true,
        },
      );
      setNotice(res.message);
      if (res.reset_token) {
        setDevResetToken(res.reset_token);
        setResetToken(res.reset_token);
      }
      setMode("reset");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not request password reset.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleReset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const res = await apiRequest<{ status: string; message: string }>("/auth/password-reset/confirm", {
        method: "POST",
        body: { token: resetToken.trim(), new_password: newPassword },
        orgScoped: false,
        skipAuth: true,
        skipRefresh: true,
      });
      setNotice(res.message);
      setMode("login");
      setPassword("");
      setNewPassword("");
      setDevResetToken(null);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not reset password.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="bg-grid-subtle flex min-h-screen flex-col items-center justify-center p-4">
      <div className="mb-6 flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary/15 text-primary ring-1 ring-primary/30">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <div className="text-lg font-semibold tracking-tight">CodeShield</div>
          <div className="text-xs text-muted-foreground">AI-Assisted Software Supply Chain Security</div>
        </div>
      </div>

      <Card className="w-full max-w-md border-border/80 bg-card/95 backdrop-blur">
        <CardHeader className="space-y-1">
          <CardTitle className="text-lg">
            {mode === "login"
              ? "Sign in to CodeShield"
              : mode === "forgot"
                ? "Recover your password"
                : "Set a new password"}
          </CardTitle>
          <CardDescription>
            {mode === "login"
              ? "Access tokens stay in memory only; sessions refresh securely via HttpOnly cookies."
              : mode === "forgot"
                ? "Enter your account email to create a single-use password reset token."
                : "Paste your reset token and choose a strong passphrase (12+ chars, 3+ character classes)."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {error ? <Alert variant="error">{error}</Alert> : null}
          {notice ? <Alert variant="success">{notice}</Alert> : null}
          {devResetToken ? (
            <Alert variant="warning" title="Local development token (SMTP not configured)">
              <code className="block break-all rounded bg-background/60 p-1.5 font-mono text-[11px]">
                {devResetToken}
              </code>
            </Alert>
          ) : null}

          {mode === "login" ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="login-email">Email</Label>
                <Input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="founder@startup.dev"
                  required
                />
              </div>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <Label htmlFor="login-password">Password</Label>
                  <button
                    type="button"
                    className="text-xs text-primary hover:underline"
                    onClick={() => {
                      setError(null);
                      setNotice(null);
                      setMode("forgot");
                    }}
                  >
                    Forgot password?
                  </button>
                </div>
                <Input
                  id="login-password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? <Spinner /> : <ArrowRight className="h-4 w-4" />}
                Sign in
              </Button>
            </form>
          ) : mode === "forgot" ? (
            <form onSubmit={handleForgot} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="forgot-email">Account email</Label>
                <Input
                  id="forgot-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="founder@startup.dev"
                  required
                />
              </div>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? <Spinner /> : <KeyRound className="h-4 w-4" />}
                Request reset token
              </Button>
              <Button variant="ghost" className="w-full" onClick={() => setMode("login")}>
                Back to sign in
              </Button>
            </form>
          ) : (
            <form onSubmit={handleReset} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="reset-token">Reset token</Label>
                <Input
                  id="reset-token"
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="cspr_..."
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="reset-password">New password</Label>
                <Input
                  id="reset-password"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  minLength={12}
                />
              </div>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? <Spinner /> : <KeyRound className="h-4 w-4" />}
                Update password
              </Button>
              <Button variant="ghost" className="w-full" onClick={() => setMode("login")}>
                Back to sign in
              </Button>
            </form>
          )}

          <div className="border-t border-border pt-4 text-center text-xs text-muted-foreground">
            New to CodeShield?{" "}
            <Link href="/register" className="font-medium text-primary hover:underline">
              Create an account
            </Link>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
