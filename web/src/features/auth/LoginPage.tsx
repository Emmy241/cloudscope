import { useState, type FormEvent } from "react";
import { ApiError } from "../../api/client";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { TextField } from "../../components/TextField";
import { useAuth } from "./AuthProvider";

export function LoginPage({ reason }: { reason?: "expired" | "signed_out" | undefined }) {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await login(email, password);
    } catch (err) {
      setPassword("");
      if (err instanceof ApiError && err.status === 429) {
        setError(`Too many sign-in attempts. Try again in ${err.retryAfter ?? 60} seconds.`);
      } else if (err instanceof ApiError && err.status === 401) {
        setError("Email or password is incorrect.");
      } else if (err instanceof ApiError && err.status === 422) {
        setError("Enter a valid email address and password.");
      } else {
        setError("Sign-in is unavailable right now. Try again shortly.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-bg px-4">
      <div className="w-full max-w-sm rounded-lg border border-border bg-surface p-6 shadow-sm">
        <h1 className="text-2xl font-semibold tracking-tight">Sign in to CloudScope</h1>
        <p className="mt-1 text-sm text-muted">
          Accounts are created by an operator. There is no self-service signup.
        </p>
        {reason === "expired" && (
          <Alert tone="info" className="mt-4">
            Your session ended. Sign in again to continue.
          </Alert>
        )}
        {reason === "signed_out" && (
          <Alert tone="success" className="mt-4">
            You have signed out.
          </Alert>
        )}
        {error && (
          <Alert tone="danger" className="mt-4">
            {error}
          </Alert>
        )}
        <form className="mt-5 space-y-4" onSubmit={onSubmit} noValidate>
          <TextField
            label="Email"
            type="email"
            autoComplete="username"
            required
            value={email}
            onChange={setEmail}
          />
          <TextField
            label="Password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={setPassword}
          />
          <Button type="submit" className="w-full" disabled={submitting || !email || !password}>
            {submitting ? "Signing in…" : "Sign in"}
          </Button>
        </form>
      </div>
    </main>
  );
}
