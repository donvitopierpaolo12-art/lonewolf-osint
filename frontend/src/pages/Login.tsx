import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";

export default function Login() {
  const { login, status } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (status === "authenticated") {
    navigate("/", { replace: true });
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(email, password);
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-wolf-950 px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 text-center">
          <h1 className="font-mono text-2xl font-bold tracking-[0.3em] text-wolf-300">
            LONEWOLF
          </h1>
          <p className="mt-2 text-xs tracking-[0.25em] text-wolf-500">
            OSINT PLATFORM
          </p>
        </div>
        <form
          onSubmit={handleSubmit}
          className="rounded-lg border border-wolf-800 bg-wolf-900 p-6 shadow-lg"
        >
          <label className="block text-sm text-wolf-400" htmlFor="email">
            Email
          </label>
          <input
            id="email"
            type="email"
            required
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded-md border border-wolf-700 bg-wolf-850 px-3 py-2 text-sm text-wolf-300 outline-none focus:border-accent"
          />
          <label
            className="mt-4 block text-sm text-wolf-400"
            htmlFor="password"
          >
            Password
          </label>
          <input
            id="password"
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded-md border border-wolf-700 bg-wolf-850 px-3 py-2 text-sm text-wolf-300 outline-none focus:border-accent"
          />
          {error && (
            <p
              role="alert"
              className="mt-4 rounded-md border border-red-900 bg-red-950/40 px-3 py-2 text-sm text-red-400"
            >
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={submitting}
            className="mt-6 w-full rounded-md bg-accent-dim px-4 py-2 text-sm font-semibold text-wolf-950 transition-colors hover:bg-accent disabled:opacity-50"
          >
            {submitting ? "Authenticating…" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
