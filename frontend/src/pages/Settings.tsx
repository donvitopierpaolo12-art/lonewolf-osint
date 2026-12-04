import { useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";

export default function Settings() {
  const { user, logoutAll } = useAuth();
  const queryClient = useQueryClient();

  async function handleLogoutAll() {
    await logoutAll();
    void queryClient.clear();
  }

  return (
    <div>
      <h2 className="text-xl font-semibold text-wolf-300">Settings</h2>
      <div className="mt-6 max-w-2xl space-y-6">
        <section className="rounded-lg border border-wolf-800 bg-wolf-900 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-widest text-wolf-500">
            Account
          </h3>
          {user ? (
            <dl className="mt-3 space-y-1 text-sm">
              <div className="flex gap-3">
                <dt className="text-wolf-500">Email</dt>
                <dd className="text-wolf-300">{user.email}</dd>
              </div>
              <div className="flex gap-3">
                <dt className="text-wolf-500">Role</dt>
                <dd className="font-mono text-xs uppercase text-wolf-400">
                  {user.role}
                </dd>
              </div>
            </dl>
          ) : (
            <p className="mt-3 text-sm text-wolf-500">Not signed in.</p>
          )}
        </section>
        <section className="rounded-lg border border-wolf-800 bg-wolf-900 p-5">
          <h3 className="text-sm font-semibold uppercase tracking-widest text-wolf-500">
            Sessions
          </h3>
          <p className="mt-3 text-sm text-wolf-500">
            Sign out of every session on all devices. Refresh token families
            are revoked server-side.
          </p>
          <button
            type="button"
            onClick={() => void handleLogoutAll()}
            className="mt-3 rounded-md border border-red-900 px-4 py-2 text-sm text-red-400 transition-colors hover:bg-red-950/40"
          >
            Sign out everywhere
          </button>
        </section>
      </div>
    </div>
  );
}
