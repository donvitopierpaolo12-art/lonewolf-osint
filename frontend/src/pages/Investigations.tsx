import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { api } from "@/lib/api";
import type { Investigation } from "@/types/api";

const STATUS_STYLES: Record<Investigation["status"], string> = {
  active: "bg-emerald-950 text-emerald-400 border-emerald-900",
  suspended: "bg-amber-950 text-amber-400 border-amber-900",
  closed: "bg-wolf-850 text-wolf-500 border-wolf-700",
};

function NewInvestigationForm({ canCreate }: { canCreate: boolean }) {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const [error, setError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: (body: { title: string; objective: string | null }) =>
      api<Investigation>("/investigations", { method: "POST", body }),
    onSuccess: () => {
      setTitle("");
      setObjective("");
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["investigations"] });
    },
    onError: (err) => setError(err.message),
  });

  if (!canCreate) {
    return (
      <p className="text-sm text-wolf-500">
        Only admins and analysts can create investigations.
      </p>
    );
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    create.mutate({
      title,
      objective: objective.trim() ? objective : null,
    });
  }

  return (
    <form
      onSubmit={handleSubmit}
      className="rounded-lg border border-wolf-800 bg-wolf-900 p-5"
    >
      <h3 className="text-sm font-semibold uppercase tracking-widest text-wolf-500">
        New investigation
      </h3>
      <input
        required
        minLength={3}
        placeholder="Title"
        value={title}
        onChange={(e) => setTitle(e.target.value)}
        className="mt-3 w-full rounded-md border border-wolf-700 bg-wolf-850 px-3 py-2 text-sm text-wolf-300 outline-none focus:border-accent"
      />
      <input
        placeholder="Objective (optional)"
        value={objective}
        onChange={(e) => setObjective(e.target.value)}
        className="mt-2 w-full rounded-md border border-wolf-700 bg-wolf-850 px-3 py-2 text-sm text-wolf-300 outline-none focus:border-accent"
      />
      {error && (
        <p role="alert" className="mt-2 text-sm text-red-400">
          {error}
        </p>
      )}
      <button
        type="submit"
        disabled={create.isPending}
        className="mt-3 rounded-md bg-accent-dim px-4 py-2 text-sm font-semibold text-wolf-950 transition-colors hover:bg-accent disabled:opacity-50"
      >
        {create.isPending ? "Creating…" : "Create"}
      </button>
    </form>
  );
}

export default function Investigations() {
  const { user } = useAuth();
  const investigations = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api<Investigation[]>("/investigations"),
  });

  return (
    <div>
      <h2 className="text-xl font-semibold text-wolf-300">Investigations</h2>
      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          {investigations.isPending && (
            <p className="text-sm text-wolf-500">Loading investigations…</p>
          )}
          {investigations.isError && (
            <p className="text-sm text-red-400">
              Failed to load: {investigations.error.message}
            </p>
          )}
          {investigations.data && investigations.data.length === 0 && (
            <p className="text-sm text-wolf-500">
              No investigations yet. Create the first one to get started.
            </p>
          )}
          <ul className="space-y-3">
            {investigations.data?.map((inv) => (
              <li
                key={inv.id}
                className="rounded-lg border border-wolf-800 bg-wolf-900 p-4"
              >
                <div className="flex items-center justify-between gap-3">
                  <h4 className="font-medium text-wolf-300">{inv.title}</h4>
                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-xs uppercase ${STATUS_STYLES[inv.status]}`}
                  >
                    {inv.status}
                  </span>
                </div>
                {inv.objective && (
                  <p className="mt-1 text-sm text-wolf-500">{inv.objective}</p>
                )}
              </li>
            ))}
          </ul>
        </div>
        <NewInvestigationForm
          canCreate={user?.role === "admin" || user?.role === "analyst"}
        />
      </div>
    </div>
  );
}
