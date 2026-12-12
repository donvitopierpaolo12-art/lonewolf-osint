import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type { HealthCheck, Investigation, Tool } from "@/types/api";

function StatusCard({
  label,
  value,
  hint,
}: {
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="rounded-lg border border-wolf-800 bg-wolf-900 p-5">
      <p className="text-xs uppercase tracking-widest text-wolf-500">{label}</p>
      <p className="mt-2 font-mono text-2xl text-wolf-300">{value}</p>
      {hint && <p className="mt-1 text-xs text-wolf-500">{hint}</p>}
    </div>
  );
}

export default function Dashboard() {
  const health = useQuery({
    queryKey: ["health", "ready"],
    queryFn: () => api<HealthCheck>("/health/ready"),
  });
  const investigations = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api<Investigation[]>("/investigations"),
  });
  const tools = useQuery({
    queryKey: ["tools"],
    queryFn: () => api<Tool[]>("/tools"),
  });

  const activeInvestigations =
    investigations.data?.filter((i) => i.status === "active").length ?? 0;
  const enabledTools = tools.data?.filter((t) => t.enabled).length ?? 0;
  const dbOk = health.data?.checks["database"] === "ok";
  const redisOk = health.data?.checks["redis"] === "ok";

  return (
    <div>
      <h2 className="text-xl font-semibold text-wolf-300">Overview</h2>
      <p className="mt-1 text-sm text-wolf-500">
        All figures below are fetched live from the LONEWOLF API.
      </p>
      <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatusCard
          label="Investigations"
          value={String(activeInvestigations)}
          hint={`${investigations.data?.length ?? 0} total`}
        />
        <StatusCard
          label="Tools enabled"
          value={String(enabledTools)}
          hint={`${tools.data?.length ?? 0} registered`}
        />
        <StatusCard
          label="Database"
          value={dbOk ? "OK" : (health.data?.checks["database"] ?? "…")}
        />
        <StatusCard
          label="Redis"
          value={redisOk ? "OK" : (health.data?.checks["redis"] ?? "…")}
        />
      </div>

      <h3 className="mt-10 text-sm font-semibold uppercase tracking-widest text-wolf-500">
        Platform status
      </h3>
      <div className="mt-3 rounded-lg border border-wolf-800 bg-wolf-900 p-5">
        {health.isPending && (
          <p className="text-sm text-wolf-500">Checking readiness…</p>
        )}
        {health.isError && (
          <p className="text-sm text-red-400">
            Readiness check failed: {health.error.message}
          </p>
        )}
        {health.data && (
          <ul className="space-y-2">
            {Object.entries(health.data.checks).map(([name, result]) => (
              <li key={name} className="flex items-center gap-3 text-sm">
                <span
                  className={`inline-block h-2 w-2 rounded-full ${
                    result === "ok" ? "bg-emerald-500" : "bg-amber-500"
                  }`}
                />
                <span className="text-wolf-300">{name}</span>
                <span className="font-mono text-xs text-wolf-500">
                  {result}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
