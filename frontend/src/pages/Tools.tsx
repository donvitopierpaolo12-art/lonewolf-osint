import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import type { Tool } from "@/types/api";

export default function Tools() {
  const tools = useQuery({
    queryKey: ["tools"],
    queryFn: () => api<Tool[]>("/tools"),
  });

  return (
    <div>
      <h2 className="text-xl font-semibold text-wolf-300">Tool Registry</h2>
      <p className="mt-1 text-sm text-wolf-500">
        Registered OSINT tools. Real connectors are delivered in later phases;
        the registry below reflects the live database.
      </p>
      {tools.isPending && (
        <p className="mt-6 text-sm text-wolf-500">Loading tools…</p>
      )}
      {tools.isError && (
        <p className="mt-6 text-sm text-red-400">
          Failed to load: {tools.error.message}
        </p>
      )}
      {tools.data && tools.data.length === 0 && (
        <p className="mt-6 text-sm text-wolf-500">
          No tools registered yet.
        </p>
      )}
      {tools.data && tools.data.length > 0 && (
        <table className="mt-6 w-full text-left text-sm">
          <thead>
            <tr className="border-b border-wolf-800 text-xs uppercase tracking-widest text-wolf-500">
              <th className="py-2 pr-4">Name</th>
              <th className="py-2 pr-4">Category</th>
              <th className="py-2 pr-4">Provider</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2">Enabled</th>
            </tr>
          </thead>
          <tbody>
            {tools.data.map((tool) => (
              <tr key={tool.id} className="border-b border-wolf-850">
                <td className="py-2.5 pr-4 text-wolf-300">{tool.name}</td>
                <td className="py-2.5 pr-4 text-wolf-400">{tool.category}</td>
                <td className="py-2.5 pr-4 text-wolf-400">{tool.provider}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-wolf-500">
                  {tool.status}
                </td>
                <td className="py-2.5">
                  <span
                    className={`inline-block h-2 w-2 rounded-full ${
                      tool.enabled ? "bg-emerald-500" : "bg-wolf-600"
                    }`}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
