import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/investigations", label: "Investigations" },
  { to: "/tools", label: "Tool Registry" },
  { to: "/settings", label: "Settings" },
];

export default function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();

  return (
    <div className="flex min-h-screen bg-wolf-950">
      <aside className="flex w-60 shrink-0 flex-col border-r border-wolf-800 bg-wolf-900">
        <div className="border-b border-wolf-800 px-5 py-5">
          <h1 className="font-mono text-lg font-bold tracking-widest text-wolf-300">
            LONEWOLF
          </h1>
          <p className="mt-0.5 text-xs tracking-widest text-wolf-500">OSINT</p>
        </div>
        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `block rounded-md px-3 py-2 text-sm transition-colors ${
                  isActive
                    ? "bg-wolf-800 text-accent"
                    : "text-wolf-400 hover:bg-wolf-850 hover:text-wolf-300"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
        {user && (
          <div className="border-t border-wolf-800 px-4 py-4">
            <p className="truncate text-sm text-wolf-300">{user.email}</p>
            <p className="mt-0.5 font-mono text-xs uppercase text-wolf-500">
              {user.role}
            </p>
          </div>
        )}
      </aside>
      <main className="flex-1 overflow-y-auto">
        <header className="flex items-center justify-end gap-3 border-b border-wolf-800 px-8 py-3">
          <button
            type="button"
            onClick={() => void logout()}
            className="rounded-md border border-wolf-700 px-3 py-1.5 text-sm text-wolf-400 transition-colors hover:border-wolf-600 hover:text-wolf-300"
          >
            Sign out
          </button>
        </header>
        <div className="px-8 py-6">{children}</div>
      </main>
    </div>
  );
}
