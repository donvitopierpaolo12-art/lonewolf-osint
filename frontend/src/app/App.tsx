import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "@/components/Layout";
import { useAuth } from "@/hooks/useAuth";
import Dashboard from "@/pages/Dashboard";
import Investigations from "@/pages/Investigations";
import Login from "@/pages/Login";
import Settings from "@/pages/Settings";
import Tools from "@/pages/Tools";

function Protected({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  if (status === "loading") {
    return (
      <div className="flex h-screen items-center justify-center bg-wolf-950">
        <p className="font-mono text-sm text-wolf-500">LONEWOLF // loading…</p>
      </div>
    );
  }
  if (status === "anonymous") return <Navigate to="/login" replace />;
  return <Layout>{children}</Layout>;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <Protected>
            <Dashboard />
          </Protected>
        }
      />
      <Route
        path="/investigations"
        element={
          <Protected>
            <Investigations />
          </Protected>
        }
      />
      <Route
        path="/tools"
        element={
          <Protected>
            <Tools />
          </Protected>
        }
      />
      <Route
        path="/settings"
        element={
          <Protected>
            <Settings />
          </Protected>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
