export interface AccessOut {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface MeOut {
  id: string;
  email: string;
  role: "admin" | "analyst" | "viewer";
}

export interface Investigation {
  id: string;
  title: string;
  description: string | null;
  objective: string | null;
  status: "active" | "suspended" | "closed";
}

export interface Tool {
  id: string;
  name: string;
  category: string;
  provider: string;
  status: string;
  enabled: boolean;
}

export interface HealthCheck {
  status: string;
  checks: Record<string, string>;
}

export interface ProblemDetail {
  type?: string;
  title?: string;
  detail?: string;
}
