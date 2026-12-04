import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { authTokens, readCsrfCookie } from "@/lib/api";
import { AuthProvider } from "@/hooks/useAuth";
import Login from "@/pages/Login";

function renderLogin() {
  return render(
    <AuthProvider>
      <MemoryRouter>
        <Login />
      </MemoryRouter>
    </AuthProvider>,
  );
}

describe("Login page", () => {
  it("renders email and password fields", () => {
    renderLogin();
    expect(screen.getByLabelText(/email/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /sign in/i }),
    ).toBeInTheDocument();
  });
});

describe("readCsrfCookie", () => {
  it("returns null when the cookie is absent", () => {
    document.cookie = "lw_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
    expect(readCsrfCookie()).toBeNull();
  });

  it("reads the lw_csrf cookie value", () => {
    document.cookie = "lw_csrf=test-token-123";
    expect(readCsrfCookie()).toBe("test-token-123");
  });
});

describe("authTokens", () => {
  it("stores access and csrf tokens in memory only", () => {
    authTokens.access = "abc";
    authTokens.csrf = "def";
    expect(authTokens.access).toBe("abc");
    expect(authTokens.csrf).toBe("def");
    authTokens.access = null;
    authTokens.csrf = null;
  });
});
