import "@testing-library/jest-dom/vitest";

// jsdom lacks cookie/URL niceties used by the API client tests
if (typeof window !== "undefined" && !window.fetch) {
  window.fetch = vi.fn();
}
